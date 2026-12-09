use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use broomie_core::analyzer::{
    AgeMatrixCell, AppPermissionEntry, AppRemnant, BadExtensionEntry, BasketItem,
    BatchUninstallItem, BatchUninstallReport, BrokenFileEntry, BrokenFilesReport,
    BrowserExtensionInfo, BtrfsCompsizeReport, CollectorBasket, ConfigReference, DedupeAction,
    DiskColorMode, DiskSizeBasis, DiskSnapshotDiff, DiskTreeNode, DiskTreeScanExtras,
    DuplicateGroup, DuplicateReport, ExtensionBreakdownEntry, FilenameSanitizeApplyResult,
    FilenameSanitizeReport, FlatFileEntry, HiddenSpaceInsight, HygieneScanReport,
    InstallDiffReport, InstallSnapshot, InstalledApp, LargeFileEntry, MachineBundle,
    MachineBundleDiff, McpSecretMigrationResult, McpSecurityReport, MediaDuplicateGroup,
    MediaDuplicateReport, MediaElfHygieneReport, MediaItem, MediaKind, MimeHistogramEntry,
    NestedBarRow, NodeProvenanceFlags, OrphanedAppEntry, OutdatedReport, PackageOwnershipReport,
    PersistenceAuditReport, PersistenceEntry, PrivacyPermissionsReport, PupScanReport,
    RemnantConfidence, RemoteSshScanReport, SecretHygieneFinding, SecretHygieneReport,
    SmartSelectStrategy, StartupEntry, UpgradePlan, UpgradePlanItem, VolumeSpaceBreakdown,
    WorktreeReflinkReport, ZeroLossDedupeReport, build_age_matrix_and_mime_histogram,
    build_flat_file_index, build_nested_bar_rows, is_sparse_file_entry,
    official_uninstaller_warning,
};
use broomie_core::cleaners::dev::docker::{
    DOCKER_SYSTEM_PRUNE_ID, PODMAN_SYSTEM_PRUNE_ID, conflicting_prune_item_ids,
};
use broomie_core::cleaners::privacy::{FileMetadataReport, MetadataScrubResult, OsTraceEntry};
use broomie_core::cleaners::{
    AgentStorageEntry, AgentStorageKind, AgentStorageReport, AiModelInventory, CleanItem,
    CleanMethod, CleanerCategory, CleanerMlImportReport, CloudStorageSummary, DomainStorageEntry,
    GitHygieneReport, RiskLevel, Winapp2ImportReport, WipeFreeSpaceReport,
};
use broomie_core::monitor::{
    AgentNode, AgentTreeSnapshot, AgentUsageReport, AggregatedAppGroup, BootProfileReport,
    CausalForensicsGraph, DeepSensorsSnapshot, EcmpTracerouteReport, HardwareHealthSnapshot,
    JunkReport, McpFirewallReport, NetworkAnomalyAlert, NetworkTimelineReport, PcapInspectReport,
    ProBalancePassReport, ProcessBandwidthEntry, ProcessBandwidthSnapshot, ProcessSocketSummary,
    ReapAction, ReapReport, ResourceSnapshot, SentinelStatus, SmartCareContextEvaluation,
    SmartHealthGrade, SmartPredictiveReport, SmartStoryReport, SmartTrendDelta,
    SsdTrimAndBenchmarkReport, SystemHealthScore, TimerStatus, TopProcessEntry, TriggerAlertEvent,
    compute_health_score_with_hardware,
};
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, ElevationPlan, ElevationTool, FileLockReport,
    MountedVolumeInfo, OsKind, PickedWindowTarget, PlatformProfile, PrivilegeLevel, StandardPaths,
    TrustStatus, VolumeSanitizationProfile,
};
use broomie_core::recovery::{
    AcrStitchOptions, AcrStitchReport, AuditUndoSession, ConflictPolicy, DdrescueOptions,
    DdrescueProgress, DdrescueSummary, DestinationCheck, DiskImageProgress, DiskImageSummary,
    DriveEntry, DriveInspection, EmergencyEvacuationPlan, EmergencyEvacuationSummary,
    EmptyTrashSummary, FileCorruptionReport, FillModeReport, KeywordSearchReport,
    LostPartitionCandidate, LostPartitionReport, MacbTimelineReport, MdatStrategy, MediaCategory,
    Mp4RepairReport, NsrlFilterReport, PreviewPayload, QuarantineRestoreOutcome, Recoverability,
    RecoveryCandidate, RecoveryExportSummary, RecoveryScanProgress, RecoveryScanSummary,
    ScanCategories, ScanMode, SnapperDiffReport, SnapperRollbackResult, SnapshotEntry,
    SnapshotInfo, TrashItem, TrashPermissionNotice, UnlockVolumeInfo, VaultProtectOutcome,
    VaultPruneSummary, VaultRestoreOutcome, VirtualRaidInspection, VirtualTreeNode,
};
use broomie_core::remote_upgrade::{RemoteUpgradePlan, RemoteUpgradeReport};
use broomie_core::storage::{
    AppSleepStateRecord, AuditRecord, DirGrowthRecord, DiskSnapshotSummary, InstallTraceRecord,
    ProcessWriteSummary, QuarantineEntryRecord, SentinelEventRecord, SpaceReclaimedAnalytics,
    TriggerRuleRecord, VaultEntryRecord,
};
use broomie_core::{
    ActiveCleanBlockersReport, AgentFlightSessionSummary, AutoStartStatus, BackendMode,
    BackendRuntimeInfo, BackgroundJobInfo, BackgroundJobState, BasketItemRiskReport,
    BreadcrumbKind, BroomieConfig, CleanSummary, CleanupPlan, CoreCommand, DaemonStatusInfo,
    DatasetPackKind, DatasetStatusEntry, DeletionMode, DevInfraInventory, DiagnosticCounts,
    DiagnosticEntry, DiagnosticEnvironment, DiagnosticLevel, DiagnosticOrigin, ElevationPreference,
    ExplainerKind, FlightRewindReport, HelperServiceStatus, HiddenSpaceInsightAction, IconSet,
    Language, OptimizationAction, OptimizationRecommendation, OptimizationReport,
    PlainEnglishExplanation, QuitProcessTarget, RecoverySessionSummary, ResolvedSupportedAgent,
    ScanSummary, SignedCleanupProposal, SlimCandidate, SlimExecutionOutcome, SmartCareApplyResult,
    SmartCareReport, StabilizeSigningReport, ThemeKind, TouchIdStatus, UiMode,
    UniversalUpgradeApplyResult, UpdateApplyResult, UpdateCheckResult, UpdateInstallTarget,
    UpdatePackage, VerifiedProposalInspection, VirusTotalHashVerdict, build_slim_execution_plan,
    clean_item_from_hygiene_path, current_build_target, current_git_sha, current_session_id,
    detect_update_install_target, global_breadcrumbs, is_benign_upstream_diagnostic,
    is_resolved_historical_schema_warning, load_logs_cleared_after, record_breadcrumb,
    resolve_supported_coding_agents,
};
use chrono::{DateTime, Utc};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::widgets::{ListState, TableState};
use throbber_widgets_tui::ThrobberState;
use tui_input::Input;
use tui_tree_widget::TreeState;
use zeroize::{Zeroize, Zeroizing};

use crate::action::Action;
use crate::app::permissions::{PermissionId, SystemPermissionsSnapshot};
use crate::app::runtime::TaskKind;
use crate::components::toasts::{MAX_QUEUED_TOASTS, ToastNotification, toast_ttl};
use crate::components::widgets::{LayoutTier, format_optimization_category_label};
use crate::i18n::{tr, tr_fmt, tr_pick};
use crate::theme::ThemePalette;

/// Size threshold presets (in MiB) for `4: Disk -> Large/Old`.
pub const LARGE_FILE_THRESHOLDS_MB: [u64; 4] = [50, 100, 500, 1024];

/// Maximum number of perceptual media duplicate groups displayed per page.
pub const MEDIA_DUPE_GROUPS_PER_PAGE: usize = 20;

/// Maximum number of diagnostic log entries retained in TUI state.
pub(super) const MAX_DIAGNOSTIC_LOGS: usize = 500;

/// Number of settings entries in `0: Settings`.
pub const SETTINGS_COUNT: usize = 46;

/// Number of interactive Quick Actions on `1: Dashboard`.
pub const DASHBOARD_ACTIONS_COUNT: usize = 5;

/// Identifies the 10 top-level tabs of `broomie-tui` aligned with the 6-Hub IA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TabId {
    Dashboard,
    Cleaner,
    DevCaches,
    Disk,
    Dupes,
    Recovery,
    Monitor,
    Agents,
    AppsUpgrades,
    SystemSettings,
}

impl TabId {
    pub const ALL: [TabId; 10] = [
        TabId::Dashboard,
        TabId::Cleaner,
        TabId::DevCaches,
        TabId::Disk,
        TabId::Dupes,
        TabId::Recovery,
        TabId::Monitor,
        TabId::Agents,
        TabId::AppsUpgrades,
        TabId::SystemSettings,
    ];

    pub fn index(self) -> usize {
        match self {
            TabId::Dashboard => 0,
            TabId::Cleaner => 1,
            TabId::DevCaches => 2,
            TabId::Disk => 3,
            TabId::Dupes => 4,
            TabId::Recovery => 5,
            TabId::Monitor => 6,
            TabId::Agents => 7,
            TabId::AppsUpgrades => 8,
            TabId::SystemSettings => 9,
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    pub fn i18n_key(self) -> &'static str {
        match self {
            TabId::Dashboard => "tab.dashboard",
            TabId::Cleaner => "tab.cleaner",
            TabId::DevCaches => "tab.dev_caches",
            TabId::Disk => "tab.disk",
            TabId::Dupes => "tab.dupes",
            TabId::Recovery => "tab.recovery",
            TabId::Monitor => "tab.monitor",
            TabId::Agents => "tab.agents",
            TabId::AppsUpgrades => "tab.apps_upgrades",
            TabId::SystemSettings => "tab.system_settings",
        }
    }
}

/// Active severity filter on Tab `[9] Logs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFilter {
    #[default]
    All,
    Errors,
    Warnings,
}

/// Active session origin filter on Tab `[9] Logs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogSessionFilter {
    #[default]
    All,
    CurrentSession,
    History,
}

/// Active focus pane inside master-detail views (`w` toggles between them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FocusPane {
    #[default]
    Master,
    Inspector,
}

/// Sort column for Monitor -> Top Processes (`o` cycles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessSort {
    #[default]
    Cpu,
    Memory,
    Pid,
}

/// Sort field for Tools -> Apps (`o` cycles, `O` toggles ascending/descending).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppSortBy {
    #[default]
    Name,
    Size,
    InstallDate,
    Source,
}

/// Sort field for Standard Cleanup (`Items`, `OS Traces`, `External Volume`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CleanupSortBy {
    #[default]
    Size,
    Name,
    Risk,
    Category,
}

impl CleanupSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Name, Self::Risk, Self::Category];

    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Name,
            Self::Name => Self::Risk,
            Self::Risk => Self::Category,
            Self::Category => Self::Size,
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size)
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Size => tr_pick(lang, "Size", "Dung lượng"),
            Self::Name => tr_pick(lang, "Name", "Tên"),
            Self::Risk => tr_pick(lang, "Risk", "Rủi ro"),
            Self::Category => tr_pick(lang, "Category", "Nhóm"),
        }
    }

    pub fn label_for_os_traces(self, lang: Language) -> &'static str {
        match self {
            Self::Category => tr_pick(lang, "Kind", "Loại"),
            _ => self.label(lang),
        }
    }
}

/// Sort field for `[2] Cleaner -> Domain Privacy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainSortBy {
    #[default]
    Size,
    Domain,
    Browser,
    Cookies,
}

impl DomainSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Domain, Self::Browser, Self::Cookies];

    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Domain,
            Self::Domain => Self::Browser,
            Self::Browser => Self::Cookies,
            Self::Cookies => Self::Size,
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::Cookies)
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Size => tr_pick(lang, "Size", "Dung lượng"),
            Self::Domain => tr_pick(lang, "Domain", "Tên miền"),
            Self::Browser => tr_pick(lang, "Browser", "Trình duyệt"),
            Self::Cookies => tr_pick(lang, "Cookies", "Cookie"),
        }
    }
}

/// Sort field for `[2] Cleaner -> Cloud Storage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CloudSortBy {
    #[default]
    Size,
    Name,
    Provider,
    Status,
}

impl CloudSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Name, Self::Provider, Self::Status];

    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Name,
            Self::Name => Self::Provider,
            Self::Provider => Self::Status,
            Self::Status => Self::Size,
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size)
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Size => tr_pick(lang, "Size", "Dung lượng"),
            Self::Name => tr_pick(lang, "Name", "Tên"),
            Self::Provider => tr_pick(lang, "Provider", "Nhà cung cấp"),
            Self::Status => tr_pick(lang, "Status", "Trạng thái"),
        }
    }
}

/// Sort field for `[3] Developer Cleanup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DevSortBy {
    #[default]
    Size,
    Name,
    Risk,
    Ecosystem,
}

impl DevSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Name, Self::Risk, Self::Ecosystem];

    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Name,
            Self::Name => Self::Risk,
            Self::Risk => Self::Ecosystem,
            Self::Ecosystem => Self::Size,
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size)
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Size => tr_pick(lang, "Size", "Dung lượng"),
            Self::Name => tr_pick(lang, "Name", "Tên"),
            Self::Risk => tr_pick(lang, "Risk", "Rủi ro"),
            Self::Ecosystem => tr_pick(lang, "Ecosystem", "Hệ sinh thái"),
        }
    }
}

/// Sort field for `[8] Tools -> Orphans` (Orphaned App Data).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OrphanSortBy {
    #[default]
    Size,
    Confidence,
    Name,
    Kind,
}

impl OrphanSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Confidence, Self::Name, Self::Kind];

    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Confidence,
            Self::Confidence => Self::Name,
            Self::Name => Self::Kind,
            Self::Kind => Self::Size,
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::Confidence)
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Size => tr_pick(lang, "Size", "Dung lượng"),
            Self::Confidence => tr_pick(lang, "Confidence", "Độ tin cậy"),
            Self::Name => tr_pick(lang, "Name", "Tên"),
            Self::Kind => tr_pick(lang, "Kind", "Loại"),
        }
    }
}

/// File category filter for `[4] Disk -> Large & Old Files`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LargeFileCategory {
    Archives,
    Videos,
    DiskImages,
    VirtualMachines,
    ModelsData,
    Other,
}

impl LargeFileCategory {
    pub const ALL: [Self; 6] = [
        Self::Archives,
        Self::Videos,
        Self::DiskImages,
        Self::VirtualMachines,
        Self::ModelsData,
        Self::Other,
    ];

    pub fn classify(path: &Path) -> Self {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        match ext.as_str() {
            "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "7z" | "rar" => Self::Archives,
            "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" | "flv" => Self::Videos,
            "iso" | "dmg" | "img" | "pkg" | "msi" | "appimage" | "deb" | "rpm" => Self::DiskImages,
            "vhd" | "vhdx" | "qcow2" | "vmdk" | "vdi" | "ova" | "ovf" => Self::VirtualMachines,
            "gguf" | "onnx" | "safetensors" | "pt" | "pth" | "bin" | "parquet" | "sqlite"
            | "db" | "npy" | "npz" => Self::ModelsData,
            _ => Self::Other,
        }
    }

    pub fn next_opt(current: Option<Self>) -> Option<Self> {
        match current {
            None => Some(Self::Archives),
            Some(Self::Archives) => Some(Self::Videos),
            Some(Self::Videos) => Some(Self::DiskImages),
            Some(Self::DiskImages) => Some(Self::VirtualMachines),
            Some(Self::VirtualMachines) => Some(Self::ModelsData),
            Some(Self::ModelsData) => Some(Self::Other),
            Some(Self::Other) => None,
        }
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Archives => "gui.disk.cat_archives",
            Self::Videos => "gui.disk.cat_videos",
            Self::DiskImages => "gui.disk.cat_disk_images",
            Self::VirtualMachines => "gui.disk.cat_vms",
            Self::ModelsData => "gui.disk.cat_models_data",
            Self::Other => "gui.disk.cat_other",
        }
    }
}

/// Sort field for `[4] Disk -> Large & Old Files`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LargeSortBy {
    #[default]
    Size,
    Age,
    Name,
    Category,
}

impl LargeSortBy {
    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Age,
            Self::Age => Self::Name,
            Self::Name => Self::Category,
            Self::Category => Self::Size,
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::Age)
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "cleaner.size",
            Self::Age => "disk.age_days",
            Self::Name => "gui.disk.col_name_path",
            Self::Category => "logs.field_category",
        }
    }
}

/// Active subview within Tab `[7] Monitor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MonitorSubView {
    #[default]
    Overview,
    Bandwidth,
    Sensors,
    Boot,
    NetworkIntel,
    TriggersLocks,
    JunkRadar,
}

impl MonitorSubView {
    pub const ALL: [Self; 7] = [
        Self::Overview,
        Self::Bandwidth,
        Self::Sensors,
        Self::Boot,
        Self::NetworkIntel,
        Self::TriggersLocks,
        Self::JunkRadar,
    ];

    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => matches!(self, Self::Overview | Self::Bandwidth | Self::Sensors),
        }
    }

    pub fn visible_list(mode: UiMode) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|v| v.visible_in(mode))
            .collect()
    }
}

/// Active subview within Tab `[8] Agents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentsSubView {
    #[default]
    Agents,
    UsageCost,
    McpSecurity,
    FlightRecorder,
    Proposals,
    JunkRadar,
}

impl AgentsSubView {
    pub const ALL: [Self; 6] = [
        Self::Agents,
        Self::UsageCost,
        Self::McpSecurity,
        Self::FlightRecorder,
        Self::Proposals,
        Self::JunkRadar,
    ];

    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => matches!(self, Self::Agents | Self::UsageCost),
        }
    }

    pub fn visible_list(mode: UiMode) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|v| v.visible_in(mode))
            .collect()
    }
}

/// Active section in the global `[L]` / `F9` `Logs & Jobs` overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogsJobsOverlayTab {
    #[default]
    Logs,
    Jobs,
}

/// Severity level for the transient status banner in the Mini-HUD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusLevel {
    Info,
    Success,
    Warning,
    Error,
}

/// Transient notification banner displayed in the footer Mini-HUD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBanner {
    pub level: StatusLevel,
    pub message: String,
}

/// Confirmed action pending user approval inside [`ConfirmModal`].
#[derive(Debug, Clone)]
pub enum ConfirmAction {
    CleanSelected,
    CleanExplicitItems {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanLargeFiles {
        items: Vec<BasketItem>,
    },
    ApplyWinapp2Import {
        path: PathBuf,
    },
    OptimizeGitRepos {
        targets: Vec<broomie_core::cleaners::GitRepoOptimizeRequest>,
    },
    CompactWslVhdx {
        distros: Vec<String>,
    },
    ApplyFilenameSanitize {
        report: Box<FilenameSanitizeReport>,
    },
    CleanDuplicatesAndHygiene,
    ReapAgent(ReapAction),
    RewindAgentFlightSession {
        session_id: String,
        terminate_agent: bool,
    },
    IsolateMcpFirewallSubtree {
        server_name: String,
        mcp_pid: u32,
    },
    DeduplicateWorktreeReflinks {
        repo_root: Option<PathBuf>,
    },
    ApplySignedCleanupProposal {
        proposal_hash: String,
        uri: String,
        item_count: usize,
    },
    InstallHelperService,
    UninstallHelperService,
    MigrateMcpSecretToKeychain {
        config_path: PathBuf,
        server_name: String,
        env_var: String,
        dry_run: bool,
    },
    // v0.13.0 confirmations
    QuitBlockingAndRetry {
        failed_operation: String,
        targets: Vec<QuitProcessTarget>,
        lock_report: Box<FileLockReport>,
    },
    SleepApp {
        app_id: String,
        display_name: String,
        pids: Vec<u32>,
        unit_names: Vec<String>,
    },
    RunBatchSilentUninstall {
        items: Vec<BatchUninstallItem>,
        dry_run: bool,
    },
    WipeFreeSpace {
        target_dir: PathBuf,
        max_bytes: Option<u64>,
        zero_fill: bool,
    },
    RestoreQuarantinedFile {
        entry_id: String,
        original_path: PathBuf,
    },
    PurgeQuarantinedFile {
        entry_id: String,
    },
    QuarantineFile {
        path: PathBuf,
        reason: String,
        rule_id: String,
        severity: String,
    },
    UninstallApp {
        identifier: String,
        remnants_only: bool,
    },
    ApplyOptimization(Box<OptimizationRecommendation>),
    ApplySmartCareSafe,
    UpdateAvailablePrompt,
    ApplyUpdate,
    ForceApplyUpdate,
    RecoveryUndoSession {
        session_id: String,
        item_ids: Vec<String>,
    },
    RecoveryEmptyTrash,
    RecoveryRestoreTrash {
        item_ids: Vec<String>,
        dest_dir: Option<PathBuf>,
    },
    RecoveryRestoreSnapshot {
        snapshot_id: String,
        rel_paths: Vec<PathBuf>,
        dest_dir: PathBuf,
    },
    RecoveryExport {
        session_id: String,
        candidate_ids: Vec<u64>,
        dest_dir: PathBuf,
        allow_unknown_destination: bool,
    },
    RecoveryDeleteSession {
        session_id: String,
    },
    RecoveryCreateImage {
        source_path: PathBuf,
        dest_img_path: PathBuf,
    },
    RecoveryOverrideFailingDrive {
        source_path: PathBuf,
    },
    DeduplicateZeroLoss {
        keep: PathBuf,
        targets: Vec<PathBuf>,
        action: DedupeAction,
    },
    CleanFactoryResetItems {
        app_name: String,
        items: Vec<CleanItem>,
    },
    CleanForcedUninstallItems {
        target: PathBuf,
        items: Vec<CleanItem>,
    },
    CleanSentinelLeftovers {
        event_id: i64,
        items: Vec<CleanItem>,
    },
    DedupeAiModelsReflink {
        keep: PathBuf,
        targets: Vec<PathBuf>,
    },
    CleanAiOrphans {
        items: Vec<CleanItem>,
    },
    CleanAgentStorage {
        items: Vec<CleanItem>,
    },
    CleanGitWorktrees {
        items: Vec<CleanItem>,
    },
    CleanOsTraces {
        items: Vec<CleanItem>,
    },
    FixSshKeyPermissions {
        path: PathBuf,
    },
    ScrubFileMetadata {
        paths: Vec<PathBuf>,
    },
    CleanCollectorBasket {
        items: Vec<BasketItem>,
    },
    CleanHiddenSpaceInsight {
        insight_id: String,
        action: HiddenSpaceInsightAction,
    },
    ApplyUniversalUpgrade,
    CreateDdrescueImage {
        source_path: PathBuf,
        image_path: PathBuf,
        mapfile_path: PathBuf,
        options: DdrescueOptions,
    },
    DeleteInstallTrace {
        id: String,
        app_name: String,
    },
    CleanInstallTraceItems {
        trace_id: String,
        app_name: String,
        items: Vec<CleanItem>,
    },
    RestoreVaultEntry {
        entry_id: String,
        original_path: PathBuf,
    },
    PruneVaultExpired,
    RepairMp4WithReference {
        broken_path: PathBuf,
        reference_path: PathBuf,
        output_path: PathBuf,
    },
    DeleteDiskSnapshot {
        id: String,
    },
    CleanBrokenAndBadExtensions {
        items: Vec<CleanItem>,
    },
    CleanExternalVolume {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanOrphanedAppData {
        items: Vec<CleanItem>,
    },
    RunHygieneProfile {
        profile_name: String,
        dry_run: bool,
    },
    SetTouchId {
        enabled: bool,
        dry_run: bool,
    },
    SlimUniversalApps {
        paths: Vec<PathBuf>,
        dry_run: bool,
    },
    ShutdownDaemon {
        graceful: bool,
    },
    // v0.14.0 gated actions
    RollbackSnapperSnapshot {
        config_name: String,
        snapshot_id: u64,
        dry_run: bool,
    },
    ExecuteEmergencyEvacuation {
        plan: Box<EmergencyEvacuationPlan>,
        dest_dir: PathBuf,
        allow_unknown_destination: bool,
        include_disk_image_fallback: bool,
        dry_run: bool,
    },
    ApplyRemoteUpgrade {
        hosts: Vec<String>,
        pre_hook: Option<String>,
        post_hook: Option<String>,
        dry_run: bool,
    },
    ApplyDdrescueFillMode {
        image_path: PathBuf,
        mapfile_path: PathBuf,
        marker: String,
        dry_run: bool,
    },
    RepairMp4Streaming {
        broken_path: PathBuf,
        reference_path: PathBuf,
        output_path: PathBuf,
        strategy: MdatStrategy,
        dry_run: bool,
    },
    StitchCameraVideoAcr {
        source_path: PathBuf,
        output_dir: PathBuf,
        options: AcrStitchOptions,
        unlocked_session_id: Option<String>,
    },
}

fn clean_items_eq(a: &[CleanItem], b: &[CleanItem]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.id == y.id && x.path == y.path && x.size_bytes == y.size_bytes)
}

impl PartialEq for ConfirmAction {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::CleanSelected, Self::CleanSelected)
            | (Self::CleanDuplicatesAndHygiene, Self::CleanDuplicatesAndHygiene)
            | (Self::ApplySmartCareSafe, Self::ApplySmartCareSafe)
            | (Self::UpdateAvailablePrompt, Self::UpdateAvailablePrompt)
            | (Self::ApplyUpdate, Self::ApplyUpdate)
            | (Self::ForceApplyUpdate, Self::ForceApplyUpdate)
            | (Self::RecoveryEmptyTrash, Self::RecoveryEmptyTrash) => true,
            (Self::CleanLargeFiles { items: ia }, Self::CleanLargeFiles { items: ib }) => ia == ib,
            (Self::ApplyWinapp2Import { path: pa }, Self::ApplyWinapp2Import { path: pb }) => {
                pa == pb
            }
            (Self::OptimizeGitRepos { targets: ta }, Self::OptimizeGitRepos { targets: tb }) => {
                ta.len() == tb.len()
                    && ta
                        .iter()
                        .zip(tb.iter())
                        .all(|(a, b)| a.repo_root == b.repo_root)
            }
            (Self::CompactWslVhdx { distros: da }, Self::CompactWslVhdx { distros: db }) => {
                da == db
            }
            (
                Self::ApplyFilenameSanitize { report: ra },
                Self::ApplyFilenameSanitize { report: rb },
            ) => ra.candidates.len() == rb.candidates.len(),
            (Self::ReapAgent(a), Self::ReapAgent(b)) => a == b,
            (
                Self::UninstallApp {
                    identifier: ia,
                    remnants_only: ra,
                },
                Self::UninstallApp {
                    identifier: ib,
                    remnants_only: rb,
                },
            ) => ia == ib && ra == rb,
            (Self::ApplyOptimization(a), Self::ApplyOptimization(b)) => a == b,
            (
                Self::RecoveryUndoSession {
                    session_id: sa,
                    item_ids: ia,
                },
                Self::RecoveryUndoSession {
                    session_id: sb,
                    item_ids: ib,
                },
            ) => sa == sb && ia == ib,
            (
                Self::RecoveryRestoreTrash {
                    item_ids: ia,
                    dest_dir: da,
                },
                Self::RecoveryRestoreTrash {
                    item_ids: ib,
                    dest_dir: db,
                },
            ) => ia == ib && da == db,
            (
                Self::RecoveryRestoreSnapshot {
                    snapshot_id: sa,
                    rel_paths: ra,
                    dest_dir: da,
                },
                Self::RecoveryRestoreSnapshot {
                    snapshot_id: sb,
                    rel_paths: rb,
                    dest_dir: db,
                },
            ) => sa == sb && ra == rb && da == db,
            (
                Self::RecoveryExport {
                    session_id: sa,
                    candidate_ids: ca,
                    dest_dir: da,
                    allow_unknown_destination: ua,
                },
                Self::RecoveryExport {
                    session_id: sb,
                    candidate_ids: cb,
                    dest_dir: db,
                    allow_unknown_destination: ub,
                },
            ) => sa == sb && ca == cb && da == db && ua == ub,
            (
                Self::RecoveryDeleteSession { session_id: a },
                Self::RecoveryDeleteSession { session_id: b },
            ) => a == b,
            (
                Self::RecoveryCreateImage {
                    source_path: sa,
                    dest_img_path: da,
                },
                Self::RecoveryCreateImage {
                    source_path: sb,
                    dest_img_path: db,
                },
            ) => sa == sb && da == db,
            (
                Self::RecoveryOverrideFailingDrive { source_path: a },
                Self::RecoveryOverrideFailingDrive { source_path: b },
            ) => a == b,
            (
                Self::DeduplicateZeroLoss {
                    keep: ka,
                    targets: ta,
                    action: aa,
                },
                Self::DeduplicateZeroLoss {
                    keep: kb,
                    targets: tb,
                    action: ab,
                },
            ) => ka == kb && ta == tb && aa == ab,
            (
                Self::CleanFactoryResetItems {
                    app_name: na,
                    items: ia,
                },
                Self::CleanFactoryResetItems {
                    app_name: nb,
                    items: ib,
                },
            ) => na == nb && clean_items_eq(ia, ib),
            (
                Self::CleanForcedUninstallItems {
                    target: ta,
                    items: ia,
                },
                Self::CleanForcedUninstallItems {
                    target: tb,
                    items: ib,
                },
            ) => ta == tb && clean_items_eq(ia, ib),
            (
                Self::CleanSentinelLeftovers {
                    event_id: ea,
                    items: ia,
                },
                Self::CleanSentinelLeftovers {
                    event_id: eb,
                    items: ib,
                },
            ) => ea == eb && clean_items_eq(ia, ib),
            (
                Self::DedupeAiModelsReflink {
                    keep: ka,
                    targets: ta,
                },
                Self::DedupeAiModelsReflink {
                    keep: kb,
                    targets: tb,
                },
            ) => ka == kb && ta == tb,
            (Self::CleanAiOrphans { items: ia }, Self::CleanAiOrphans { items: ib })
            | (Self::CleanAgentStorage { items: ia }, Self::CleanAgentStorage { items: ib })
            | (Self::CleanGitWorktrees { items: ia }, Self::CleanGitWorktrees { items: ib })
            | (Self::CleanOsTraces { items: ia }, Self::CleanOsTraces { items: ib }) => {
                clean_items_eq(ia, ib)
            }
            (Self::FixSshKeyPermissions { path: pa }, Self::FixSshKeyPermissions { path: pb }) => {
                pa == pb
            }
            (Self::ScrubFileMetadata { paths: pa }, Self::ScrubFileMetadata { paths: pb }) => {
                pa == pb
            }
            (
                Self::CleanCollectorBasket { items: ia },
                Self::CleanCollectorBasket { items: ib },
            ) => ia == ib,
            (Self::ApplyUniversalUpgrade, Self::ApplyUniversalUpgrade) => true,
            (
                Self::CreateDdrescueImage {
                    source_path: sa,
                    image_path: ia,
                    mapfile_path: ma,
                    options: oa,
                },
                Self::CreateDdrescueImage {
                    source_path: sb,
                    image_path: ib,
                    mapfile_path: mb,
                    options: ob,
                },
            ) => sa == sb && ia == ib && ma == mb && oa == ob,
            (
                Self::DeleteInstallTrace {
                    id: ia,
                    app_name: aa,
                },
                Self::DeleteInstallTrace {
                    id: ib,
                    app_name: ab,
                },
            ) => ia == ib && aa == ab,
            (
                Self::CleanInstallTraceItems {
                    trace_id: ta,
                    app_name: aa,
                    items: ia,
                },
                Self::CleanInstallTraceItems {
                    trace_id: tb,
                    app_name: ab,
                    items: ib,
                },
            ) => ta == tb && aa == ab && clean_items_eq(ia, ib),
            (
                Self::RestoreVaultEntry {
                    entry_id: ea,
                    original_path: pa,
                },
                Self::RestoreVaultEntry {
                    entry_id: eb,
                    original_path: pb,
                },
            ) => ea == eb && pa == pb,
            (Self::PruneVaultExpired, Self::PruneVaultExpired) => true,
            (
                Self::RepairMp4WithReference {
                    broken_path: broken_a,
                    reference_path: ref_a,
                    output_path: out_a,
                },
                Self::RepairMp4WithReference {
                    broken_path: broken_b,
                    reference_path: ref_b,
                    output_path: out_b,
                },
            ) => broken_a == broken_b && ref_a == ref_b && out_a == out_b,
            (Self::DeleteDiskSnapshot { id: a }, Self::DeleteDiskSnapshot { id: b }) => a == b,
            (
                Self::CleanBrokenAndBadExtensions { items: a },
                Self::CleanBrokenAndBadExtensions { items: b },
            )
            | (Self::CleanOrphanedAppData { items: a }, Self::CleanOrphanedAppData { items: b }) => {
                clean_items_eq(a, b)
            }
            (
                Self::CleanExternalVolume {
                    items: ia,
                    mode: ma,
                },
                Self::CleanExternalVolume {
                    items: ib,
                    mode: mb,
                },
            ) => ma == mb && clean_items_eq(ia, ib),
            (
                Self::RunHygieneProfile {
                    profile_name: pa,
                    dry_run: da,
                },
                Self::RunHygieneProfile {
                    profile_name: pb,
                    dry_run: db,
                },
            ) => pa == pb && da == db,
            (
                Self::SetTouchId {
                    enabled: ea,
                    dry_run: da,
                },
                Self::SetTouchId {
                    enabled: eb,
                    dry_run: db,
                },
            ) => ea == eb && da == db,
            (
                Self::SlimUniversalApps {
                    paths: pa,
                    dry_run: da,
                },
                Self::SlimUniversalApps {
                    paths: pb,
                    dry_run: db,
                },
            ) => pa == pb && da == db,
            (Self::ShutdownDaemon { graceful: a }, Self::ShutdownDaemon { graceful: b }) => a == b,
            (
                Self::RewindAgentFlightSession {
                    session_id: sa,
                    terminate_agent: ta,
                },
                Self::RewindAgentFlightSession {
                    session_id: sb,
                    terminate_agent: tb,
                },
            ) => sa == sb && ta == tb,
            (
                Self::IsolateMcpFirewallSubtree {
                    server_name: sa,
                    mcp_pid: pa,
                },
                Self::IsolateMcpFirewallSubtree {
                    server_name: sb,
                    mcp_pid: pb,
                },
            ) => sa == sb && pa == pb,
            (
                Self::DeduplicateWorktreeReflinks { repo_root: a },
                Self::DeduplicateWorktreeReflinks { repo_root: b },
            ) => a == b,
            (
                Self::ApplySignedCleanupProposal {
                    proposal_hash: ha,
                    uri: ua,
                    item_count: ca,
                },
                Self::ApplySignedCleanupProposal {
                    proposal_hash: hb,
                    uri: ub,
                    item_count: cb,
                },
            ) => ha == hb && ua == ub && ca == cb,
            (Self::InstallHelperService, Self::InstallHelperService)
            | (Self::UninstallHelperService, Self::UninstallHelperService) => true,
            (
                Self::MigrateMcpSecretToKeychain {
                    config_path: ca,
                    server_name: sa,
                    env_var: ea,
                    dry_run: da,
                },
                Self::MigrateMcpSecretToKeychain {
                    config_path: cb,
                    server_name: sb,
                    env_var: eb,
                    dry_run: db,
                },
            ) => ca == cb && sa == sb && ea == eb && da == db,
            (
                Self::QuitBlockingAndRetry {
                    failed_operation: fa,
                    targets: ta,
                    ..
                },
                Self::QuitBlockingAndRetry {
                    failed_operation: fb,
                    targets: tb,
                    ..
                },
            ) => fa == fb && ta == tb,
            (
                Self::SleepApp {
                    app_id: aa,
                    display_name: da,
                    pids: pa,
                    unit_names: ua,
                },
                Self::SleepApp {
                    app_id: ab,
                    display_name: db,
                    pids: pb,
                    unit_names: ub,
                },
            ) => aa == ab && da == db && pa == pb && ua == ub,
            (
                Self::RunBatchSilentUninstall {
                    items: ia,
                    dry_run: da,
                },
                Self::RunBatchSilentUninstall {
                    items: ib,
                    dry_run: db,
                },
            ) => ia == ib && da == db,
            (
                Self::WipeFreeSpace {
                    target_dir: ta,
                    max_bytes: ma,
                    zero_fill: za,
                },
                Self::WipeFreeSpace {
                    target_dir: tb,
                    max_bytes: mb,
                    zero_fill: zb,
                },
            ) => ta == tb && ma == mb && za == zb,
            (
                Self::RestoreQuarantinedFile {
                    entry_id: ea,
                    original_path: pa,
                },
                Self::RestoreQuarantinedFile {
                    entry_id: eb,
                    original_path: pb,
                },
            ) => ea == eb && pa == pb,
            (
                Self::PurgeQuarantinedFile { entry_id: ea },
                Self::PurgeQuarantinedFile { entry_id: eb },
            ) => ea == eb,
            (
                Self::QuarantineFile {
                    path: pa,
                    reason: ra,
                    rule_id: ria,
                    severity: sa,
                },
                Self::QuarantineFile {
                    path: pb,
                    reason: rb,
                    rule_id: rib,
                    severity: sb,
                },
            ) => pa == pb && ra == rb && ria == rib && sa == sb,
            (
                Self::RollbackSnapperSnapshot {
                    config_name: ca,
                    snapshot_id: sa,
                    dry_run: da,
                },
                Self::RollbackSnapperSnapshot {
                    config_name: cb,
                    snapshot_id: sb,
                    dry_run: db,
                },
            ) => ca == cb && sa == sb && da == db,
            (
                Self::ExecuteEmergencyEvacuation {
                    plan: pa,
                    dest_dir: da,
                    allow_unknown_destination: ua,
                    include_disk_image_fallback: ia,
                    dry_run: dra,
                },
                Self::ExecuteEmergencyEvacuation {
                    plan: pb,
                    dest_dir: db,
                    allow_unknown_destination: ub,
                    include_disk_image_fallback: ib,
                    dry_run: drb,
                },
            ) => pa == pb && da == db && ua == ub && ia == ib && dra == drb,
            (
                Self::ApplyRemoteUpgrade {
                    hosts: ha,
                    pre_hook: pra,
                    post_hook: poa,
                    dry_run: da,
                },
                Self::ApplyRemoteUpgrade {
                    hosts: hb,
                    pre_hook: prb,
                    post_hook: pob,
                    dry_run: db,
                },
            ) => ha == hb && pra == prb && poa == pob && da == db,
            (
                Self::ApplyDdrescueFillMode {
                    image_path: ia,
                    mapfile_path: ma,
                    marker: mka,
                    dry_run: da,
                },
                Self::ApplyDdrescueFillMode {
                    image_path: ib,
                    mapfile_path: mb,
                    marker: mkb,
                    dry_run: db,
                },
            ) => ia == ib && ma == mb && mka == mkb && da == db,
            (
                Self::RepairMp4Streaming {
                    broken_path: broken_a,
                    reference_path: ra,
                    output_path: oa,
                    strategy: sa,
                    dry_run: da,
                },
                Self::RepairMp4Streaming {
                    broken_path: broken_b,
                    reference_path: rb,
                    output_path: ob,
                    strategy: sb,
                    dry_run: db,
                },
            ) => broken_a == broken_b && ra == rb && oa == ob && sa == sb && da == db,
            (
                Self::StitchCameraVideoAcr {
                    source_path: sa,
                    output_dir: oa,
                    options: opa,
                    unlocked_session_id: ua,
                },
                Self::StitchCameraVideoAcr {
                    source_path: sb,
                    output_dir: ob,
                    options: opb,
                    unlocked_session_id: ub,
                },
            ) => sa == sb && oa == ob && opa == opb && ua == ub,
            (
                Self::CleanExplicitItems {
                    items: ia,
                    mode: ma,
                },
                Self::CleanExplicitItems {
                    items: ib,
                    mode: mb,
                },
            ) => ma == mb && clean_items_eq(ia, ib),
            (
                Self::CleanHiddenSpaceInsight {
                    insight_id: ia,
                    action: aa,
                },
                Self::CleanHiddenSpaceInsight {
                    insight_id: ib,
                    action: ab,
                },
            ) => ia == ib && aa == ab,
            _ => false,
        }
    }
}

impl Eq for ConfirmAction {}

/// Semantic action executed when a [`PromptModal`] submits text input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptAction {
    ExternalVolumeScanPath,
    CustomDiskRoot,
    SaveDiskSnapshotLabel,
    DiffDiskSnapshotIds,
    ProtectVaultFilePath,
    VaultRestoreDestPath {
        entry_id: String,
        original_path: PathBuf,
    },
    RecoveryCustomSourcePath,
    RecoveryHexOffset {
        source_path: PathBuf,
    },
    RecoveryExportDestPath,
    DdrescueMapfilePath {
        source_path: PathBuf,
        image_path: PathBuf,
    },
    RepairMp4BrokenPath,
    RepairMp4ReferencePath {
        broken_path: PathBuf,
    },
    RepairMp4OutputPath {
        broken_path: PathBuf,
        reference_path: PathBuf,
    },
    ImportCleanerMlPath,
    InstallCommunityRulePackPath {
        dry_run: bool,
    },
    DiffMachineBundleBaselinePath,
    ScrubMetadataPaths {
        dry_run: bool,
    },
    SlimUniversalAppsRoot,
    InstallBaselineLabel,
    InstallDiffAppName,
    AddExcludePath,
    AddWhitelistDomain,
    SetVaultQuotaMb,
    SetVaultRetentionDays,
    SetSmartCareQuietHours,
    SetVirusTotalApiKey,
    ExportCleanReportPath,
    ExportCleanupPlanPath,
    VerifyCleanupPlanPath,
    // v0.13.0 prompts
    EmitCleanupScriptPath,
    ImportWinapp2Path,
    WipeFreeSpaceDirPath,
    InspectFileLocksPath,
    ExportNetworkPcapPath,
    InspectNetworkPcapPath,
    QuarantineFilePath,
    AddTriggerRuleSpec,
    // v0.14.0 prompts
    RecoveryUnlockPassphrase {
        source_path: PathBuf,
        partition_offset: u64,
        partition_length: Option<u64>,
    },
    RecoveryDdrescueDomainMapPath,
    RecoveryDdrescueFillMarker {
        image_path: PathBuf,
        mapfile_path: PathBuf,
    },
    RecoveryKeywordSearchSpec,
    RecoverySnapperDiffSpec,
    RecoverySnapperRollbackId,
    RecoveryAcrStitchDir,
    RecoveryVirtualRaidSpec,
    RecoveryEvacuateMount,
    RecoveryEvacuateDest,
    MonitorEcmpTarget,
    MonitorRmaBundlePath,
    MonitorRemoteUpgradeHosts,
    DiskRemoteSshUri,
    VerifyMachineBundlePath,
    InstallDatasetPackSource {
        kind: DatasetPackKind,
    },
    AddCustomDiskHookSpec,
    SetPrometheusBindAddr,
}

/// Single-line text prompt overlay state.
#[derive(Clone)]
pub struct PromptModal {
    pub title: String,
    pub hint: String,
    pub input: Input,
    masked_secret: Zeroizing<String>,
    masked_cursor: usize,
    pub masked: bool,
    pub action: PromptAction,
}

impl std::fmt::Debug for PromptModal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptModal")
            .field("title", &self.title)
            .field("hint", &self.hint)
            .field(
                "input",
                if self.masked {
                    &"[REDACTED]" as &dyn std::fmt::Debug
                } else {
                    &self.input as &dyn std::fmt::Debug
                },
            )
            .field("masked", &self.masked)
            .field("action", &self.action)
            .finish()
    }
}

impl PromptModal {
    pub fn new(
        title: impl Into<String>,
        hint: impl Into<String>,
        initial_value: impl AsRef<str>,
        masked: bool,
        action: PromptAction,
    ) -> Self {
        let initial = initial_value.as_ref();
        if masked {
            let mut secret = Zeroizing::new(String::with_capacity(initial.len().max(128)));
            secret.push_str(initial);
            let cursor = secret.chars().count();
            Self {
                title: title.into(),
                hint: hint.into(),
                input: Input::default(),
                masked_secret: secret,
                masked_cursor: cursor,
                masked: true,
                action,
            }
        } else {
            Self {
                title: title.into(),
                hint: hint.into(),
                input: Input::from(initial),
                masked_secret: Zeroizing::new(String::new()),
                masked_cursor: 0,
                masked: false,
                action,
            }
        }
    }

    /// Returns the active text value for display/submission without leaking masked secrets into `tui_input`.
    pub fn value(&self) -> &str {
        if self.masked {
            self.masked_secret.as_str()
        } else {
            self.input.value()
        }
    }

    /// Returns the visual cursor column within the prompt input.
    pub fn visual_cursor(&self) -> usize {
        if self.masked {
            self.masked_cursor
        } else {
            self.input.visual_cursor()
        }
    }

    /// Handles a key event directly against the zeroized buffer when `self.masked` is true.
    pub fn handle_masked_key(&mut self, key: KeyEvent) {
        if !self.masked {
            return;
        }
        let char_len = self.masked_secret.chars().count();
        match key.code {
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.zeroize_masked_input();
            }
            KeyCode::Char('a') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.masked_cursor = 0;
            }
            KeyCode::Char('e') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.masked_cursor = char_len;
            }
            KeyCode::Home => {
                self.masked_cursor = 0;
            }
            KeyCode::End => {
                self.masked_cursor = char_len;
            }
            KeyCode::Left => {
                self.masked_cursor = self.masked_cursor.saturating_sub(1);
            }
            KeyCode::Right => {
                self.masked_cursor = (self.masked_cursor + 1).min(char_len);
            }
            KeyCode::Backspace => {
                if self.masked_cursor > 0 {
                    let target = self.masked_cursor - 1;
                    if let Some((byte_idx, _)) = self.masked_secret.char_indices().nth(target) {
                        self.masked_secret.remove(byte_idx);
                        self.masked_cursor = target;
                    }
                }
            }
            KeyCode::Delete => {
                if let Some((byte_idx, _)) =
                    self.masked_secret.char_indices().nth(self.masked_cursor)
                {
                    self.masked_secret.remove(byte_idx);
                }
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                    && !c.is_control() =>
            {
                let byte_idx = self
                    .masked_secret
                    .char_indices()
                    .nth(self.masked_cursor)
                    .map_or(self.masked_secret.len(), |(idx, _)| idx);
                self.masked_secret.insert(byte_idx, c);
                self.masked_cursor += 1;
            }
            _ => {}
        }
    }

    /// Moves the masked secret buffer out as `Zeroizing<String>` without making an unzeroized copy.
    pub fn take_masked_secret(&mut self) -> Zeroizing<String> {
        let taken = std::mem::replace(
            &mut self.masked_secret,
            Zeroizing::new(String::with_capacity(128)),
        );
        self.masked_cursor = 0;
        self.input.reset();
        taken
    }

    /// Overwrites and resets masked prompt input bytes (including spare capacity) so secrets are not left in memory.
    pub fn zeroize_masked_input(&mut self) {
        if self.masked {
            let cap = self.masked_secret.capacity();
            if cap > self.masked_secret.len() {
                let pad = cap - self.masked_secret.len();
                for _ in 0..pad {
                    self.masked_secret.push('\0');
                }
            }
            self.masked_secret.zeroize();
            self.masked_cursor = 0;
            self.input.reset();
        }
    }
}

impl Drop for PromptModal {
    fn drop(&mut self) {
        self.zeroize_masked_input();
    }
}

/// Discovered leftover item toggled inside the Uninstall Review modal.
#[derive(Debug, Clone)]
pub struct UninstallLeftoverChoice {
    pub remnant: AppRemnant,
    pub selected: bool,
    pub is_personal_data: bool,
}

/// Interactive leftover review & system-app guard state inside Uninstall confirmation.
#[derive(Debug, Clone)]
pub struct UninstallReviewState {
    pub app: InstalledApp,
    pub is_system_app: bool,
    pub system_app_reason: Option<String>,
    pub official_warning: Option<String>,
    pub scanning: bool,
    pub selected_idx: usize,
    pub scroll_offset: usize,
    pub leftovers: Vec<UninstallLeftoverChoice>,
}

impl UninstallReviewState {
    pub fn selected_paths(&self) -> Vec<PathBuf> {
        self.leftovers
            .iter()
            .filter(|item| item.selected)
            .map(|item| item.remnant.path.clone())
            .collect()
    }

    pub fn selected_leftover_totals(&self) -> (usize, u64) {
        self.leftovers
            .iter()
            .filter(|item| item.selected)
            .fold((0usize, 0u64), |(c, b), item| {
                (c + 1, b.saturating_add(item.remnant.size_bytes))
            })
    }
}

/// Rust `cargo sweep` cleanup age preset in `[3] Developer Cleanup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CargoSweepOption {
    #[default]
    Off,
    Days14,
    Days30,
    Days60,
}

impl CargoSweepOption {
    pub const ALL: [Self; 4] = [Self::Off, Self::Days14, Self::Days30, Self::Days60];

    pub const fn days(self) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Days14 => Some(14),
            Self::Days30 => Some(30),
            Self::Days60 => Some(60),
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Off => Self::Days14,
            Self::Days14 => Self::Days30,
            Self::Days30 => Self::Days60,
            Self::Days60 => Self::Off,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Off => tr_pick(lang, "Off", "Tắt"),
            Self::Days14 => tr_pick(lang, "14d", "14 ngày"),
            Self::Days30 => tr_pick(lang, "30d", "30 ngày"),
            Self::Days60 => tr_pick(lang, "60d", "60 ngày"),
        }
    }
}

/// Age filter on `[4] Disk -> Large/Old`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LargeAgeFilter {
    #[default]
    All,
    Days30,
    Days90,
    Days180,
    Days365,
}

impl LargeAgeFilter {
    pub const fn min_days(self) -> Option<u64> {
        match self {
            Self::All => None,
            Self::Days30 => Some(30),
            Self::Days90 => Some(90),
            Self::Days180 => Some(180),
            Self::Days365 => Some(365),
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Days30,
            Self::Days30 => Self::Days90,
            Self::Days90 => Self::Days180,
            Self::Days180 => Self::Days365,
            Self::Days365 => Self::All,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr_pick(lang, "Any Age", "Mọi tuổi"),
            Self::Days30 => ">30d",
            Self::Days90 => ">90d",
            Self::Days180 => ">180d",
            Self::Days365 => ">365d",
        }
    }
}

/// Execution-mode filter on `Junk Radar -> Audit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditModeFilter {
    #[default]
    All,
    DryRun,
    Live,
}

impl AuditModeFilter {
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::DryRun,
            Self::DryRun => Self::Live,
            Self::Live => Self::All,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr_pick(lang, "Mode: All", "Chế độ: Tất cả"),
            Self::DryRun => tr_pick(lang, "Mode: Dry-Run", "Chế độ: Chạy thử"),
            Self::Live => tr_pick(lang, "Mode: Live", "Chế độ: Thật"),
        }
    }
}

/// Outcome filter on `[7] Junk Radar -> Audit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditOutcomeFilter {
    #[default]
    All,
    Succeeded,
    Skipped,
    Failed,
}

impl AuditOutcomeFilter {
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Succeeded,
            Self::Succeeded => Self::Skipped,
            Self::Skipped => Self::Failed,
            Self::Failed => Self::All,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr_pick(lang, "Outcome: All", "Kết quả: Tất cả"),
            Self::Succeeded => tr_pick(lang, "Succeeded", "Thành công"),
            Self::Skipped => tr_pick(lang, "Skipped", "Bỏ qua"),
            Self::Failed => tr_pick(lang, "Failed", "Lỗi"),
        }
    }
}

/// Confidence filter on `[8] Tools -> Orphans`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OrphanConfidenceFilter {
    #[default]
    All,
    Definite,
    High,
    Medium,
    Low,
}

impl OrphanConfidenceFilter {
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::High,
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low => Self::Definite,
            Self::Definite => Self::All,
        }
    }

    pub fn matches(self, c: RemnantConfidence) -> bool {
        match self {
            Self::All => true,
            Self::Definite => c == RemnantConfidence::Definite,
            Self::High => c == RemnantConfidence::High,
            Self::Medium => c == RemnantConfidence::Medium,
            Self::Low => c == RemnantConfidence::Low,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr_pick(lang, "All", "Tất cả"),
            Self::Definite => tr(lang, "uninstaller.bcu_definite"),
            Self::High => tr(lang, "uninstaller.bcu_high"),
            Self::Medium => tr(lang, "uninstaller.bcu_medium"),
            Self::Low => tr(lang, "uninstaller.bcu_low"),
        }
    }
}

/// Filter on `[9] Apps & Upgrades -> Extensions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExtensionFilter {
    #[default]
    All,
    RiskyOnly,
    DisabledOnly,
}

impl ExtensionFilter {
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::RiskyOnly,
            Self::RiskyOnly => Self::DisabledOnly,
            Self::DisabledOnly => Self::All,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr_pick(lang, "All", "Tất cả"),
            Self::RiskyOnly => tr_pick(lang, "Risky", "Rủi ro cao"),
            Self::DisabledOnly => tr_pick(lang, "Disabled", "Đã tắt"),
        }
    }
}

/// Manager/Category filter on `[8] Tools -> Upgrades`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UpgradeManagerFilter {
    #[default]
    All,
    Os,
    Dev,
    Named(String),
}

/// Recoverability filter on `[R] Recovery -> DeepScan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecoverabilityFilter {
    #[default]
    All,
    HighOnly,
    PartialOrHigher,
}

impl RecoverabilityFilter {
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::HighOnly,
            Self::HighOnly => Self::PartialOrHigher,
            Self::PartialOrHigher => Self::All,
        }
    }

    pub fn matches(self, r: Recoverability) -> bool {
        match self {
            Self::All => true,
            Self::HighOnly => matches!(r, Recoverability::High),
            Self::PartialOrHigher => {
                matches!(r, Recoverability::High | Recoverability::Partial { .. })
            }
        }
    }

    pub fn as_core_str(self) -> Option<String> {
        match self {
            Self::All => None,
            Self::HighOnly => Some("high".to_string()),
            Self::PartialOrHigher => Some("partial".to_string()),
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr_pick(lang, "Recov: All", "Khôi phục: Tất cả"),
            Self::HighOnly => tr_pick(lang, "High Only", "Chỉ mức Cao"),
            Self::PartialOrHigher => tr_pick(lang, "High+Partial", "Cao+Một phần"),
        }
    }
}

/// Flattened visual row in `4: Disk -> Duplicates`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DupeListRow {
    GroupHeader {
        hash_hex: String,
        file_size: u64,
        copy_count: usize,
        wasted_bytes: u64,
        first_path: PathBuf,
        expanded: bool,
    },
    FileCopy {
        hash_hex: String,
        path: PathBuf,
        file_size: u64,
        copy_index: usize,
        total_copies: usize,
    },
}

/// Flattened row for the Perceptual Media Duplicates list in Tab `[4] Disk`.
#[derive(Debug, Clone)]
pub enum MediaDupeListRow {
    GroupHeader {
        group_key: String,
        kind: MediaKind,
        max_hamming_distance: u32,
        item_count: usize,
        wasted_bytes: u64,
        expanded: bool,
    },
    MediaFile {
        group_key: String,
        item: MediaItem,
    },
}

/// Confirmation dialog state.
#[derive(Debug, Clone)]
pub struct ConfirmModal {
    pub title: String,
    pub message: String,
    pub action: ConfirmAction,
}

/// Preflight safety inspection state attached to [`ConfirmAction::CleanCollectorBasket`].
#[derive(Debug, Clone, Default)]
pub struct BasketRiskReviewState {
    pub scanning: bool,
    pub reports: Vec<BasketItemRiskReport>,
    pub acknowledged: bool,
    pub error: Option<String>,
}

/// Pre-clean running-apps blocker dialog state.
#[derive(Debug, Clone)]
pub struct RunningAppsBlockerModal {
    pub report: ActiveCleanBlockersReport,
    pub pending_items: Vec<CleanItem>,
    pub mode: DeletionMode,
    pub selected_group: usize,
}

/// Live 5-second Trash Undo banner shown in the footer after moving items to Trash.
#[derive(Debug, Clone)]
pub struct TrashUndoBanner {
    pub session_id: String,
    pub item_ids: Vec<String>,
    pub count: usize,
    pub freed_bytes: u64,
    pub expires_at: Instant,
}

/// Flattened row inside `Recovery -> DeepScan` Virtual Tree mode.
#[derive(Debug, Clone)]
pub struct RecoveryVirtualTreeRow {
    pub virtual_path: String,
    pub name: String,
    pub depth: usize,
    pub is_dir: bool,
    pub expanded: bool,
    pub child_count: usize,
    pub size_bytes: u64,
    pub candidate_id: Option<u64>,
}

impl BasketRiskReviewState {
    /// Returns `true` when any staged item contains nested `.git`/`.env*` markers or hit scan truncation.
    pub fn has_nested_project_markers_or_truncated(&self) -> bool {
        self.reports
            .iter()
            .any(|r| r.has_nested_project_markers() || r.scan_truncated)
    }

    /// Returns `true` when at least one staged item is unconditionally hard-blocked.
    pub fn any_hard_blocked(&self) -> bool {
        self.reports.iter().any(|r| r.hard_blocked_reason.is_some())
    }

    /// Returns `true` when at least one staged item is a cloud-only dataless placeholder (`0 B` local).
    pub fn any_cloud_placeholder(&self) -> bool {
        self.reports.iter().any(|r| r.is_cloud_placeholder)
    }

    /// Returns `true` when every staged item in `items` is hard-blocked.
    pub fn all_hard_blocked(&self, items: &[BasketItem]) -> bool {
        !items.is_empty()
            && self.reports.len() == items.len()
            && self.reports.iter().all(|r| r.hard_blocked_reason.is_some())
    }

    /// Returns `true` when user acknowledgment is required before cleaning can proceed.
    pub fn requires_acknowledgment(&self) -> bool {
        self.has_nested_project_markers_or_truncated()
    }

    /// Looks up the preflight risk report matching `path`.
    pub fn report_for_path(&self, path: &Path) -> Option<&BasketItemRiskReport> {
        self.reports.iter().find(|r| r.path == path)
    }

    /// Returns `true` when preflight inspection succeeded without error and covers every `item`.
    pub fn is_ready_for(&self, items: &[BasketItem]) -> bool {
        !self.scanning
            && self.error.is_none()
            && !items.is_empty()
            && self.reports.len() == items.len()
            && items
                .iter()
                .all(|i| self.report_for_path(&i.path).is_some())
    }
}

/// Target operation guarded by [`ElevationModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationTarget {
    CleanBatch,
    Optimize(Box<OptimizationRecommendation>),
    TouchId { enabled: bool },
    Slim { paths: Vec<PathBuf> },
}

/// Elevation dialog state supporting inline sudo password entry and native OS prompt fallback.
#[derive(Clone)]
pub struct ElevationModal {
    pub target: ElevationTarget,
    pub item: CleanItem,
    pub plan: ElevationPlan,
    pub items: Vec<CleanItem>,
    pub elevated_items: Vec<(CleanItem, ElevationPlan)>,
    pub mode: DeletionMode,
    pub password_supported: bool,
    pub entering_password: bool,
    pub password: Zeroizing<String>,
    pub error_message: Option<String>,
    pub attempts: u8,
    pub submitting: bool,
    pub allow_permanent_for_elevated: bool,
}

impl std::fmt::Debug for ElevationModal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElevationModal")
            .field("target", &self.target)
            .field("item", &self.item)
            .field("plan", &self.plan)
            .field("items_len", &self.items.len())
            .field("elevated_items_len", &self.elevated_items.len())
            .field("mode", &self.mode)
            .field("password_supported", &self.password_supported)
            .field("entering_password", &self.entering_password)
            .field("password", &"[REDACTED]")
            .field("error_message", &self.error_message)
            .field("attempts", &self.attempts)
            .field("submitting", &self.submitting)
            .finish()
    }
}

impl ElevationModal {
    /// Creates an [`ElevationModal`] targeting a single elevation-locked item.
    pub fn for_single(item: CleanItem, plan: ElevationPlan, password_supported: bool) -> Self {
        Self::for_single_with_mode(item, plan, DeletionMode::Trash, password_supported, false)
    }

    /// Creates an [`ElevationModal`] targeting a single elevation-locked item with an explicit
    /// deletion mode and permanent-elevated consent flag.
    pub fn for_single_with_mode(
        item: CleanItem,
        plan: ElevationPlan,
        mode: DeletionMode,
        password_supported: bool,
        allow_permanent_for_elevated: bool,
    ) -> Self {
        let password_supported = password_supported && plan.sudo_stdin_command().is_some();
        Self {
            target: ElevationTarget::CleanBatch,
            items: vec![item.clone()],
            elevated_items: vec![(item.clone(), plan.clone())],
            item,
            plan,
            mode,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
            allow_permanent_for_elevated,
        }
    }

    /// Creates an [`ElevationModal`] for a selected batch (normal + elevated items).
    pub fn for_batch(items: Vec<CleanItem>, mode: DeletionMode, password_supported: bool) -> Self {
        let elevated_items: Vec<(CleanItem, ElevationPlan)> = items
            .iter()
            .filter_map(|i| i.requires_elevation.clone().map(|p| (i.clone(), p)))
            .collect();
        let password_supported = password_supported
            && !elevated_items.is_empty()
            && elevated_items
                .iter()
                .all(|(_, p)| p.sudo_stdin_command().is_some());
        let (item, plan) = if let Some(first) = elevated_items.first().cloned() {
            first
        } else {
            let fallback_item = items.first().cloned().unwrap_or_else(|| CleanItem {
                id: String::new(),
                cleaner_id: String::new(),
                label: String::new(),
                path: PathBuf::new(),
                allowed_root: None,
                size_bytes: 0,
                file_count: 0,
                category: CleanerCategory::System,
                risk: RiskLevel::Caution,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            });
            let fallback_plan = ElevationPlan {
                tool: ElevationTool::Sudo,
                command: String::new(),
                args: Vec::new(),
                description: String::new(),
                requires_tty: false,
                target_program: String::new(),
                target_args: Vec::new(),
                supports_password_stdin: false,
            };
            (fallback_item, fallback_plan)
        };
        Self {
            target: ElevationTarget::CleanBatch,
            item,
            plan,
            items,
            elevated_items,
            mode,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
            allow_permanent_for_elevated: false,
        }
    }

    /// Sets explicit user consent allowing non-trashable elevated items in Trash mode.
    #[must_use]
    pub fn with_allow_permanent_for_elevated(mut self, allow: bool) -> Self {
        self.allow_permanent_for_elevated = allow;
        self
    }

    /// Creates an [`ElevationModal`] targeting an elevated [`OptimizationRecommendation`].
    pub fn for_optimization(
        recommendation: OptimizationRecommendation,
        plan: ElevationPlan,
        password_supported: bool,
    ) -> Self {
        let password_supported = password_supported && plan.sudo_stdin_command().is_some();
        let placeholder_item = CleanItem {
            id: recommendation.id.clone(),
            cleaner_id: "optimizer".to_string(),
            label: recommendation.title.clone(),
            path: PathBuf::new(),
            allowed_root: None,
            size_bytes: 0,
            file_count: 0,
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: plan.target_program.clone(),
                args: plan.target_args.clone(),
            },
            selected_by_default: false,
            requires_elevation: Some(plan.clone()),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        Self {
            target: ElevationTarget::Optimize(Box::new(recommendation)),
            item: placeholder_item,
            plan,
            items: Vec::new(),
            elevated_items: Vec::new(),
            mode: DeletionMode::Trash,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
            allow_permanent_for_elevated: false,
        }
    }

    /// Creates an [`ElevationModal`] targeting macOS Touch ID sudo PAM setup.
    pub fn for_touchid(enabled: bool, plan: ElevationPlan, password_supported: bool) -> Self {
        let password_supported = password_supported && plan.sudo_stdin_command().is_some();
        let placeholder_item = CleanItem {
            id: "macos.touchid".to_string(),
            cleaner_id: "touchid".to_string(),
            label: if enabled {
                "Enable Touch ID for sudo (/etc/pam.d/sudo_local)".to_string()
            } else {
                "Disable Touch ID for sudo (/etc/pam.d/sudo_local)".to_string()
            },
            path: PathBuf::from("/etc/pam.d/sudo_local"),
            allowed_root: None,
            size_bytes: 0,
            file_count: 0,
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: plan.target_program.clone(),
                args: plan.target_args.clone(),
            },
            selected_by_default: false,
            requires_elevation: Some(plan.clone()),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        Self {
            target: ElevationTarget::TouchId { enabled },
            item: placeholder_item,
            plan,
            items: Vec::new(),
            elevated_items: Vec::new(),
            mode: DeletionMode::Trash,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
            allow_permanent_for_elevated: false,
        }
    }

    /// Creates an [`ElevationModal`] targeting macOS Universal App Slimming.
    pub fn for_slim(paths: Vec<PathBuf>, plan: ElevationPlan, password_supported: bool) -> Self {
        let password_supported = password_supported && plan.sudo_stdin_command().is_some();
        let first_path = paths.first().cloned().unwrap_or_default();
        let placeholder_item = CleanItem {
            id: "macos.slim".to_string(),
            cleaner_id: "slim".to_string(),
            label: format!("Slim {} Universal .app bundle(s)", paths.len()),
            path: first_path,
            allowed_root: None,
            size_bytes: 0,
            file_count: 0,
            category: CleanerCategory::App,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: plan.target_program.clone(),
                args: plan.target_args.clone(),
            },
            selected_by_default: false,
            requires_elevation: Some(plan.clone()),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        Self {
            target: ElevationTarget::Slim { paths },
            item: placeholder_item,
            plan,
            items: Vec::new(),
            elevated_items: Vec::new(),
            mode: DeletionMode::Trash,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
            allow_permanent_for_elevated: false,
        }
    }
}

/// Entry inside the `Ctrl+P` Command Palette.
#[derive(Debug, Clone)]
pub struct PaletteCommand {
    pub id: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub action: Action,
}

/// State of the searchable `Ctrl+P` Command Palette.
#[derive(Debug, Clone)]
pub struct CommandPaletteState {
    pub input: Input,
    pub selected: usize,
    pub commands: Vec<PaletteCommand>,
}

impl Default for CommandPaletteState {
    fn default() -> Self {
        Self::for_language(Language::En)
    }
}

impl CommandPaletteState {
    /// Builds a localized [`CommandPaletteState`] for the given [`Language`].
    pub fn for_language(lang: Language) -> Self {
        Self {
            input: Input::default(),
            selected: 0,
            commands: localized_palette_commands(lang),
        }
    }
}

fn localized_palette_commands(lang: Language) -> Vec<PaletteCommand> {
    vec![
        PaletteCommand {
            id: "scan.smart",
            label: tr(lang, "palette.scan_smart"),
            hint: "s",
            action: Action::TriggerScan,
        },
        PaletteCommand {
            id: "clean.selected",
            label: tr(lang, "palette.clean_selected"),
            hint: "c",
            action: Action::TriggerClean,
        },
        PaletteCommand {
            id: "clean.safe",
            label: tr(lang, "gui.cleaner.clean_safe"),
            hint: "F",
            action: Action::CleanSafeItems,
        },
        PaletteCommand {
            id: "select.safe",
            label: tr(lang, "palette.select_safe"),
            hint: "a",
            action: Action::SelectSafe,
        },
        PaletteCommand {
            id: "tab.dashboard",
            label: tr(lang, "palette.tab_dashboard"),
            hint: "1",
            action: Action::SelectTab(TabId::Dashboard),
        },
        PaletteCommand {
            id: "tab.cleaner",
            label: tr(lang, "palette.tab_cleaner"),
            hint: "2",
            action: Action::SelectTab(TabId::Cleaner),
        },
        PaletteCommand {
            id: "tab.dev",
            label: tr(lang, "palette.tab_dev"),
            hint: "3",
            action: Action::SelectTab(TabId::DevCaches),
        },
        PaletteCommand {
            id: "tab.disk",
            label: tr(lang, "palette.tab_disk"),
            hint: "4",
            action: Action::SelectTab(TabId::Disk),
        },
        PaletteCommand {
            id: "tab.dupes",
            label: tr(lang, "tab.dupes"),
            hint: "5",
            action: Action::SelectTab(TabId::Dupes),
        },
        PaletteCommand {
            id: "tab.recovery",
            label: tr(lang, "recovery.title"),
            hint: "6/R",
            action: Action::SelectTab(TabId::Recovery),
        },
        PaletteCommand {
            id: "tab.monitor",
            label: tr(lang, "palette.tab_monitor"),
            hint: "7",
            action: Action::SelectTab(TabId::Monitor),
        },
        PaletteCommand {
            id: "tab.agents",
            label: tr(lang, "palette.tab_agents"),
            hint: "8",
            action: Action::SelectTab(TabId::Agents),
        },
        PaletteCommand {
            id: "tab.radar",
            label: tr(lang, "palette.tab_radar"),
            hint: "",
            action: Action::SelectMonitorSubView(MonitorSubView::JunkRadar),
        },
        PaletteCommand {
            id: "tab.apps_upgrades",
            label: tr(lang, "tab.apps_upgrades"),
            hint: "9",
            action: Action::SelectTab(TabId::AppsUpgrades),
        },
        PaletteCommand {
            id: "tab.system_settings",
            label: tr(lang, "tab.system_settings"),
            hint: "0",
            action: Action::SelectTab(TabId::SystemSettings),
        },
        PaletteCommand {
            id: "overlay.logs_jobs",
            label: tr(lang, "tui.palette.open_logs_jobs"),
            hint: "L/F9",
            action: Action::ToggleLogsJobsOverlay,
        },
        PaletteCommand {
            id: "tab.update",
            label: tr(lang, "palette.tab_update"),
            hint: "",
            action: Action::SelectToolsSubView(ToolsSubView::Update),
        },
        PaletteCommand {
            id: "update.force",
            label: tr(lang, "update.force_btn"),
            hint: "F",
            action: Action::ForceUpdate,
        },
        PaletteCommand {
            id: "recovery.empty_trash",
            label: tr_pick(
                lang,
                "Empty OS Trash / Recycle Bin",
                "Dọn sạch Thùng rác HĐH",
            ),
            hint: "E",
            action: Action::RecoveryEmptyTrash,
        },
        PaletteCommand {
            id: "logs.copy_selected",
            label: tr_pick(
                lang,
                "Copy Selected Diagnostic Report",
                "Chép báo cáo chẩn đoán đã chọn",
            ),
            hint: "y",
            action: Action::CopyBugReport,
        },
        PaletteCommand {
            id: "logs.copy_all",
            label: tr_pick(
                lang,
                "Copy All Visible Diagnostic Logs",
                "Chép tất cả nhật ký đang hiển thị",
            ),
            hint: "Y",
            action: Action::CopyAllBugReports,
        },
        PaletteCommand {
            id: "logs.save_report",
            label: tr(lang, "logs.save_report"),
            hint: "e",
            action: Action::SaveDiagnosticReport,
        },
        PaletteCommand {
            id: "logs.clear",
            label: tr(lang, "palette.logs_clear"),
            hint: "x",
            action: Action::ClearDiagnosticLogs,
        },
        PaletteCommand {
            id: "toasts.dismiss",
            label: tr(lang, "palette.toasts_dismiss"),
            hint: "d",
            action: Action::DismissToasts,
        },
        PaletteCommand {
            id: "agents.reap_orphans",
            label: tr(lang, "palette.agents_reap_orphans"),
            hint: "R",
            action: Action::ReapAllOrphans,
        },
        PaletteCommand {
            id: "radar.snapshot",
            label: tr(lang, "palette.radar_snapshot"),
            hint: "n",
            action: Action::TakeSnapshot,
        },
        PaletteCommand {
            id: "radar.timer_install",
            label: tr(lang, "palette.radar_timer_install"),
            hint: "i",
            action: Action::InstallRadarTimer,
        },
        PaletteCommand {
            id: "radar.timer_uninstall",
            label: tr(lang, "palette.radar_timer_uninstall"),
            hint: "u",
            action: Action::UninstallRadarTimer,
        },
        PaletteCommand {
            id: "config.save",
            label: tr(lang, "palette.config_save"),
            hint: "S",
            action: Action::SaveConfig,
        },
        PaletteCommand {
            id: "hygiene.dev_sweep_toggle",
            label: tr(lang, "hygiene.palette_toggle"),
            hint: "n",
            action: Action::ToggleDevCacheSweepSchedule,
        },
        PaletteCommand {
            id: "hygiene.dev_sweep_run",
            label: tr(lang, "hygiene.palette_run"),
            hint: "p",
            action: Action::RunDevCacheSweep { dry_run: false },
        },
        PaletteCommand {
            id: "hygiene.dev_sweep_dry",
            label: tr(lang, "hygiene.palette_dry"),
            hint: "P",
            action: Action::RunDevCacheSweep { dry_run: true },
        },
        PaletteCommand {
            id: "ui.theme",
            label: tr(lang, "palette.ui_theme"),
            hint: "t",
            action: Action::CycleTheme,
        },
        PaletteCommand {
            id: "ui.lang",
            label: tr(lang, "palette.ui_lang"),
            hint: "L",
            action: Action::CycleLanguage,
        },
        PaletteCommand {
            id: "ui.icons",
            label: tr(lang, "palette.ui_icons"),
            hint: "I",
            action: Action::CycleIconSet,
        },
        PaletteCommand {
            id: "ui.focus",
            label: tr(lang, "palette.ui_focus"),
            hint: "w",
            action: Action::ToggleFocusPane,
        },
        PaletteCommand {
            id: "ui.help",
            label: tr(lang, "palette.ui_help"),
            hint: "?",
            action: Action::ToggleHelp,
        },
        PaletteCommand {
            id: "tools.sentinel_toggle",
            label: tr(lang, "palette.sentinel_toggle"),
            hint: "W",
            action: Action::ToggleSentinelService,
        },
        PaletteCommand {
            id: "tools.autostart_toggle",
            label: tr(lang, "palette.autostart_toggle"),
            hint: "",
            action: Action::ToggleAutoStart,
        },
        PaletteCommand {
            id: "disk.snapshot_save",
            label: tr(lang, "snapshot.save"),
            hint: "n",
            action: Action::SaveDiskSnapshot,
        },
        PaletteCommand {
            id: "disk.snapshot_list",
            label: tr(lang, "snapshot.list"),
            hint: "",
            action: Action::ListDiskSnapshots,
        },
        PaletteCommand {
            id: "disk.snapshot_diff",
            label: tr(lang, "snapshot.diff"),
            hint: "D",
            action: Action::DiffDiskSnapshots,
        },
        PaletteCommand {
            id: "disk.snapshot_export",
            label: tr(lang, "snapshot.export_ncdu"),
            hint: "E",
            action: Action::ExportDiskSnapshotNcdu,
        },
        PaletteCommand {
            id: "plan.generate",
            label: tr(lang, "plan.title"),
            hint: "P",
            action: Action::GenerateCleanupPlan,
        },
        PaletteCommand {
            id: "cleaner.os_traces",
            label: tr(lang, "privacy.os_traces"),
            hint: "x",
            action: Action::ScanOsTraces,
        },
        PaletteCommand {
            id: "cleaner.sort_cycle",
            label: tr_pick(
                lang,
                "Cleaner: Cycle Sort (Size / Name / Risk / Category)",
                "Dọn dẹp: Đổi sắp xếp (Dung lượng / Tên / Rủi ro / Nhóm)",
            ),
            hint: "o",
            action: Action::CycleCleanupSort,
        },
        PaletteCommand {
            id: "cleaner.sort_dir",
            label: tr_pick(
                lang,
                "Cleaner: Toggle Sort Direction (Asc/Desc)",
                "Dọn dẹp: Đổi chiều sắp xếp (Tăng/Giảm)",
            ),
            hint: "O",
            action: Action::ToggleCleanupSortDir,
        },
        PaletteCommand {
            id: "cleaner.sort_size",
            label: tr_pick(
                lang,
                "Cleaner: Sort by Size (Largest First)",
                "Dọn dẹp: Sắp xếp theo Dung lượng (Lớn nhất trước)",
            ),
            hint: "",
            action: Action::SortCleanupBySize,
        },
        PaletteCommand {
            id: "dev.sort_cycle",
            label: tr_pick(
                lang,
                "Developer Cleanup: Cycle Sort (Size / Name / Risk / Ecosystem)",
                "Dọn dẹp Developer: Đổi sắp xếp (Dung lượng / Tên / Rủi ro / Hệ)",
            ),
            hint: "o",
            action: Action::CycleDevSort,
        },
        PaletteCommand {
            id: "dev.sort_dir",
            label: tr_pick(
                lang,
                "Developer Cleanup: Toggle Sort Direction (Asc/Desc)",
                "Dọn dẹp Developer: Đổi chiều sắp xếp (Tăng/Giảm)",
            ),
            hint: "O",
            action: Action::ToggleDevSortDir,
        },
        PaletteCommand {
            id: "cleaner.sort_size",
            label: tr_pick(
                lang,
                "Cleaner: Sort by Size (Largest First)",
                "Dọn rác: Sắp xếp theo Dung lượng (Lớn nhất trước)",
            ),
            hint: "",
            action: Action::SetCleanerItemsSort(CleanupSortBy::Size),
        },
        PaletteCommand {
            id: "domains.sort_size",
            label: tr_pick(
                lang,
                "Browser Domains: Sort by Size (Largest First)",
                "Tên miền trình duyệt: Sắp xếp theo Dung lượng (Lớn nhất trước)",
            ),
            hint: "",
            action: Action::SetDomainSort(DomainSortBy::Size),
        },
        PaletteCommand {
            id: "dev.sort_size",
            label: tr_pick(
                lang,
                "Developer Cleanup: Sort by Size (Largest First)",
                "Dọn dẹp Developer: Sắp xếp theo Dung lượng (Lớn nhất trước)",
            ),
            hint: "",
            action: Action::SetDevSort(DevSortBy::Size),
        },
        PaletteCommand {
            id: "orphans.sort_cycle",
            label: tr_pick(
                lang,
                "Orphaned App Data: Cycle Sort (Size / Confidence / Name / Kind)",
                "Dữ liệu mồ côi: Đổi sắp xếp (Dung lượng / Độ tin cậy / Tên / Loại)",
            ),
            hint: "o",
            action: Action::CycleOrphanSort,
        },
        PaletteCommand {
            id: "orphans.sort_dir",
            label: tr_pick(
                lang,
                "Orphaned App Data: Toggle Sort Direction (Asc/Desc)",
                "Dữ liệu mồ côi: Đổi chiều sắp xếp (Tăng/Giảm)",
            ),
            hint: "O",
            action: Action::ToggleOrphanSortDir,
        },
        PaletteCommand {
            id: "orphans.sort_size",
            label: tr_pick(
                lang,
                "Orphaned App Data: Sort by Size (Largest First)",
                "Dữ liệu mồ côi: Sắp xếp theo Dung lượng (Lớn nhất trước)",
            ),
            hint: "",
            action: Action::SetOrphanSort(OrphanSortBy::Size),
        },
        PaletteCommand {
            id: "ai.models",
            label: tr(lang, "ai_models.title"),
            hint: "",
            action: Action::ScanAiModels,
        },
        PaletteCommand {
            id: "ai.dedupe",
            label: tr(lang, "ai_models.dedupe_reflink"),
            hint: "f",
            action: Action::DedupeAiModelsReflink,
        },
        PaletteCommand {
            id: "agent_store.scan",
            label: tr(lang, "agent_storage.title"),
            hint: "",
            action: Action::ScanAgentStorage,
        },
        PaletteCommand {
            id: "git.hygiene",
            label: tr(lang, "git_hygiene.title"),
            hint: "",
            action: Action::ScanGitHygiene,
        },
        PaletteCommand {
            id: "infra.mobile_sdk",
            label: tr(lang, "dev_infra.mobile_sdk"),
            hint: "",
            action: Action::ScanDevInfra,
        },
        PaletteCommand {
            id: "tools.persistence",
            label: tr(lang, "persistence.title"),
            hint: "",
            action: Action::AuditPersistence,
        },
        PaletteCommand {
            id: "recovery.unlock_volume",
            label: tr(lang, "unlock.title"),
            hint: "z",
            action: Action::RecoveryPromptUnlockVolume,
        },
        PaletteCommand {
            id: "recovery.macb_timeline",
            label: tr(lang, "forensics.macb_title"),
            hint: "B",
            action: Action::RecoveryBuildMacbTimeline,
        },
        PaletteCommand {
            id: "recovery.keyword_search",
            label: tr(lang, "forensics.keyword_title"),
            hint: "Q",
            action: Action::RecoveryPromptKeywordSearch,
        },
        PaletteCommand {
            id: "recovery.acr_stitch",
            label: tr(lang, "acr.title"),
            hint: "A",
            action: Action::RecoveryPromptAcrStitch,
        },
        PaletteCommand {
            id: "recovery.virtual_raid",
            label: tr(lang, "raid.title"),
            hint: "V",
            action: Action::RecoveryPromptVirtualRaid,
        },
        PaletteCommand {
            id: "recovery.evacuate_plan",
            label: tr(lang, "evac.wizard_title"),
            hint: "J",
            action: Action::RecoveryPromptEvacuationPlan,
        },
        PaletteCommand {
            id: "monitor.smart_story",
            label: tr(lang, "smart_story.title"),
            hint: "m",
            action: Action::ProbeSmartStoryAndBenchmark,
        },
        PaletteCommand {
            id: "monitor.ecmp_traceroute",
            label: tr(lang, "ecmp.title"),
            hint: "U",
            action: Action::PromptEcmpTraceroute,
        },
        PaletteCommand {
            id: "monitor.prometheus",
            label: tr(lang, "prometheus.title"),
            hint: "K",
            action: Action::PreviewPrometheusMetrics,
        },
        PaletteCommand {
            id: "disk.remote_ssh",
            label: tr(lang, "homelab.ssh_analyze_title"),
            hint: "U",
            action: Action::PromptRemoteDiskSsh,
        },
        PaletteCommand {
            id: "tools.persistence_hide_os",
            label: tr(lang, "persistence.hide_verified_os"),
            hint: "v",
            action: Action::TogglePersistenceHideVerifiedOs,
        },
        PaletteCommand {
            id: "tools.persistence_vt",
            label: tr(lang, "persistence.vt_lookup"),
            hint: "V",
            action: Action::LookupVirusTotalHash,
        },
        PaletteCommand {
            id: "tools.secret_audit",
            label: tr(lang, "privacy.secret_audit"),
            hint: "",
            action: Action::AuditSecretHygiene,
        },
        PaletteCommand {
            id: "tools.fix_ssh_perms",
            label: tr(lang, "privacy.fix_ssh_perms"),
            hint: "f",
            action: Action::FixSshKeyPermissions,
        },
        PaletteCommand {
            id: "tools.privacy_permissions",
            label: tr(lang, "privacy.permissions_audit"),
            hint: "",
            action: Action::AuditPrivacyPermissions,
        },
        PaletteCommand {
            id: "tools.scrub_metadata",
            label: tr(lang, "privacy.scrub_metadata"),
            hint: "x",
            action: Action::ScrubFileMetadata,
        },
        // v0.5.0 actions
        PaletteCommand {
            id: "disk.space_breakdown",
            label: tr(lang, "space_lens.breakdown_title"),
            hint: "v",
            action: Action::InspectVolumeSpaceBreakdown,
        },
        PaletteCommand {
            id: "disk.color_mode",
            label: tr(lang, "space_lens.color_by_type"),
            hint: "c",
            action: Action::CycleDiskColorMode,
        },
        PaletteCommand {
            id: "disk.basket_add",
            label: tr(lang, "space_lens.basket_add"),
            hint: "a",
            action: Action::BasketAddFocused,
        },
        PaletteCommand {
            id: "disk.basket_execute",
            label: tr(lang, "space_lens.basket_execute"),
            hint: "B",
            action: Action::BasketConfirmClean,
        },
        PaletteCommand {
            id: "disk.basket_clear",
            label: tr(lang, "space_lens.basket_clear"),
            hint: "X",
            action: Action::BasketClear,
        },
        PaletteCommand {
            id: "tools.upgrades",
            label: tr(lang, "upgrade.title"),
            hint: "",
            action: Action::OpenUpgradesSubView,
        },
        PaletteCommand {
            id: "tools.upgrade_preview",
            label: tr(lang, "upgrade.preview_plan"),
            hint: "r",
            action: Action::PlanUniversalUpgrade,
        },
        PaletteCommand {
            id: "tools.upgrade_apply",
            label: tr(lang, "upgrade.apply_ready"),
            hint: "Enter",
            action: Action::ApplyUniversalUpgrade,
        },
        PaletteCommand {
            id: "tools.bundle_export",
            label: tr(lang, "upgrade.bundle_export"),
            hint: "e",
            action: Action::ExportMachineBundle,
        },
        PaletteCommand {
            id: "recovery.ddrescue",
            label: tr(lang, "recovery.ddrescue.title"),
            hint: "D",
            action: Action::RecoveryCreateDdrescueImage,
        },
        PaletteCommand {
            id: "recovery.partitions_search",
            label: tr(lang, "recovery.partitions.search"),
            hint: "P",
            action: Action::RecoverySearchLostPartitions,
        },
        PaletteCommand {
            id: "recovery.partitions_scan",
            label: tr(lang, "recovery.partitions.virtual_scan"),
            hint: "v",
            action: Action::RecoveryScanSelectedPartition,
        },
        PaletteCommand {
            id: "monitor.bandwidth",
            label: tr(lang, "telemetry.bandwidth.title"),
            hint: "",
            action: Action::SelectMonitorSubView(MonitorSubView::Bandwidth),
        },
        PaletteCommand {
            id: "monitor.sensors",
            label: tr(lang, "telemetry.sensors.title"),
            hint: "",
            action: Action::SelectMonitorSubView(MonitorSubView::Sensors),
        },
        PaletteCommand {
            id: "monitor.boot",
            label: tr(lang, "telemetry.boot.title"),
            hint: "",
            action: Action::SelectMonitorSubView(MonitorSubView::Boot),
        },
        // v0.6.0 actions
        PaletteCommand {
            id: "analytics.space",
            label: tr(lang, "analytics.title"),
            hint: "",
            action: Action::RefreshSpaceAnalytics,
        },
        PaletteCommand {
            id: "smart_care.context",
            label: tr_pick(lang, "Smart Care Context", "Ngữ cảnh Smart Care"),
            hint: "",
            action: Action::EvaluateSmartCareContext,
        },
        PaletteCommand {
            id: "recovery.vault",
            label: tr(lang, "vault.title"),
            hint: "",
            action: Action::OpenRecoveryVault,
        },
        PaletteCommand {
            id: "tools.install_traces",
            label: tr(lang, "install_trace.title"),
            hint: "b",
            action: Action::OpenInstallTraces,
        },
        PaletteCommand {
            id: "tools.install_baseline",
            label: tr(lang, "install_trace.capture_before"),
            hint: "b",
            action: Action::CaptureInstallBaseline,
        },
        PaletteCommand {
            id: "tools.install_diff",
            label: tr(lang, "install_trace.diff_after"),
            hint: "D",
            action: Action::DiffInstallTrace,
        },
        PaletteCommand {
            id: "disk.pkg_lens",
            label: tr(lang, "pkg_lens.title"),
            hint: "P",
            action: Action::InspectPackageDiskOwnership,
        },
        PaletteCommand {
            id: "recovery.mp4_repair",
            label: tr(lang, "recovery.mp4_repair.title"),
            hint: "M",
            action: Action::RecoveryRepairMp4,
        },
        PaletteCommand {
            id: "elevation.lock_session",
            label: tr(lang, "elevation.session.lock_btn"),
            hint: "K",
            action: Action::ClearSessionElevationPassword,
        },
        PaletteCommand {
            id: "agents.sub_usage",
            label: tr_pick(
                lang,
                "Agents: Switch to Usage & Cost",
                "Coding Agent: Chuyển tới Chi phí & Token",
            ),
            hint: "",
            action: Action::SelectAgentsSubView(AgentsSubView::UsageCost),
        },
        PaletteCommand {
            id: "agents.sub_mcp",
            label: tr_pick(
                lang,
                "Agents: Switch to MCP Security",
                "Coding Agent: Chuyển tới Bảo mật MCP",
            ),
            hint: "",
            action: Action::SelectAgentsSubView(AgentsSubView::McpSecurity),
        },
        PaletteCommand {
            id: "recovery.vault_restore",
            label: tr(lang, "vault.restore"),
            hint: "Enter/c",
            action: Action::RecoveryVaultRestore,
        },
        // v0.13.0 actions
        PaletteCommand {
            id: "monitor.network_intel",
            label: tr(lang, "net_tm.title"),
            hint: "p 7",
            action: Action::SelectMonitorSubView(MonitorSubView::NetworkIntel),
        },
        PaletteCommand {
            id: "monitor.triggers_locks",
            label: tr(lang, "triggers.title"),
            hint: "p 8",
            action: Action::SelectMonitorSubView(MonitorSubView::TriggersLocks),
        },
        PaletteCommand {
            id: "monitor.app_groups",
            label: tr(lang, "app_group.view_apps"),
            hint: "g",
            action: Action::ToggleMonitorAppGroups,
        },
        PaletteCommand {
            id: "monitor.locks_inspect",
            label: tr(lang, "locks.title"),
            hint: "f",
            action: Action::PromptInspectFileLocks,
        },
        PaletteCommand {
            id: "monitor.probalance_run",
            label: tr(lang, "probalance.run_pass_btn"),
            hint: "P",
            action: Action::RunProBalancePass { dry_run: false },
        },
        PaletteCommand {
            id: "cleaner.emit_script",
            label: tr(lang, "cleaner.emit_script_btn"),
            hint: "K",
            action: Action::PromptEmitCleanupScript,
        },
        PaletteCommand {
            id: "cleaner.import_winapp2",
            label: tr(lang, "winapp2.import_btn"),
            hint: "Y",
            action: Action::PromptImportWinapp2Ini,
        },
        PaletteCommand {
            id: "cleaner.wipe_free",
            label: tr(lang, "cleaner.wipe_free_title"),
            hint: "W",
            action: Action::PromptWipeFreeSpace,
        },
        PaletteCommand {
            id: "security.pup_scan",
            label: tr(lang, "pup.title"),
            hint: "Z",
            action: Action::ScanPupThreats,
        },
        PaletteCommand {
            id: "apps.hunter_pick",
            label: tr(lang, "uninstaller.hunter_btn"),
            hint: "H",
            action: Action::PickWindowTarget,
        },
        PaletteCommand {
            id: "recovery.quarantine",
            label: tr(lang, "quarantine.title"),
            hint: "",
            action: Action::OpenQuarantineVault,
        },
        PaletteCommand {
            id: "ui.toggle_mode",
            label: tr(lang, "gui.palette.toggle_ui_mode"),
            hint: "F8",
            action: Action::ToggleUiMode,
        },
        PaletteCommand {
            id: "disk.snapshot_export_ncdu2",
            label: tr(lang, "snapshot.export_ncdu"),
            hint: "J",
            action: Action::ExportDiskSnapshotNcdu2,
        },
        PaletteCommand {
            id: "settings.datasets",
            label: tr(lang, "tui.settings.datasets"),
            hint: "",
            action: Action::SelectToolsSubView(ToolsSubView::Settings),
        },
    ]
}

/// Active subview within Tab `[2] Cleaner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CleanerSubView {
    #[default]
    Items,
    OsTraces,
    DomainPrivacy,
    CloudStorage,
    External,
}

/// Active category filter pill on `[2] Cleaner -> Items`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CleanerCategoryFilter {
    #[default]
    All,
    System,
    UserCache,
    Browser,
    App,
    Privacy,
    Installers,
}

/// Active protection filter on `[2] Cleaner -> Domain Privacy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainFilterMode {
    #[default]
    All,
    Protected,
    Unprotected,
    SuggestedLogins,
}

pub(crate) fn is_installer_clean_item(item: &CleanItem) -> bool {
    let lower = item.label.to_ascii_lowercase();
    item.cleaner_id.contains("installer")
        || lower.contains("installer")
        || lower.contains(".dmg")
        || lower.contains(".pkg")
}

/// Returns `true` if `item` belongs in the dedicated **User Cache** filter
/// (`~/Library/Caches/*`, `~/.cache/*` common user caches, and per-app cache entries).
pub fn is_user_cache_clean_item(item: &CleanItem) -> bool {
    if is_installer_clean_item(item) {
        return false;
    }
    if item.cleaner_id == "system.macos" {
        return item.id.starts_with("system.macos:cache_")
            || item.id.starts_with("system.macos:cache:")
            || item.label.starts_with("macOS Cache:");
    }
    if item.cleaner_id == "system.common" {
        return item.label == "Thumbnail Cache"
            || item.label == "Fontconfig Cache"
            || item.label.starts_with("User Cache:")
            || item.id.contains("thumbnails")
            || item.id.contains("fontconfig")
            || item.id.contains("user_cache");
    }
    if item.category == CleanerCategory::App {
        let lower_id = item.id.to_ascii_lowercase();
        let lower_label = item.label.to_ascii_lowercase();
        let path_str = item.path.to_string_lossy().to_ascii_lowercase();
        return lower_id.contains("cache")
            || lower_label.contains("cache")
            || path_str.contains("/caches/")
            || path_str.contains("\\caches\\")
            || path_str.contains("/.cache/")
            || path_str.contains("\\.cache\\");
    }
    false
}

/// Active ecosystem filter category on `[3] Developer Cleanup -> Caches`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DevEcosystem {
    Rust,
    Go,
    NodeJs,
    Python,
    Ruby,
    SwiftXcode,
    JavaJvm,
    BrewToolchains,
    DockerVm,
    AiAgents,
    CppZig,
    OtherLangs,
    Other,
}

impl DevEcosystem {
    /// All ecosystem categories in display order.
    pub const ALL: [Self; 13] = [
        Self::Rust,
        Self::Go,
        Self::NodeJs,
        Self::Python,
        Self::Ruby,
        Self::SwiftXcode,
        Self::JavaJvm,
        Self::BrewToolchains,
        Self::DockerVm,
        Self::AiAgents,
        Self::CppZig,
        Self::OtherLangs,
        Self::Other,
    ];

    /// Localization key in `broomie-i18n`.
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Rust => "dev.eco.rust",
            Self::Go => "dev.eco.go",
            Self::NodeJs => "dev.eco.nodejs",
            Self::Python => "dev.eco.python",
            Self::Ruby => "dev.eco.ruby",
            Self::SwiftXcode => "dev.eco.swift_xcode",
            Self::JavaJvm => "dev.eco.java_jvm",
            Self::BrewToolchains => "dev.eco.brew_toolchains",
            Self::DockerVm => "dev.eco.docker_vm",
            Self::AiAgents => "dev.eco.ai_agents",
            Self::CppZig => "dev.eco.cpp_zig",
            Self::OtherLangs => "dev.eco.other_langs",
            Self::Other => "dev.eco.other",
        }
    }

    /// Compact row tag suitable for 80-column tables.
    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::Go => "Go",
            Self::NodeJs => "Node",
            Self::Python => "Py",
            Self::Ruby => "Ruby",
            Self::SwiftXcode => "Swift",
            Self::JavaJvm => "JVM",
            Self::BrewToolchains => "Brew",
            Self::DockerVm => "Docker",
            Self::AiAgents => "AI",
            Self::CppZig => "C/Zig",
            Self::OtherLangs => "Lang",
            Self::Other => "Other",
        }
    }
}

const DEV_ECO_KEYWORDS: &[(DevEcosystem, &[&str])] = &[
    (
        DevEcosystem::SwiftXcode,
        &[
            "xcode",
            "swift",
            "cocoapods",
            "coresimulator",
            "devicesupport",
            "deriveddata",
            ".swiftpm",
        ],
    ),
    (
        DevEcosystem::JavaJvm,
        &["gradle", "maven", "android", ".m2", "jvm", "kotlin"],
    ),
    (DevEcosystem::Rust, &["cargo", "rust", "sccache"]),
    (
        DevEcosystem::Go,
        &[
            "gocache",
            "gomodcache",
            "go-build",
            "golangci-lint",
            "go build",
            "go module",
            "go scattered",
            "go/pkg/mod",
            "go\\pkg\\mod",
            "golang",
        ],
    ),
    (
        DevEcosystem::NodeJs,
        &[
            "node_modules",
            "npm",
            "pnpm",
            "yarn",
            "bun",
            "deno",
            "turbo",
            "next.js",
            ".next",
            "nuxt",
            "vite",
            "webpack",
            "parcel",
            "svelte",
            "playwright",
            "cypress",
            "corepack",
            "nx global",
            "/.nx",
            "/nx",
        ],
    ),
    (
        DevEcosystem::Python,
        &[
            "python",
            "pip",
            "uv ",
            "/uv",
            "pypoetry",
            "poetry",
            "conda",
            "micromamba",
            "ruff",
            "mypy",
            "pytest",
            "pre-commit",
            ".venv",
            "__pycache__",
            ".tox",
        ],
    ),
    (
        DevEcosystem::Ruby,
        &["ruby", "bundler", "rubygems", ".bundle", ".gem", "/gem"],
    ),
    (
        DevEcosystem::DockerVm,
        &[
            "docker",
            "podman",
            "colima",
            "orbstack",
            "lima",
            "utm",
            "parallels",
            "vmware",
            "wsl",
            "qemu",
        ],
    ),
    (
        DevEcosystem::AiAgents,
        &[
            "ollama",
            "huggingface",
            "hugging face",
            "lm-studio",
            "lm studio",
            "mlx",
            "llama.cpp",
            "gpt4all",
            "comfyui",
            "pytorch",
            "triton",
            "claude",
            "codex",
            "cursor",
            "opencode",
            "gemini",
            "windsurf",
            "aider",
            "copilot",
        ],
    ),
    (
        DevEcosystem::BrewToolchains,
        &[
            "homebrew", "brew", "mise", "nix", "asdf", "volta", "fnm", "rustup", "pyenv", "rbenv",
        ],
    ),
    (
        DevEcosystem::CppZig,
        &[
            "ccache",
            "bazel",
            "zig",
            "cmake",
            "ninja",
            "c/c++",
            "terraform",
        ],
    ),
    (
        DevEcosystem::OtherLangs,
        &[
            "nuget",
            ".net",
            "composer",
            "php",
            "dart",
            "flutter",
            ".pub-cache",
            "pub cache",
        ],
    ),
];

/// Classifies a Developer Cleanup item into its primary [`DevEcosystem`].
pub fn classify_dev_ecosystem(item: &CleanItem) -> DevEcosystem {
    let id = item.cleaner_id.as_str();
    match id {
        "dev.rust" | "dev.rust.sweep" => return DevEcosystem::Rust,
        "dev.go" => return DevEcosystem::Go,
        "dev.nodejs" => return DevEcosystem::NodeJs,
        "dev.python" => return DevEcosystem::Python,
        "dev.xcode" => return DevEcosystem::SwiftXcode,
        "dev.android_gradle" => return DevEcosystem::JavaJvm,
        "dev.docker" | "dev.vm_compact" => return DevEcosystem::DockerVm,
        "dev.ai_dev" | "agent.storage" => return DevEcosystem::AiAgents,
        "dev.mise" | "dev.homebrew" => return DevEcosystem::BrewToolchains,
        _ if id.starts_with("ai.") => return DevEcosystem::AiAgents,
        _ => {}
    }

    let hay = format!("{} {}", item.label, item.path.display()).to_ascii_lowercase();
    for &(eco, keywords) in DEV_ECO_KEYWORDS {
        if keywords.iter().any(|kw| hay.contains(kw)) {
            return eco;
        }
    }
    DevEcosystem::Other
}

/// Active subview within Tab `[3] Dev Caches`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DevSubView {
    #[default]
    Caches,
    AiModels,
    AgentStorage,
    GitHygiene,
    DevInfra,
}

impl DevSubView {
    pub const ALL: [Self; 5] = [
        Self::Caches,
        Self::AiModels,
        Self::AgentStorage,
        Self::GitHygiene,
        Self::DevInfra,
    ];

    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => {
                matches!(self, Self::Caches | Self::AiModels | Self::AgentStorage)
            }
        }
    }

    pub fn visible_list(mode: UiMode) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|v| v.visible_in(mode))
            .collect()
    }
}

/// Flattened row inside `DevSubView::AiModels`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiModelListRow {
    DuplicateCluster(usize),
    Orphan(usize),
    Model(usize),
}

/// Flattened row inside `DevSubView::GitHygiene`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitHygieneRow {
    Worktree(usize),
    Repo(usize),
}

/// Flattened row inside `DevSubView::DevInfra`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevInfraRow {
    Xcode(usize),
    AndroidGradle(usize),
    Toolchain(usize),
    ContainerSummary,
    ContainerImage(usize),
    ContainerVolume(usize),
    VmDisk(usize),
}

/// Active subview within Tab `[4] Disk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskSubView {
    Tree,
    LargeOld,
    Duplicates,
    Basket,
    Insights,
}

/// Active presentation mode within `[4] Disk -> Tree` (Space Lens 3.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpaceLensViewMode {
    #[default]
    Tree,
    MillerColumns,
    FlatFiles,
}

impl SpaceLensViewMode {
    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => matches!(self, Self::Tree),
        }
    }
}

/// Collector Basket staging status of a filesystem path in Space Lens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BasketPathStatus {
    Unstaged,
    StagedDirect,
    CoveredByAncestor,
    ContainsStagedDescendants(usize),
}

/// Active subview within Tab `[7] Junk Radar`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadarSubView {
    Writers,
    Growth,
    Audit,
    Sentinel,
}

/// Active subview within Tab `[9] Apps & Upgrades` or `[0] System & Settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolsSubView {
    Apps,
    Startup,
    Optimize,
    Persistence,
    Secrets,
    Privacy,
    Settings,
    Upgrades,
    Orphans,
    Extensions,
    Permissions,
    Update,
}

impl ToolsSubView {
    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => {
                !matches!(self, Self::Extensions | Self::Persistence | Self::Secrets)
            }
        }
    }
}

/// Ordered subviews for `[9] Apps & Upgrades`.
pub const APPS_UPGRADES_SUBVIEWS: [ToolsSubView; 5] = [
    ToolsSubView::Apps,
    ToolsSubView::Orphans,
    ToolsSubView::Upgrades,
    ToolsSubView::Extensions,
    ToolsSubView::Startup,
];

/// Ordered subviews for `[0] System & Settings`.
pub const SYSTEM_SETTINGS_SUBVIEWS: [ToolsSubView; 7] = [
    ToolsSubView::Optimize,
    ToolsSubView::Persistence,
    ToolsSubView::Secrets,
    ToolsSubView::Privacy,
    ToolsSubView::Permissions,
    ToolsSubView::Settings,
    ToolsSubView::Update,
];

/// Collapsible groups in `[0] System & Settings -> Settings` covering all 46 setting IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsGroup {
    GeneralAppearance = 0,
    CleaningVault = 1,
    SmartCareAutomation = 2,
    DaemonElevationUpdates = 3,
}

impl SettingsGroup {
    pub const ALL: [Self; 4] = [
        Self::GeneralAppearance,
        Self::CleaningVault,
        Self::SmartCareAutomation,
        Self::DaemonElevationUpdates,
    ];

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::GeneralAppearance => "settings.group.general_appearance",
            Self::CleaningVault => "settings.group.cleaning_vault",
            Self::SmartCareAutomation => "settings.group.smart_care_automation",
            Self::DaemonElevationUpdates => "settings.group.daemon_elevation_updates",
        }
    }

    pub const fn setting_ids(self) -> &'static [usize] {
        match self {
            Self::GeneralAppearance => &[38, 0, 1, 3, 29],
            Self::CleaningVault => &[2, 4, 11, 12, 26, 27, 30, 31, 14, 15, 16, 39, 40],
            Self::SmartCareAutomation => &[17, 18, 19, 20, 21, 5, 6, 7, 24, 25, 41, 42, 43],
            Self::DaemonElevationUpdates => {
                &[8, 13, 9, 10, 28, 32, 33, 34, 22, 23, 35, 36, 37, 44, 45]
            }
        }
    }

    pub const fn is_setting_visible_in(id: usize, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => !matches!(
                id,
                15 | 16 | 24 | 25 | 28 | 30 | 31 | 32 | 37 | 39 | 40 | 41 | 42 | 43 | 44 | 45
            ),
        }
    }
}

/// Flattened visible row inside the 4-group collapsible Settings view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsRow {
    GroupHeader(SettingsGroup),
    Item(usize),
}

/// Active subview within Tab `[R] Recovery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverySubView {
    TrashUndo,
    Snapshots,
    DeepScan,
    SessionsImaging,
    Partitions,
    Vault,
    Quarantine,
}

impl RecoverySubView {
    pub const ALL: [Self; 7] = [
        Self::TrashUndo,
        Self::Snapshots,
        Self::DeepScan,
        Self::SessionsImaging,
        Self::Partitions,
        Self::Vault,
        Self::Quarantine,
    ];

    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => matches!(self, Self::TrashUndo | Self::Snapshots | Self::Vault),
        }
    }

    pub fn visible_list(mode: UiMode) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|v| v.visible_in(mode))
            .collect()
    }
}

/// Side-effect returned by [`AppState::apply_action`] for the runtime loop to execute.
#[derive(Debug, Clone)]
pub enum TuiEffect {
    DispatchCore(CoreCommand),
    RunElevated {
        item: Box<CleanItem>,
        plan: Box<ElevationPlan>,
    },
    RunElevatedCore(CoreCommand),
    CopyClipboard(String),
    ImportCleanerMlFile(PathBuf),
    InstallRulePackFile {
        path: PathBuf,
        dry_run: bool,
    },
    ExportCleanReportMarkdown(PathBuf),
    ExportCleanupPlanJson(PathBuf),
    VerifyCleanupPlanJson(PathBuf),
    EmitCleanupScript {
        path: PathBuf,
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    ImportWinapp2File {
        path: PathBuf,
        expected_sha256: Option<String>,
        dry_run: bool,
    },
    RefreshDaemonJobs,
    SilentRefreshDaemonJobs,
    CancelDaemonJob(String),
    CancelActiveTask(TaskKind),
    ShutdownDaemon {
        graceful: bool,
    },
    PrepareAndApplyForceUpdate {
        repo: String,
        target_package: UpdatePackage,
    },
    ProbeSystemPermissions {
        probe_user_folders: bool,
    },
    ProbePasswordlessElevation {
        probe_gen: u64,
    },
    ResolveElevationAfterConfirm(Box<ElevationModal>),
    GrantSystemPermission(PermissionId),
    StabilizeMacosSigning,
    InspectDevCacheSweepSteps {
        stale_days: u64,
    },
    Quit,
}

/// Foreground task slots used to keep `is_busy` accurate across concurrent commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BusyOp {
    CleanerScan,
    ExternalVolumeScan,
    SmartCareScan,
    Clean,
    SmartCareApply,
    HygieneProfile,
    HygieneTimer,
    TouchId,
    UniversalApps,
    DaemonControl,
    Reap,
    DiskTree,
    DiskLargeOld,
    DiskDuplicates,
    DiskMediaDuplicates,
    DiskBrokenFiles,
    ZeroLossDedupe,
    DiskSnapshotSave,
    DiskSnapshotDiff,
    DiskSnapshotDelete,
    DiskSnapshotExport,
    AgentsScan,
    Snapshot,
    JunkReport,
    RadarTimer,
    AuditLogs,
    DiagnosticLogs,
    ToolsApps,
    ToolsInstalledApps,
    ToolsOrphans,
    ToolsOutdated,
    ToolsStartup,
    AppFactoryReset,
    ForcedUninstall,
    SentinelStatus,
    SentinelService,
    SentinelEvents,
    SentinelLeftovers,
    AutoStartStatus,
    AutoStartSet,
    Optimizations,
    ApplyOptimization,
    Uninstall,
    UpdateCheck,
    UpdateApply,
    RecoveryTrash,
    RecoveryEmptyTrash,
    RecoverySnapshots,
    RecoverySnapshotBrowse,
    RecoveryDrives,
    RecoverySourceInspect,
    RecoveryScan,
    RecoveryExport,
    RecoveryImage,
    RecoverySessions,
    RecoverySessionLoad,
    RecoverySessionDelete,
    CleanupPlan,
    AiModels,
    AgentStorage,
    GitHygiene,
    DevInfra,
    PersistenceAudit,
    VirusTotalLookup,
    FileMetadataInspect,
    FileMetadataScrub,
    OsTraces,
    SecretHygiene,
    FixSshPermissions,
    PrivacyPermissions,
    VolumeSpaceBreakdown,
    UniversalUpgradePlan,
    UniversalUpgradeApply,
    MachineBundleExport,
    MachineBundleDiff,
    RecoveryDdrescue,
    RecoveryLostPartitions,
    InstallBaseline,
    InstallDiff,
    InstallTraces,
    InstallTraceDelete,
    VaultProtect,
    VaultList,
    VaultRestore,
    VaultPrune,
    Mp4Repair,
    SpaceReclaimedAnalytics,
    SmartCareContext,
    CleanerMlImport,
    CommunityRuleInstall,
    PackageOwnership,
    AgentUsage,
    McpSecurity,
    McpPinBaseline,
    McpSecretMigrate,
    McpFirewall,
    FlightSessions,
    FlightCheckpoint,
    FlightRewind,
    WorktreeReflink,
    ProposalPropose,
    ProposalVerify,
    ProposalApply,
    CausalForensics,
    HelperStatus,
    HelperInstall,
    // v0.13.0 ops
    FileLocks,
    AggregatedApps,
    TriggerRules,
    TriggersEvaluate,
    AppSleep,
    ProBalance,
    NetworkTimeline,
    NetworkAnomalies,
    NetworkPcap,
    Winapp2Import,
    ExplainEntity,
    PickWindowTarget,
    BatchUninstall,
    FilenameSanitize,
    MediaElfHygiene,
    WipeFreeSpace,
    PupScan,
    Quarantine,
    BundleVerify,
    DatasetStatus,
    // v0.14.0 ops
    RecoveryUnlockVolume,
    RecoveryDdrescueDomainMap,
    RecoveryDdrescueFill,
    RecoveryBadSectorImpact,
    RecoveryMacbTimeline,
    RecoveryKeywordSearch,
    RecoverySnapperDiff,
    RecoverySnapperRollback,
    RecoveryCarvingRules,
    SmartStoryBenchmark,
    RmaDiagnosticExport,
    EmergencyEvacuationPlan,
    EmergencyEvacuationRun,
    AcrVideoStitch,
    VirtualRaidScan,
    RemoteDiskSsh,
    RemoteUpgradePlan,
    RemoteUpgradeApply,
    EcmpTraceroute,
    PrometheusMetrics,
}

impl BusyOp {
    /// Returns `true` for Tier 1 critical mutations, recovery writes, and self-updates.
    pub fn is_mutation_priority(self) -> bool {
        matches!(
            self,
            Self::Clean
                | Self::SmartCareApply
                | Self::HygieneProfile
                | Self::UpdateApply
                | Self::RecoveryExport
                | Self::RecoveryEmptyTrash
                | Self::RecoveryImage
                | Self::RecoveryDdrescue
                | Self::Uninstall
                | Self::BatchUninstall
                | Self::ApplyOptimization
                | Self::UniversalUpgradeApply
                | Self::WipeFreeSpace
                | Self::EmergencyEvacuationRun
                | Self::RemoteUpgradeApply
                | Self::AppFactoryReset
                | Self::ForcedUninstall
                | Self::ZeroLossDedupe
                | Self::WorktreeReflink
                | Self::FixSshPermissions
                | Self::FileMetadataScrub
                | Self::Quarantine
                | Self::VaultRestore
                | Self::VaultPrune
                | Self::Mp4Repair
                | Self::AcrVideoStitch
                | Self::Reap
                | Self::ProposalApply
                | Self::RecoverySnapperRollback
                | Self::McpSecretMigrate
        )
    }

    /// Returns `true` when this task belongs to the user's currently active tab (Tier 2).
    pub fn belongs_to_tab(self, tab: TabId) -> bool {
        match tab {
            TabId::Dashboard => matches!(
                self,
                Self::CleanerScan
                    | Self::SmartCareScan
                    | Self::Optimizations
                    | Self::SpaceReclaimedAnalytics
                    | Self::SmartCareContext
            ),
            TabId::Cleaner => matches!(
                self,
                Self::CleanerScan
                    | Self::ExternalVolumeScan
                    | Self::SmartCareScan
                    | Self::OsTraces
                    | Self::PupScan
                    | Self::CleanerMlImport
                    | Self::CommunityRuleInstall
            ),
            TabId::DevCaches => matches!(
                self,
                Self::CleanerScan
                    | Self::AiModels
                    | Self::AgentStorage
                    | Self::GitHygiene
                    | Self::DevInfra
            ),
            TabId::Disk | TabId::Dupes => matches!(
                self,
                Self::DiskTree
                    | Self::DiskLargeOld
                    | Self::DiskDuplicates
                    | Self::DiskMediaDuplicates
                    | Self::DiskBrokenFiles
                    | Self::DiskSnapshotSave
                    | Self::DiskSnapshotDiff
                    | Self::DiskSnapshotDelete
                    | Self::DiskSnapshotExport
                    | Self::VolumeSpaceBreakdown
                    | Self::PackageOwnership
                    | Self::FilenameSanitize
                    | Self::MediaElfHygiene
                    | Self::RemoteDiskSsh
            ),
            TabId::Recovery => matches!(
                self,
                Self::RecoveryTrash
                    | Self::RecoverySnapshots
                    | Self::RecoverySnapshotBrowse
                    | Self::RecoveryDrives
                    | Self::RecoverySourceInspect
                    | Self::RecoveryScan
                    | Self::RecoverySessions
                    | Self::RecoverySessionLoad
                    | Self::RecoverySessionDelete
                    | Self::RecoveryLostPartitions
                    | Self::RecoveryUnlockVolume
                    | Self::RecoveryDdrescueDomainMap
                    | Self::RecoveryDdrescueFill
                    | Self::RecoveryBadSectorImpact
                    | Self::RecoveryMacbTimeline
                    | Self::RecoveryKeywordSearch
                    | Self::RecoverySnapperDiff
                    | Self::RecoveryCarvingRules
                    | Self::VaultProtect
                    | Self::VaultList
                    | Self::EmergencyEvacuationPlan
            ),
            TabId::Monitor => matches!(
                self,
                Self::Snapshot
                    | Self::JunkReport
                    | Self::RadarTimer
                    | Self::AuditLogs
                    | Self::CausalForensics
                    | Self::NetworkTimeline
                    | Self::NetworkAnomalies
                    | Self::NetworkPcap
                    | Self::TriggerRules
                    | Self::TriggersEvaluate
                    | Self::AppSleep
                    | Self::ProBalance
                    | Self::FileLocks
                    | Self::AggregatedApps
                    | Self::SmartStoryBenchmark
                    | Self::RmaDiagnosticExport
                    | Self::EcmpTraceroute
                    | Self::PrometheusMetrics
            ),
            TabId::Agents => matches!(
                self,
                Self::AgentsScan
                    | Self::AgentUsage
                    | Self::McpSecurity
                    | Self::McpPinBaseline
                    | Self::McpFirewall
                    | Self::FlightSessions
                    | Self::FlightCheckpoint
                    | Self::FlightRewind
                    | Self::ProposalPropose
                    | Self::ProposalVerify
                    | Self::JunkReport
                    | Self::CausalForensics
                    | Self::AuditLogs
            ),
            TabId::AppsUpgrades => matches!(
                self,
                Self::ToolsApps
                    | Self::ToolsInstalledApps
                    | Self::ToolsOrphans
                    | Self::ToolsOutdated
                    | Self::ToolsStartup
                    | Self::UniversalUpgradePlan
                    | Self::RemoteUpgradePlan
                    | Self::InstallBaseline
                    | Self::InstallDiff
                    | Self::InstallTraces
                    | Self::InstallTraceDelete
                    | Self::BundleVerify
                    | Self::DatasetStatus
            ),
            TabId::SystemSettings => matches!(
                self,
                Self::SentinelStatus
                    | Self::SentinelService
                    | Self::SentinelEvents
                    | Self::SentinelLeftovers
                    | Self::AutoStartStatus
                    | Self::AutoStartSet
                    | Self::Optimizations
                    | Self::UpdateCheck
                    | Self::DiagnosticLogs
                    | Self::PersistenceAudit
                    | Self::SecretHygiene
                    | Self::PrivacyPermissions
                    | Self::TouchId
                    | Self::UniversalApps
                    | Self::HygieneTimer
                    | Self::HelperStatus
                    | Self::HelperInstall
                    | Self::DaemonControl
                    | Self::Winapp2Import
                    | Self::VirusTotalLookup
                    | Self::FileMetadataInspect
                    | Self::ExplainEntity
                    | Self::PickWindowTarget
            ),
        }
    }

    /// Returns `true` for Tier 4 background/secondary probes.
    pub fn is_secondary_probe(self) -> bool {
        matches!(
            self,
            Self::DaemonControl
                | Self::HelperStatus
                | Self::SentinelStatus
                | Self::AutoStartStatus
                | Self::DiagnosticLogs
                | Self::SpaceReclaimedAnalytics
                | Self::SmartCareContext
        )
    }

    /// Returns `true` when this task supports explicit user cancellation.
    pub fn is_cancellable_task(self) -> bool {
        !matches!(self, Self::DaemonControl)
    }

    /// Returns the canonical [`TaskKind`] associated with this [`BusyOp`].
    pub fn default_task_kind(self) -> TaskKind {
        match self {
            Self::CleanerScan => TaskKind::CleanerScan,
            Self::ExternalVolumeScan => TaskKind::ExternalVolumeScan,
            Self::SmartCareScan => TaskKind::SmartCareScan,
            Self::Clean => TaskKind::Clean,
            Self::SmartCareApply => TaskKind::SmartCareApply,
            Self::HygieneProfile => TaskKind::HygieneProfile,
            Self::HygieneTimer => TaskKind::HygieneTimerStatus,
            Self::TouchId => TaskKind::TouchIdStatus,
            Self::UniversalApps => TaskKind::UniversalAppsScan,
            Self::DaemonControl => TaskKind::GetHelperStatus,
            Self::Reap => TaskKind::Reap,
            Self::DiskTree => TaskKind::DiskTree,
            Self::DiskLargeOld => TaskKind::DiskLargeOld,
            Self::DiskDuplicates => TaskKind::DiskDuplicates,
            Self::DiskMediaDuplicates => TaskKind::MediaDuplicates,
            Self::DiskBrokenFiles => TaskKind::BrokenFiles,
            Self::ZeroLossDedupe => TaskKind::ZeroLossDedupe,
            Self::DiskSnapshotSave => TaskKind::SaveDiskSnapshot,
            Self::DiskSnapshotDiff => TaskKind::DiffDiskSnapshots,
            Self::DiskSnapshotDelete => TaskKind::DeleteDiskSnapshot,
            Self::DiskSnapshotExport => TaskKind::ExportDiskSnapshotNcdu,
            Self::AgentsScan => TaskKind::AgentsScan,
            Self::Snapshot => TaskKind::Snapshot,
            Self::JunkReport => TaskKind::JunkReport,
            Self::RadarTimer => TaskKind::RadarTimerStatus,
            Self::AuditLogs => TaskKind::AuditLogs,
            Self::DiagnosticLogs => TaskKind::DiagnosticLogs,
            Self::ToolsApps => TaskKind::ToolsApps,
            Self::ToolsInstalledApps => TaskKind::ToolsInstalledApps,
            Self::ToolsOrphans => TaskKind::ToolsOrphans,
            Self::ToolsOutdated => TaskKind::ToolsOutdated,
            Self::ToolsStartup => TaskKind::ToolsStartup,
            Self::AppFactoryReset => TaskKind::AppFactoryReset,
            Self::ForcedUninstall => TaskKind::ForcedUninstall,
            Self::SentinelStatus => TaskKind::SentinelStatus,
            Self::SentinelService => TaskKind::SentinelService,
            Self::SentinelEvents => TaskKind::SentinelEvents,
            Self::SentinelLeftovers => TaskKind::SentinelLeftovers,
            Self::AutoStartStatus => TaskKind::AutoStartStatus,
            Self::AutoStartSet => TaskKind::AutoStartSet,
            Self::Optimizations => TaskKind::ScanOptimizations,
            Self::ApplyOptimization => TaskKind::ApplyOptimization,
            Self::Uninstall => TaskKind::Uninstall,
            Self::UpdateCheck => TaskKind::UpdateCheck,
            Self::UpdateApply => TaskKind::UpdateApply,
            Self::RecoveryTrash => TaskKind::RecoveryTrash,
            Self::RecoveryEmptyTrash => TaskKind::RecoveryEmptyTrash,
            Self::RecoverySnapshots => TaskKind::RecoverySnapshots,
            Self::RecoverySnapshotBrowse => TaskKind::RecoverySnapshotBrowse,
            Self::RecoveryDrives => TaskKind::RecoveryDrives,
            Self::RecoverySourceInspect => TaskKind::RecoverySourceInspect,
            Self::RecoveryScan => TaskKind::RecoveryScan,
            Self::RecoveryExport => TaskKind::RecoveryExport,
            Self::RecoveryImage => TaskKind::RecoveryImage,
            Self::RecoverySessions => TaskKind::RecoverySessions,
            Self::RecoverySessionLoad => TaskKind::RecoverySessionLoad,
            Self::RecoverySessionDelete => TaskKind::RecoverySessionDelete,
            Self::CleanupPlan => TaskKind::GenerateCleanupPlan,
            Self::AiModels => TaskKind::ScanAiModels,
            Self::AgentStorage => TaskKind::ScanAgentStorage,
            Self::GitHygiene => TaskKind::ScanGitHygiene,
            Self::DevInfra => TaskKind::ScanDevInfra,
            Self::PersistenceAudit => TaskKind::AuditPersistence,
            Self::VirusTotalLookup => TaskKind::LookupVirusTotalHash,
            Self::FileMetadataInspect => TaskKind::InspectFileMetadata,
            Self::FileMetadataScrub => TaskKind::ScrubFileMetadata,
            Self::OsTraces => TaskKind::ScanOsTraces,
            Self::SecretHygiene => TaskKind::AuditSecretHygiene,
            Self::FixSshPermissions => TaskKind::FixSshKeyPermissions,
            Self::PrivacyPermissions => TaskKind::AuditPrivacyPermissions,
            Self::VolumeSpaceBreakdown => TaskKind::InspectVolumeSpaceBreakdown,
            Self::UniversalUpgradePlan => TaskKind::PlanUniversalUpgrade,
            Self::UniversalUpgradeApply => TaskKind::ApplyUniversalUpgrade,
            Self::MachineBundleExport => TaskKind::ExportMachineBundle,
            Self::MachineBundleDiff => TaskKind::DiffMachineBundles,
            Self::RecoveryDdrescue => TaskKind::CreateDdrescueImage,
            Self::RecoveryLostPartitions => TaskKind::SearchLostPartitions,
            Self::InstallBaseline => TaskKind::CaptureInstallBaseline,
            Self::InstallDiff => TaskKind::DiffAndSaveInstallTrace,
            Self::InstallTraces => TaskKind::ListInstallTraces,
            Self::InstallTraceDelete => TaskKind::DeleteInstallTrace,
            Self::VaultProtect => TaskKind::ProtectFileInVault,
            Self::VaultList => TaskKind::ListVaultEntries,
            Self::VaultRestore => TaskKind::RestoreVaultEntry,
            Self::VaultPrune => TaskKind::PruneVaultExpired,
            Self::Mp4Repair => TaskKind::RepairMp4WithReference,
            Self::SpaceReclaimedAnalytics => TaskKind::GetSpaceReclaimedAnalytics,
            Self::SmartCareContext => TaskKind::EvaluateSmartCareContext,
            Self::CleanerMlImport => TaskKind::ImportCleanerMlXml,
            Self::CommunityRuleInstall => TaskKind::InstallCommunityRulePack,
            Self::PackageOwnership => TaskKind::InspectPackageDiskOwnership,
            Self::AgentUsage => TaskKind::ScanAgentUsage,
            Self::McpSecurity => TaskKind::AuditMcpSecurity,
            Self::McpPinBaseline => TaskKind::PinMcpBaseline,
            Self::McpSecretMigrate => TaskKind::MigrateMcpSecret,
            Self::McpFirewall => TaskKind::SampleMcpFirewall,
            Self::FlightSessions => TaskKind::ListAgentFlightSessions,
            Self::FlightCheckpoint => TaskKind::CaptureAgentFlightCheckpoint,
            Self::FlightRewind => TaskKind::RewindAgentFlightSession,
            Self::WorktreeReflink => TaskKind::DeduplicateWorktreeReflinks,
            Self::ProposalPropose => TaskKind::ProposeSignedCleanupPlan,
            Self::ProposalVerify => TaskKind::VerifySignedCleanupProposal,
            Self::ProposalApply => TaskKind::ApplySignedCleanupProposal,
            Self::CausalForensics => TaskKind::BuildCausalForensicsGraph,
            Self::HelperStatus => TaskKind::GetHelperStatus,
            Self::HelperInstall => TaskKind::InstallHelperService,
            Self::FileLocks => TaskKind::InspectFileLocks,
            Self::AggregatedApps => TaskKind::SampleAggregatedApps,
            Self::TriggerRules => TaskKind::ListTriggerRules,
            Self::TriggersEvaluate => TaskKind::EvaluateTriggersNow,
            Self::AppSleep => TaskKind::ListAppSleepStates,
            Self::ProBalance => TaskKind::RunProBalancePass,
            Self::NetworkTimeline => TaskKind::SampleNetworkTimeline,
            Self::NetworkAnomalies => TaskKind::SampleNetworkAnomalies,
            Self::NetworkPcap => TaskKind::InspectNetworkPcap,
            Self::Winapp2Import => TaskKind::ImportWinapp2Ini,
            Self::ExplainEntity => TaskKind::ExplainEntity,
            Self::PickWindowTarget => TaskKind::PickWindowTarget,
            Self::BatchUninstall => TaskKind::RunBatchSilentUninstall,
            Self::FilenameSanitize => TaskKind::ScanFilenameSanitize,
            Self::MediaElfHygiene => TaskKind::ScanCorruptedVideosAndElf,
            Self::WipeFreeSpace => TaskKind::WipeFreeSpace,
            Self::PupScan => TaskKind::ScanPupThreats,
            Self::Quarantine => TaskKind::ListQuarantineEntries,
            Self::BundleVerify => TaskKind::VerifyMachineBundle,
            Self::DatasetStatus => TaskKind::ListDatasetStatuses,
            Self::RecoveryUnlockVolume => TaskKind::UnlockEncryptedVolume,
            Self::RecoveryDdrescueDomainMap => TaskKind::GenerateDdrescueDomainMapfile,
            Self::RecoveryDdrescueFill => TaskKind::ApplyDdrescueFillMode,
            Self::RecoveryBadSectorImpact => TaskKind::AnalyzeDdrescueBadSectorImpact,
            Self::RecoveryMacbTimeline => TaskKind::BuildRecoveryMacbTimeline,
            Self::RecoveryKeywordSearch => TaskKind::SearchUnallocatedKeywords,
            Self::RecoverySnapperDiff => TaskKind::DiffSnapperSnapshots,
            Self::RecoverySnapperRollback => TaskKind::RollbackSnapperSnapshot,
            Self::RecoveryCarvingRules => TaskKind::ReloadExternalCarvingRules,
            Self::SmartStoryBenchmark => TaskKind::ProbeSmartStoryAndBenchmark,
            Self::RmaDiagnosticExport => TaskKind::ExportRmaDiagnosticBundle,
            Self::EmergencyEvacuationPlan => TaskKind::PlanEmergencyEvacuation,
            Self::EmergencyEvacuationRun => TaskKind::ExecuteEmergencyEvacuation,
            Self::AcrVideoStitch => TaskKind::StitchCameraVideoAcr,
            Self::VirtualRaidScan => TaskKind::ScanVirtualRaid,
            Self::RemoteDiskSsh => TaskKind::ScanRemoteDiskSsh,
            Self::RemoteUpgradePlan => TaskKind::PlanRemoteUpgrade,
            Self::RemoteUpgradeApply => TaskKind::ApplyRemoteUpgrade,
            Self::EcmpTraceroute => TaskKind::RunEcmpTraceroute,
            Self::PrometheusMetrics => TaskKind::RenderPrometheusMetrics,
        }
    }

    /// Returns a concise localized display title for the unified bottom progress bar.
    pub fn display_title(self, lang: Language) -> String {
        let key = match self {
            Self::CleanerScan | Self::ExternalVolumeScan | Self::OsTraces | Self::PupScan => {
                "tab.cleaner"
            }
            Self::SmartCareScan | Self::SmartCareApply | Self::SmartCareContext => "tab.dashboard",
            Self::Clean | Self::WipeFreeSpace => "status.cleaning",
            Self::Reap => "status.reaping",
            Self::Uninstall
            | Self::BatchUninstall
            | Self::AppFactoryReset
            | Self::ForcedUninstall => "status.uninstalling",
            Self::ApplyOptimization | Self::HygieneProfile | Self::ProBalance => {
                "status.optimizing"
            }
            Self::DiskTree => "disk.tree",
            Self::DiskLargeOld => "disk.large_old",
            Self::DiskDuplicates | Self::ZeroLossDedupe => "disk.duplicates",
            Self::DiskMediaDuplicates => "disk.media_duplicates",
            Self::DiskBrokenFiles => "disk.empty_broken",
            Self::AiModels | Self::AgentStorage | Self::GitHygiene | Self::DevInfra => {
                "tab.dev_caches"
            }
            Self::RecoveryDdrescue
            | Self::RecoveryDdrescueDomainMap
            | Self::RecoveryDdrescueFill => "recovery.ddrescue.title",
            Self::RecoveryScan
            | Self::RecoveryImage
            | Self::RecoveryExport
            | Self::RecoveryTrash
            | Self::RecoveryEmptyTrash
            | Self::RecoverySnapshots
            | Self::RecoverySnapshotBrowse
            | Self::RecoveryDrives
            | Self::RecoverySourceInspect
            | Self::RecoverySessions
            | Self::RecoverySessionLoad
            | Self::RecoverySessionDelete
            | Self::RecoveryLostPartitions
            | Self::RecoveryUnlockVolume
            | Self::RecoveryBadSectorImpact
            | Self::RecoveryMacbTimeline
            | Self::RecoveryKeywordSearch
            | Self::RecoverySnapperDiff
            | Self::RecoverySnapperRollback
            | Self::RecoveryCarvingRules
            | Self::EmergencyEvacuationPlan
            | Self::EmergencyEvacuationRun
            | Self::VirtualRaidScan => "tab.recovery",
            Self::UpdateCheck => "update.checking",
            Self::UpdateApply => "update.progress_title",
            Self::AgentsScan
            | Self::AgentUsage
            | Self::McpSecurity
            | Self::McpPinBaseline
            | Self::McpSecretMigrate
            | Self::McpFirewall
            | Self::FlightSessions
            | Self::FlightCheckpoint
            | Self::FlightRewind
            | Self::ProposalPropose
            | Self::ProposalVerify
            | Self::ProposalApply => "tab.agents",
            Self::JunkReport | Self::Snapshot | Self::RadarTimer | Self::CausalForensics => {
                "tab.junk_radar"
            }
            Self::ToolsApps
            | Self::ToolsInstalledApps
            | Self::ToolsOrphans
            | Self::ToolsOutdated
            | Self::ToolsStartup
            | Self::UniversalUpgradePlan
            | Self::UniversalUpgradeApply
            | Self::RemoteUpgradePlan
            | Self::RemoteUpgradeApply
            | Self::Optimizations
            | Self::PersistenceAudit
            | Self::SecretHygiene
            | Self::PrivacyPermissions => "tab.tools",
            Self::DiagnosticLogs | Self::AuditLogs => "tab.logs",
            Self::DaemonControl => "hud.jobs",
            _ => "status.scanning",
        };
        tr(lang, key).to_string()
    }
}

/// Structured active local TUI task displayed in the unified bottom progress bar and Jobs overlay.
#[derive(Debug, Clone, PartialEq)]
pub struct ActiveTuiTask {
    pub op: BusyOp,
    pub kind: TaskKind,
    pub label: String,
    pub detail: String,
    pub started_at: Instant,
    pub progress_fraction: Option<f32>,
    pub cancellable: bool,
    pub started_order: u64,
}

/// Brief 2.5s completion flash notice shown after the last visible task finishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedTuiJobNotice {
    pub label: String,
    pub duration_secs: u64,
    pub cancelled: bool,
    pub failed: bool,
    pub expires_at: Instant,
}

/// Origin of the primary item selected for the unified bottom progress bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiBottomJobSource {
    LocalTuiOp(BusyOp, TaskKind),
    DaemonJob(String),
    SyntheticBusy,
    CompletedNotice,
}

/// Snapshot rendered by the single 1-row unified bottom progress bar.
#[derive(Debug, Clone, PartialEq)]
pub struct TuiBottomProgressView {
    pub source: TuiBottomJobSource,
    pub priority: u8,
    pub title: String,
    pub detail: String,
    pub progress_fraction: Option<f32>,
    pub elapsed_secs: u64,
    pub cancellable: bool,
    pub active_count: usize,
    pub completed_notice: Option<CompletedTuiJobNotice>,
}

/// Formats an elapsed duration compactly (`4s` / `1m 12s`).
pub fn format_elapsed_compact(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else {
        let mins = secs / 60;
        let rem = secs % 60;
        format!("{mins}m {rem:02}s")
    }
}

/// Summary of the most recent SSH key permission fix operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPermFixSummary {
    pub path: PathBuf,
    pub previous_mode: Option<u32>,
    pub new_mode: Option<u32>,
    pub dry_run: bool,
    pub detail: String,
}

/// Complete Elm/TEA state for the 10-tab `broomie` terminal UI.
pub struct AppState {
    pub active_tab: TabId,
    pub theme_kind: ThemeKind,
    pub language: Language,
    pub icon_set: IconSet,
    pub focus_pane: FocusPane,
    pub inspector_scroll: u16,
    pub inspector_max_scroll: Option<u16>,
    pub config_dirty: bool,
    pub last_layout_tier: LayoutTier,
    pub last_terminal_width: u16,
    pub process_sort: ProcessSort,
    pub dashboard_action_selected: usize,
    pub dashboard_action_areas: Vec<(usize, Rect)>,
    pub config: BroomieConfig,
    pub profile: PlatformProfile,
    pub paths: StandardPaths,
    pub runtime_info: BackendRuntimeInfo,

    pub search_active: bool,
    pub search_input: Input,
    pub throbber_state: ThrobberState,
    pub is_busy: bool,
    pub busy_label: Option<String>,
    pub status_banner: Option<StatusBanner>,

    pub confirm_modal: Option<ConfirmModal>,
    pub pending_confirm_elevated_permanent: bool,
    pub basket_risk_review: Option<BasketRiskReviewState>,
    pub running_apps_modal: Option<RunningAppsBlockerModal>,
    pub pending_blocker_clean: Option<(Vec<CleanItem>, DeletionMode)>,
    pub active_undo_banner: Option<TrashUndoBanner>,
    pub pending_quick_undo: bool,
    pub pending_quick_undo_restore_ids: Option<Vec<String>>,
    pub prompt_modal: Option<PromptModal>,
    pub uninstall_review: Option<UninstallReviewState>,
    pub uninstall_remnants_only: bool,
    pub uninstall_keep_data: bool,
    pub elevation_modal: Option<ElevationModal>,
    pub command_palette: Option<CommandPaletteState>,
    pub show_help: bool,
    pub help_scroll: u16,
    pub help_max_scroll: Option<u16>,

    pub resources: Option<ResourceSnapshot>,
    pub hardware_health: Option<HardwareHealthSnapshot>,
    pub predictive_smart_reports: Vec<SmartPredictiveReport>,
    pub predictive_smart_trends: Vec<SmartTrendDelta>,
    pub process_network: Vec<ProcessSocketSummary>,
    pub monitor_subview: MonitorSubView,
    pub process_bandwidth: Option<ProcessBandwidthSnapshot>,
    pub deep_sensors: Option<DeepSensorsSnapshot>,
    pub boot_profile: Option<BootProfileReport>,
    pub bandwidth_selected: usize,
    pub monitor_bandwidth_table_state: TableState,
    pub cpu_history: Vec<u64>,
    pub mem_history: Vec<u64>,
    pub net_rx_history: Vec<u64>,
    pub net_tx_history: Vec<u64>,
    pub monitor_selected: usize,
    pub monitor_table_state: TableState,
    // v0.13.0 Monitor state
    pub monitor_preset_mode: bool,
    pub active_monitor_preset: u8,
    pub monitor_app_groups_mode: bool,
    pub monitor_include_bg_services: bool,
    pub aggregated_apps: Vec<AggregatedAppGroup>,
    pub aggregated_apps_selected: usize,
    pub monitor_apps_table_state: TableState,
    pub network_timeline: Option<NetworkTimelineReport>,
    pub network_timeline_hours: i64,
    pub network_timeline_scrub_idx: usize,
    pub network_anomalies: Vec<NetworkAnomalyAlert>,
    pub network_anomaly_selected: usize,
    pub last_pcap_export: Option<(PathBuf, usize, u64)>,
    pub last_pcap_inspect: Option<PcapInspectReport>,
    pub trigger_rules: Vec<TriggerRuleRecord>,
    pub trigger_rule_selected: usize,
    pub trigger_alerts: Vec<TriggerAlertEvent>,
    pub app_sleep_states: Vec<AppSleepStateRecord>,
    pub app_sleep_selected: usize,
    pub last_probalance_report: Option<ProBalancePassReport>,
    pub file_lock_report: Option<FileLockReport>,
    pub file_lock_selected: usize,
    pub last_explanation: Option<PlainEnglishExplanation>,
    pub explainer_cache: HashMap<(ExplainerKind, String), PlainEnglishExplanation>,
    pub pending_locksmith_command: Option<CoreCommand>,
    pub locksmith_retry_command: Option<CoreCommand>,
    pub locksmith_retry_in_progress: bool,

    pub agents_subview: AgentsSubView,
    pub agents: Option<AgentTreeSnapshot>,
    pub agent_selected: usize,
    pub agent_tree_state: TreeState<u32>,
    pub(super) seen_agent_paths: HashSet<Vec<u32>>,
    pub last_reap_report: Option<ReapReport>,
    pub agents_catalog_open: bool,
    pub agents_catalog_selected: usize,
    pub agents_catalog_list_state: ListState,
    pub agent_usage: Option<AgentUsageReport>,
    pub agent_usage_selected: usize,
    pub agent_usage_list_state: ListState,
    pub mcp_security: Option<McpSecurityReport>,
    pub mcp_probe_live_schemas: bool,
    pub mcp_sec_selected: usize,
    pub mcp_sec_list_state: ListState,
    pub last_mcp_migration: Option<McpSecretMigrationResult>,
    pub mcp_firewall: Option<McpFirewallReport>,
    pub firewall_selected: usize,
    pub firewall_list_state: ListState,
    pub flight_sessions: Vec<AgentFlightSessionSummary>,
    pub flight_selected: usize,
    pub flight_list_state: ListState,
    pub flight_terminate_on_rewind: bool,
    pub last_flight_rewind: Option<FlightRewindReport>,
    pub signed_proposals: Vec<SignedCleanupProposal>,
    pub proposal_selected: usize,
    pub proposal_list_state: ListState,
    pub last_proposal_inspection: Option<VerifiedProposalInspection>,
    pub last_worktree_reflink: Option<WorktreeReflinkReport>,
    pub causal_forensics: Option<CausalForensicsGraph>,
    pub causal_spike_selected: usize,
    pub causal_window_hours: i64,
    pub helper_status: Option<HelperServiceStatus>,

    pub scan_summary: Option<ScanSummary>,
    pub external_volume_root: Option<PathBuf>,
    pub external_volume_items: Vec<CleanItem>,
    pub external_volume_total_bytes: u64,
    pub external_volume_selected_ids: HashSet<String>,
    pub external_volume_selected: usize,
    pub external_volume_list_state: ListState,
    pub cleaner_subview: CleanerSubView,
    pub cleaner_category_filter: CleanerCategoryFilter,
    pub cleaner_sort_by: CleanupSortBy,
    pub cleaner_sort_desc: bool,
    pub os_trace_sort_by: CleanupSortBy,
    pub os_trace_sort_desc: bool,
    pub domain_filter_mode: DomainFilterMode,
    pub domain_sort_by: DomainSortBy,
    pub domain_sort_desc: bool,
    pub cloud_sort_by: CloudSortBy,
    pub cloud_sort_desc: bool,
    pub external_sort_by: CleanupSortBy,
    pub external_sort_desc: bool,
    pub cleaner_deletion_mode: DeletionMode,
    pub dev_deletion_mode: DeletionMode,
    pub git_worktree_deletion_mode: DeletionMode,
    pub cleaner_idle_days_override: Option<u64>,
    pub include_recent_projects: bool,
    pub cargo_sweep_option: CargoSweepOption,
    pub last_clean_report_path: Option<PathBuf>,
    pub last_cleanup_plan_path: Option<PathBuf>,
    pub last_plan_verification: Option<String>,
    pub dev_subview: DevSubView,
    pub dev_ecosystem_filter: Option<DevEcosystem>,
    pub dev_sort_by: DevSortBy,
    pub dev_sort_desc: bool,
    pub selected_worktree_ids: BTreeSet<String>,
    pub ai_models: Option<AiModelInventory>,
    pub agent_storage: Option<AgentStorageReport>,
    pub git_hygiene: Option<GitHygieneReport>,
    pub dev_infra: Option<DevInfraInventory>,
    pub persistence_audit: Option<PersistenceAuditReport>,
    pub persistence_hide_verified_os: bool,
    pub last_vt_verdict: Option<VirusTotalHashVerdict>,
    pub secret_hygiene: Option<SecretHygieneReport>,
    pub privacy_permissions: Option<PrivacyPermissionsReport>,
    pub os_traces: Vec<OsTraceEntry>,
    pub last_metadata_report: Option<FileMetadataReport>,
    pub last_metadata_scrub_results: Vec<MetadataScrubResult>,
    pub last_cleanup_plan: Option<CleanupPlan>,
    pub last_volume_sanitization: Option<VolumeSanitizationProfile>,
    pub last_ssh_perm_fix: Option<SshPermFixSummary>,
    pub cloud_storage: Option<CloudStorageSummary>,
    pub browser_domains: Vec<DomainStorageEntry>,
    pub browser_extensions: Vec<BrowserExtensionInfo>,
    pub smart_care_report: Option<SmartCareReport>,
    pub last_smart_care_result: Option<SmartCareApplyResult>,
    pub selected_item_ids: HashSet<String>,
    pub cleaner_selected: usize,
    pub cleaner_row_map: Vec<Option<usize>>,
    pub os_trace_selected: usize,
    pub selected_os_trace_ids: HashSet<String>,
    pub domain_selected: usize,
    pub selected_domain_names: HashSet<String>,
    pub cloud_selected: usize,
    pub dev_selected: usize,
    pub dev_row_map: Vec<Option<usize>>,
    pub ai_model_selected: usize,
    pub agent_storage_selected: usize,
    pub selected_agent_storage_ids: HashSet<String>,
    pub git_hygiene_selected: usize,
    pub dev_infra_selected: usize,
    pub persistence_selected: usize,
    pub secret_selected: usize,
    pub privacy_selected: usize,
    pub last_clean_summary: Option<CleanSummary>,
    pub post_clean_trash_pending_bytes: u64,

    pub disk_root: PathBuf,
    pub disk_tree: Option<DiskTreeNode>,
    pub disk_scanned_root: Option<PathBuf>,
    pub disk_rescan_needed: bool,
    pub(super) disk_drill_scanning_path: Option<PathBuf>,
    pub(super) disk_drill_scanned_paths: HashSet<PathBuf>,
    pub large_files_scanned_root: Option<PathBuf>,
    pub(super) pending_large_files_root: Option<PathBuf>,
    pub(super) preserve_disk_breadcrumb_on_next_scan: bool,
    pub(super) pending_basket_clean_refresh: bool,
    pub pending_large_files_clean: bool,
    pub basket_refresh_needed: bool,
    pub apps_reload_needed: bool,
    pub trash_reload_needed: bool,
    pub hidden_space_insights: Vec<HiddenSpaceInsight>,
    pub disk_breadcrumb: Vec<String>,
    pub disk_breadcrumb_areas: Vec<(usize, Rect)>,
    pub disk_selected: usize,
    pub disk_basket_selected: usize,
    pub disk_insights_selected: usize,
    pub disk_subview: DiskSubView,
    pub disk_view_mode: SpaceLensViewMode,
    pub disk_bar_mode: bool,
    pub disk_color_mode: DiskColorMode,
    pub disk_size_basis: DiskSizeBasis,
    pub disk_scan_extras: Option<DiskTreeScanExtras>,
    pub volume_space_breakdown: Option<VolumeSpaceBreakdown>,
    pub collector_basket: CollectorBasket,
    pub large_files: Vec<LargeFileEntry>,
    pub large_threshold_idx: usize,
    pub large_age_filter: LargeAgeFilter,
    pub large_include_cloud_placeholders: bool,
    pub large_category_filter: Option<LargeFileCategory>,
    pub large_sort_by: LargeSortBy,
    pub large_sort_desc: bool,
    pub selected_large_paths: HashSet<PathBuf>,
    pub mounted_volumes: Vec<MountedVolumeInfo>,
    pub disk_include_readonly_mounts: bool,
    pub disk_volume_idx: usize,
    pub btrfs_compsize_report: Option<BtrfsCompsizeReport>,
    pub duplicates: Option<DuplicateReport>,
    pub hygiene: Option<HygieneScanReport>,
    pub broken_files: Option<BrokenFilesReport>,
    pub selected_broken_paths: HashSet<PathBuf>,
    pub broken_selected: usize,
    pub expanded_dupe_groups: HashSet<String>,
    pub selected_dupe_paths: HashSet<PathBuf>,
    pub selected_hygiene_paths: HashSet<PathBuf>,
    pub hygiene_selected: usize,
    pub media_duplicates: Option<MediaDuplicateReport>,
    pub media_dupe_mode: bool,
    pub media_hamming_distance: u32,
    pub media_include_video: bool,
    pub media_selected: BTreeSet<PathBuf>,
    pub media_cursor: usize,
    pub media_select_strategy: SmartSelectStrategy,
    pub media_page: usize,
    pub collapsed_media_groups: HashSet<String>,
    pub last_zero_loss_dedupe: Option<ZeroLossDedupeReport>,
    pub disk_snapshots: Vec<DiskSnapshotSummary>,
    pub disk_snapshot_diff: Option<DiskSnapshotDiff>,
    pub disk_snapshot_selected: usize,
    pub last_disk_snapshot_export: Option<(PathBuf, u64)>,

    pub junk_report: Option<JunkReport>,
    pub audit_logs: Vec<AuditRecord>,
    pub audit_mode_filter: AuditModeFilter,
    pub audit_outcome_filter: AuditOutcomeFilter,
    pub radar_timer: Option<TimerStatus>,
    pub radar_subview: RadarSubView,
    pub radar_selected: usize,

    pub installed_apps: Vec<InstalledApp>,
    pub apps_sort_by: AppSortBy,
    pub apps_sort_desc: bool,
    pub app_remnants: Vec<AppRemnant>,
    pub orphaned_app_data: Vec<OrphanedAppEntry>,
    pub selected_orphan_ids: HashSet<String>,
    pub orphan_confidence_filter: OrphanConfidenceFilter,
    pub orphan_sort_by: OrphanSortBy,
    pub orphan_sort_desc: bool,
    pub orphan_selected: usize,
    pub extension_filter: ExtensionFilter,
    pub extension_selected: usize,
    pub outdated_report: Option<OutdatedReport>,
    pub universal_upgrade_plan: Option<UpgradePlan>,
    pub universal_upgrade_result: Option<UniversalUpgradeApplyResult>,
    pub upgrade_manager_filter: UpgradeManagerFilter,
    pub upgrade_dry_run: bool,
    pub machine_bundle: Option<MachineBundle>,
    pub machine_bundle_saved_path: Option<PathBuf>,
    pub machine_bundle_diff: Option<MachineBundleDiff>,
    pub hygiene_profile_selected: usize,
    pub hygiene_timer_statuses: HashMap<String, TimerStatus>,
    pub hygiene_last_runs: HashMap<String, String>,
    pub dev_sweep_steps: Vec<broomie_core::DevCacheSweepStepInfo>,
    pub(super) dev_sweep_refresh_needed: Option<u64>,
    pub last_hygiene_summary: Option<(String, CleanSummary)>,
    pub touchid_status: Option<TouchIdStatus>,
    pub last_touchid_detail: Option<String>,
    pub slim_candidates: Vec<SlimCandidate>,
    pub slim_root: Option<PathBuf>,
    pub slim_selected_paths: HashSet<PathBuf>,
    pub slim_selected: usize,
    pub last_slim_outcomes: Vec<SlimExecutionOutcome>,
    pub system_permissions: SystemPermissionsSnapshot,
    pub permissions_selected: usize,
    pub signing_stabilizing: bool,
    pub last_signing_report: Option<StabilizeSigningReport>,
    pub daemon_status_info: Option<DaemonStatusInfo>,
    pub daemon_background_jobs: Vec<BackgroundJobInfo>,
    pub daemon_job_selected: usize,
    pub sentinel_status: Option<SentinelStatus>,
    pub sentinel_events: Vec<SentinelEventRecord>,
    pub auto_start_status: Option<AutoStartStatus>,
    pub last_uninstall_refs: Option<(String, Vec<ConfigReference>, Option<String>)>,
    pub startup_entries: Vec<StartupEntry>,
    pub optimizations: Option<OptimizationReport>,
    pub tools_subview: ToolsSubView,
    pub last_apps_subview: ToolsSubView,
    pub last_system_subview: ToolsSubView,
    pub tools_selected: usize,
    pub settings_selected: usize,
    pub settings_expanded_groups: [bool; 4],

    pub show_logs_jobs_overlay: bool,
    pub logs_jobs_tab: LogsJobsOverlayTab,
    pub logs_jobs_tab_areas: Vec<(LogsJobsOverlayTab, Rect)>,
    pub overlay_jobs_table_state: TableState,
    pub diagnostic_logs: Vec<DiagnosticEntry>,
    pub log_filter: LogFilter,
    pub log_session_filter: LogSessionFilter,
    pub logs_cleared_after: Option<DateTime<Utc>>,
    pub last_saved_diagnostic_report_path: Option<PathBuf>,
    pub logs_selected: usize,
    pub unread_error_count: usize,
    pub update_check: Option<UpdateCheckResult>,
    pub update_install_target: UpdateInstallTarget,
    pub last_update_apply: Option<UpdateApplyResult>,
    pub update_notified: bool,
    pub update_cooldown_notice: bool,
    pub update_force_after_check: bool,
    pub update_modal_pending: bool,
    pub dismissed_update_version: Option<String>,
    pub update_silent_auto_check: bool,
    pub toasts: Vec<ToastNotification>,
    pub toast_areas: Vec<(u64, Rect)>,

    pub active_tasks: Vec<ActiveTuiTask>,
    pub last_completed_job: Option<CompletedTuiJobNotice>,
    pub bottom_progress_area: Rect,
    pub(super) next_task_order: u64,

    pub tab_bar_areas: Vec<(TabId, Rect)>,
    pub subview_bar_areas: Vec<(usize, Rect)>,
    pub radar_subview_bar_areas: Vec<(usize, Rect)>,
    pub logs_action_areas: Vec<(Action, Rect)>,
    pub view_action_areas: Vec<(Action, Rect)>,
    pub list_body_area: Rect,
    pub inspector_area: Rect,
    pub content_area: Rect,

    pub cleaner_list_state: ListState,
    pub cleaner_os_traces_list_state: ListState,
    pub cleaner_domains_list_state: ListState,
    pub cleaner_cloud_list_state: ListState,
    pub dev_table_state: TableState,
    pub dev_list_state: ListState,
    pub dev_ai_models_list_state: ListState,
    pub dev_agent_storage_list_state: ListState,
    pub dev_git_hygiene_list_state: ListState,
    pub dev_infra_list_state: ListState,
    pub disk_tree_table_state: TableState,
    pub disk_flat_table_state: TableState,
    pub disk_bar_list_state: ListState,
    pub disk_large_table_state: TableState,
    pub disk_dupes_list_state: ListState,
    pub disk_media_dupes_list_state: ListState,
    pub disk_basket_list_state: ListState,
    pub disk_insights_list_state: ListState,
    pub hygiene_list_state: ListState,
    pub hygiene_body_area: Rect,
    pub hygiene_row_map: Vec<usize>,
    pub radar_writers_table_state: TableState,
    pub radar_growth_table_state: TableState,
    pub radar_audit_table_state: TableState,
    pub radar_sentinel_table_state: TableState,
    pub tools_apps_table_state: TableState,
    pub tools_startup_table_state: TableState,
    pub tools_optimize_list_state: ListState,
    pub tools_persistence_table_state: TableState,
    pub tools_secrets_table_state: TableState,
    pub tools_privacy_table_state: TableState,
    pub tools_settings_list_state: ListState,
    pub tools_upgrades_table_state: TableState,
    pub logs_table_state: TableState,
    pub palette_list_state: ListState,

    pub recovery_subview: RecoverySubView,
    pub recovery_undo_sessions: Vec<AuditUndoSession>,
    pub recovery_trash_items: Vec<TrashItem>,
    pub recovery_trash_permission_notices: Vec<TrashPermissionNotice>,
    pub recovery_trash_scanned: bool,
    pub recovery_last_empty_trash: Option<EmptyTrashSummary>,
    pub recovery_trash_selected: usize,
    pub recovery_selected_trash_ids: HashSet<String>,
    pub recovery_snapshots: Vec<SnapshotInfo>,
    pub recovery_snapshot_selected: usize,
    pub recovery_snapshot_browsing: Option<String>,
    pub recovery_snapshot_rel_path: PathBuf,
    pub recovery_snapshot_entries: Vec<SnapshotEntry>,
    pub recovery_snapshot_entry_selected: usize,
    pub recovery_selected_snapshot_paths: BTreeSet<PathBuf>,
    pub recovery_restore_dest: PathBuf,
    pub recovery_drives: Vec<DriveEntry>,
    pub recovery_drive_selected: usize,
    pub recovery_inspection: Option<DriveInspection>,
    pub recovery_allow_failing_drive: bool,
    pub recovery_blocked_drive_reason: Option<(PathBuf, String)>,
    pub recovery_scan_mode: ScanMode,
    pub recovery_scan_session_id: Option<String>,
    pub recovery_scan_source_path: Option<PathBuf>,
    pub recovery_scan_progress: Option<RecoveryScanProgress>,
    pub recovery_scan_summary: Option<RecoveryScanSummary>,
    pub recovery_candidates: Vec<RecoveryCandidate>,
    pub(super) recovery_candidate_index: HashMap<u64, usize>,
    pub recovery_virtual_tree: Vec<VirtualTreeNode>,
    pub recovery_candidate_selected: usize,
    pub recovery_selected_candidate_ids: BTreeSet<u64>,
    pub recovery_view_tree_mode: bool,
    pub recovery_preview: Option<PreviewPayload>,
    pub recovery_dest_check: Option<(PathBuf, PathBuf, DestinationCheck)>,
    pub recovery_export_dest: PathBuf,
    pub recovery_pending_export: bool,
    pub recovery_last_export: Option<RecoveryExportSummary>,
    pub recovery_sessions: Vec<RecoverySessionSummary>,
    pub recovery_session_selected: usize,
    pub recovery_image_progress: Option<DiskImageProgress>,
    pub recovery_image_summary: Option<DiskImageSummary>,
    pub ddrescue_progress: Option<DdrescueProgress>,
    pub ddrescue_summary: Option<DdrescueSummary>,
    pub lost_partitions: Option<LostPartitionReport>,
    pub lost_partition_selected: usize,
    pub recovery_partitions_table_state: TableState,
    pub recovery_source_hex: Option<(PathBuf, u64, Vec<u8>)>,
    pub recovery_hex_offset: u64,
    pub recovery_categories: ScanCategories,
    pub recovery_recoverability_filter: RecoverabilityFilter,
    pub recovery_conflict_policy: ConflictPolicy,
    pub recovery_dry_run: bool,
    pub ddrescue_max_retries: u32,
    pub ddrescue_block_size: Option<u64>,
    pub ddrescue_skip_size: Option<u64>,
    pub mp4_repair_dry_run: bool,
    pub recovery_table_state: TableState,
    pub recovery_list_state: ListState,
    pub recovery_vault_list_state: ListState,
    pub tools_orphans_table_state: TableState,
    pub tools_extensions_table_state: TableState,
    pub tools_permissions_list_state: ListState,

    // v0.6.0 state
    pub install_baseline: Option<InstallSnapshot>,
    pub last_install_diff: Option<InstallDiffReport>,
    pub install_traces: Vec<InstallTraceRecord>,
    pub install_trace_selected: usize,
    pub vault_entries: Vec<VaultEntryRecord>,
    pub vault_selected: usize,
    pub last_vault_protect: Option<VaultProtectOutcome>,
    pub last_vault_restore: Option<VaultRestoreOutcome>,
    pub last_vault_prune: Option<VaultPruneSummary>,
    pub last_mp4_repair: Option<Mp4RepairReport>,
    pub space_analytics: Option<SpaceReclaimedAnalytics>,
    pub smart_care_context: Option<SmartCareContextEvaluation>,
    pub last_cleanerml_import: Option<CleanerMlImportReport>,
    pub last_community_rule_install: Option<(PathBuf, String, Vec<String>, bool)>,
    pub package_ownership: Option<PackageOwnershipReport>,

    // v0.13.0 Cleaner / Tools / Recovery state
    pub last_emitted_script_path: Option<PathBuf>,
    pub last_winapp2_import: Option<Winapp2ImportReport>,
    pub pending_winapp2_import_path: Option<PathBuf>,
    pub last_wipe_free_report: Option<WipeFreeSpaceReport>,
    pub last_git_optimize: Option<broomie_core::cleaners::GitOptimizeSummary>,
    pub last_bundle_verify: Option<(PathBuf, MachineBundleDiff)>,
    pub pending_verify_bundle_path: Option<PathBuf>,
    pub dataset_selected_idx: usize,
    pub recovery_virtual_tree_expanded: HashSet<String>,
    pub filename_sanitize_report: Option<FilenameSanitizeReport>,
    pub last_filename_sanitize_apply: Option<FilenameSanitizeApplyResult>,
    pub media_elf_hygiene: Option<MediaElfHygieneReport>,
    pub pup_scan_report: Option<PupScanReport>,
    pub batch_uninstall_queue: Vec<BatchUninstallItem>,
    pub last_batch_uninstall: Option<BatchUninstallReport>,
    pub last_picked_window: Option<PickedWindowTarget>,
    pub quarantine_entries: Vec<QuarantineEntryRecord>,
    pub quarantine_selected: usize,
    pub recovery_quarantine_list_state: ListState,
    pub last_quarantine_restore: Option<QuarantineRestoreOutcome>,
    pub dataset_statuses: Vec<DatasetStatusEntry>,

    // v0.14.0 Recovery Stage A/B/C & Homelab state
    pub unlocked_volume_session_id: Option<String>,
    pub unlocked_volume_info: Option<UnlockVolumeInfo>,
    pub ddrescue_use_domain_map: bool,
    pub ddrescue_allocated_only: bool,
    pub ddrescue_domain_mapfile_path: Option<PathBuf>,
    pub ddrescue_domain_map_summary: Option<(PathBuf, usize, u64, u64)>,
    pub ddrescue_fill_marker: String,
    pub ddrescue_last_fill_report: Option<FillModeReport>,
    pub ddrescue_bad_sector_impact: Vec<FileCorruptionReport>,
    pub mp4_mdat_strategy: MdatStrategy,
    pub macb_timeline: Option<(MacbTimelineReport, String)>,
    pub keyword_search_report: Option<KeywordSearchReport>,
    pub keyword_search_regex: bool,
    pub keyword_search_case_insensitive: bool,
    pub nsrl_skip_known_good: bool,
    pub nsrl_filter_report: Option<NsrlFilterReport>,
    pub snapper_config_name: String,
    pub snapper_pre_id: u64,
    pub snapper_post_id: u64,
    pub snapper_diff: Option<SnapperDiffReport>,
    pub snapper_rollback_result: Option<SnapperRollbackResult>,
    pub external_carving_rules_count: usize,
    pub smart_stories: Vec<SmartStoryReport>,
    pub ssd_benchmark_report: Option<SsdTrimAndBenchmarkReport>,
    pub smart_transition_alerts: Vec<(String, SmartHealthGrade, SmartHealthGrade, Vec<String>)>,
    pub last_rma_bundle: Option<(PathBuf, usize)>,
    pub evacuation_plan: Option<EmergencyEvacuationPlan>,
    pub evacuation_summary: Option<EmergencyEvacuationSummary>,
    pub acr_stitch_report: Option<AcrStitchReport>,
    pub acr_include_lrv: bool,
    pub virtual_raid_session_id: Option<String>,
    pub virtual_raid_inspection: Option<VirtualRaidInspection>,
    pub remote_ssh_report: Option<RemoteSshScanReport>,
    pub remote_upgrade_plan: Option<RemoteUpgradePlan>,
    pub remote_upgrade_report: Option<RemoteUpgradeReport>,
    pub ecmp_report: Option<EcmpTracerouteReport>,
    pub prometheus_metrics_preview: Option<String>,

    pub(super) busy_ops: HashSet<BusyOp>,
    pub(super) cleaner_scanned: bool,
    pub(super) dev_scanned: bool,
    pub(super) logs_loaded: bool,
    pub backend_read_only: bool,
    pub(super) pending_clean_safe_after_scan: bool,
    pub(super) pending_smart_care_after_scan: bool,
    pub(super) sentinel_toggle_pending: bool,
    pub(super) auto_start_toggle_pending: bool,
    pub(super) update_manual_recheck: bool,
    pub passwordless_elevation_active: bool,
    pub passwordless_probe_gen: u64,
    pub pending_passwordless_fallback: Option<ElevationModal>,
    pub(crate) session_elevation_password: Option<ElevationPassword>,
    pub(crate) pending_elevation_password: Option<ElevationPassword>,
    pub pending_cached_elevation_fallback: Option<ElevationModal>,
    pub(super) next_toast_id: u64,
    pub selection_dirty: bool,
    pub selection_clamp_runs: u64,
    pub(crate) cached_rail_totals: std::cell::Cell<Option<RailTotalsCache>>,
    pub(crate) cached_cleaner_order: std::cell::RefCell<Option<std::sync::Arc<CleanerOrderCache>>>,
    pub(crate) cleaner_row_map_gen: u64,
}

type RailTotalsCache = (
    usize,
    u64,
    CleanerCategoryFilter,
    Option<DevEcosystem>,
    u64,
    u64,
);

#[derive(Debug, Clone)]
pub(crate) struct CleanerOrderCache {
    pub ptr: usize,
    pub len: usize,
    pub total_bytes: u64,
    pub first_size: u64,
    pub last_size: u64,
    pub filter: CleanerCategoryFilter,
    pub sort_by: CleanupSortBy,
    pub sort_desc: bool,
    pub epoch: u64,
    pub indices: Vec<usize>,
    pub max_size: u64,
    pub cat_total_count: usize,
    pub show_cat_tag: bool,
    pub row_map: Vec<Option<usize>>,
    pub item_to_row: Vec<usize>,
    pub cat_headers: Vec<(usize, CleanerCategory, usize, u64)>,
    pub id_to_raw_idx: HashMap<String, usize>,
}

impl AppState {
    /// Initializes [`AppState`] from detected platform profile, config, paths, and optional initial tab.
    pub fn new(
        profile: PlatformProfile,
        config: BroomieConfig,
        paths: StandardPaths,
        initial_tab: Option<TabId>,
    ) -> Self {
        let recovery_restore_dest = paths.home.join("broomie-recovered");
        let recovery_export_dest = std::env::temp_dir().join("broomie-recovery-export");
        let exe_path = std::env::current_exe().unwrap_or_default();
        let update_install_target = detect_update_install_target(&exe_path, &profile);
        let disk_root = paths.home.clone();
        let system_permissions =
            SystemPermissionsSnapshot::baseline_for_profile(&profile, None, config.lang);
        let logs_cleared_after = load_logs_cleared_after(&paths);
        Self {
            active_tab: initial_tab.unwrap_or(TabId::Dashboard),
            theme_kind: config.theme,
            language: config.lang,
            icon_set: config.icon_set,
            focus_pane: FocusPane::Master,
            inspector_scroll: 0,
            inspector_max_scroll: None,
            config_dirty: false,
            last_layout_tier: LayoutTier::Compact,
            last_terminal_width: 80,
            process_sort: ProcessSort::Cpu,
            dashboard_action_selected: 0,
            dashboard_action_areas: Vec::new(),
            config,
            profile,
            paths,
            runtime_info: BackendRuntimeInfo {
                mode: BackendMode::Standalone,
                build_id: broomie_core::build_id().to_string(),
            },
            search_active: false,
            search_input: Input::default(),
            throbber_state: ThrobberState::default(),
            is_busy: false,
            busy_label: None,
            status_banner: None,
            confirm_modal: None,
            pending_confirm_elevated_permanent: false,
            basket_risk_review: None,
            running_apps_modal: None,
            pending_blocker_clean: None,
            active_undo_banner: None,
            pending_quick_undo: false,
            pending_quick_undo_restore_ids: None,
            prompt_modal: None,
            uninstall_review: None,
            uninstall_remnants_only: true,
            uninstall_keep_data: false,
            elevation_modal: None,
            command_palette: None,
            show_help: false,
            help_scroll: 0,
            help_max_scroll: None,
            resources: None,
            hardware_health: None,
            predictive_smart_reports: Vec::new(),
            predictive_smart_trends: Vec::new(),
            process_network: Vec::new(),
            monitor_subview: MonitorSubView::Overview,
            process_bandwidth: None,
            deep_sensors: None,
            boot_profile: None,
            bandwidth_selected: 0,
            monitor_bandwidth_table_state: TableState::default(),
            cpu_history: Vec::new(),
            mem_history: Vec::new(),
            net_rx_history: Vec::new(),
            net_tx_history: Vec::new(),
            monitor_selected: 0,
            monitor_table_state: TableState::default(),
            monitor_preset_mode: false,
            active_monitor_preset: 0,
            monitor_app_groups_mode: false,
            monitor_include_bg_services: false,
            aggregated_apps: Vec::new(),
            aggregated_apps_selected: 0,
            monitor_apps_table_state: TableState::default(),
            network_timeline: None,
            network_timeline_hours: 24,
            network_timeline_scrub_idx: 0,
            network_anomalies: Vec::new(),
            network_anomaly_selected: 0,
            last_pcap_export: None,
            last_pcap_inspect: None,
            trigger_rules: Vec::new(),
            trigger_rule_selected: 0,
            trigger_alerts: Vec::new(),
            app_sleep_states: Vec::new(),
            app_sleep_selected: 0,
            last_probalance_report: None,
            file_lock_report: None,
            file_lock_selected: 0,
            last_explanation: None,
            explainer_cache: HashMap::new(),
            pending_locksmith_command: None,
            locksmith_retry_command: None,
            locksmith_retry_in_progress: false,
            agents_subview: AgentsSubView::Agents,
            agents: None,
            agent_selected: 0,
            agent_tree_state: TreeState::default(),
            seen_agent_paths: HashSet::new(),
            last_reap_report: None,
            agents_catalog_open: false,
            agents_catalog_selected: 0,
            agents_catalog_list_state: ListState::default(),
            agent_usage: None,
            agent_usage_selected: 0,
            agent_usage_list_state: ListState::default(),
            mcp_security: None,
            mcp_probe_live_schemas: false,
            mcp_sec_selected: 0,
            mcp_sec_list_state: ListState::default(),
            last_mcp_migration: None,
            mcp_firewall: None,
            firewall_selected: 0,
            firewall_list_state: ListState::default(),
            flight_sessions: Vec::new(),
            flight_selected: 0,
            flight_list_state: ListState::default(),
            flight_terminate_on_rewind: false,
            last_flight_rewind: None,
            signed_proposals: Vec::new(),
            proposal_selected: 0,
            proposal_list_state: ListState::default(),
            last_proposal_inspection: None,
            last_worktree_reflink: None,
            causal_forensics: None,
            causal_spike_selected: 0,
            causal_window_hours: 24,
            helper_status: None,
            scan_summary: None,
            external_volume_root: None,
            external_volume_items: Vec::new(),
            external_volume_total_bytes: 0,
            external_volume_selected_ids: HashSet::new(),
            external_volume_selected: 0,
            external_volume_list_state: ListState::default(),
            cleaner_subview: CleanerSubView::Items,
            cleaner_category_filter: CleanerCategoryFilter::All,
            cleaner_sort_by: CleanupSortBy::Size,
            cleaner_sort_desc: true,
            os_trace_sort_by: CleanupSortBy::Size,
            os_trace_sort_desc: true,
            domain_filter_mode: DomainFilterMode::All,
            domain_sort_by: DomainSortBy::Size,
            domain_sort_desc: true,
            cloud_sort_by: CloudSortBy::Size,
            cloud_sort_desc: true,
            external_sort_by: CleanupSortBy::Size,
            external_sort_desc: true,
            cleaner_deletion_mode: DeletionMode::Trash,
            dev_deletion_mode: DeletionMode::Permanent,
            git_worktree_deletion_mode: DeletionMode::Trash,
            cleaner_idle_days_override: None,
            include_recent_projects: false,
            cargo_sweep_option: CargoSweepOption::default(),
            last_clean_report_path: None,
            last_cleanup_plan_path: None,
            last_plan_verification: None,
            dev_subview: DevSubView::Caches,
            dev_ecosystem_filter: None,
            dev_sort_by: DevSortBy::Size,
            dev_sort_desc: true,
            selected_worktree_ids: BTreeSet::new(),
            ai_models: None,
            agent_storage: None,
            git_hygiene: None,
            dev_infra: None,
            persistence_audit: None,
            persistence_hide_verified_os: true,
            last_vt_verdict: None,
            secret_hygiene: None,
            privacy_permissions: None,
            os_traces: Vec::new(),
            last_metadata_report: None,
            last_metadata_scrub_results: Vec::new(),
            last_cleanup_plan: None,
            last_volume_sanitization: None,
            last_ssh_perm_fix: None,
            cloud_storage: None,
            browser_domains: Vec::new(),
            browser_extensions: Vec::new(),
            smart_care_report: None,
            last_smart_care_result: None,
            selected_item_ids: HashSet::new(),
            cleaner_selected: 0,
            cleaner_row_map: Vec::new(),
            os_trace_selected: 0,
            selected_os_trace_ids: HashSet::new(),
            domain_selected: 0,
            selected_domain_names: HashSet::new(),
            cloud_selected: 0,
            dev_selected: 0,
            dev_row_map: Vec::new(),
            ai_model_selected: 0,
            agent_storage_selected: 0,
            selected_agent_storage_ids: HashSet::new(),
            git_hygiene_selected: 0,
            dev_infra_selected: 0,
            persistence_selected: 0,
            secret_selected: 0,
            privacy_selected: 0,
            last_clean_summary: None,
            post_clean_trash_pending_bytes: 0,
            disk_root,
            disk_tree: None,
            disk_scanned_root: None,
            disk_rescan_needed: true,
            disk_drill_scanning_path: None,
            disk_drill_scanned_paths: HashSet::new(),
            large_files_scanned_root: None,
            pending_large_files_root: None,
            preserve_disk_breadcrumb_on_next_scan: false,
            pending_basket_clean_refresh: false,
            pending_large_files_clean: false,
            basket_refresh_needed: false,
            apps_reload_needed: false,
            trash_reload_needed: false,
            hidden_space_insights: Vec::new(),
            disk_breadcrumb: Vec::new(),
            disk_breadcrumb_areas: Vec::new(),
            disk_selected: 0,
            disk_basket_selected: 0,
            disk_insights_selected: 0,
            disk_subview: DiskSubView::Tree,
            disk_view_mode: SpaceLensViewMode::Tree,
            disk_bar_mode: false,
            disk_color_mode: DiskColorMode::ByType,
            disk_size_basis: DiskSizeBasis::Allocated,
            disk_scan_extras: None,
            volume_space_breakdown: None,
            collector_basket: CollectorBasket::new(),
            large_files: Vec::new(),
            large_threshold_idx: 0,
            large_age_filter: LargeAgeFilter::All,
            large_include_cloud_placeholders: false,
            large_category_filter: None,
            large_sort_by: LargeSortBy::Size,
            large_sort_desc: true,
            selected_large_paths: HashSet::new(),
            mounted_volumes: Vec::new(),
            disk_include_readonly_mounts: false,
            disk_volume_idx: 0,
            btrfs_compsize_report: None,
            duplicates: None,
            hygiene: None,
            broken_files: None,
            selected_broken_paths: HashSet::new(),
            broken_selected: 0,
            expanded_dupe_groups: HashSet::new(),
            selected_dupe_paths: HashSet::new(),
            selected_hygiene_paths: HashSet::new(),
            hygiene_selected: 0,
            media_duplicates: None,
            media_dupe_mode: false,
            media_hamming_distance: 6,
            media_include_video: false,
            media_selected: BTreeSet::new(),
            media_cursor: 0,
            media_select_strategy: SmartSelectStrategy::LowestResolution,
            media_page: 0,
            collapsed_media_groups: HashSet::new(),
            last_zero_loss_dedupe: None,
            disk_snapshots: Vec::new(),
            disk_snapshot_diff: None,
            disk_snapshot_selected: 0,
            last_disk_snapshot_export: None,
            junk_report: None,
            audit_logs: Vec::new(),
            audit_mode_filter: AuditModeFilter::All,
            audit_outcome_filter: AuditOutcomeFilter::All,
            radar_timer: None,
            radar_subview: RadarSubView::Writers,
            radar_selected: 0,
            installed_apps: Vec::new(),
            apps_sort_by: AppSortBy::Name,
            apps_sort_desc: false,
            app_remnants: Vec::new(),
            orphaned_app_data: Vec::new(),
            selected_orphan_ids: HashSet::new(),
            orphan_confidence_filter: OrphanConfidenceFilter::All,
            orphan_sort_by: OrphanSortBy::Size,
            orphan_sort_desc: true,
            orphan_selected: 0,
            extension_filter: ExtensionFilter::All,
            extension_selected: 0,
            outdated_report: None,
            universal_upgrade_plan: None,
            universal_upgrade_result: None,
            upgrade_manager_filter: UpgradeManagerFilter::All,
            upgrade_dry_run: false,
            machine_bundle: None,
            machine_bundle_saved_path: None,
            machine_bundle_diff: None,
            hygiene_profile_selected: 0,
            hygiene_timer_statuses: HashMap::new(),
            hygiene_last_runs: HashMap::new(),
            dev_sweep_steps: Vec::new(),
            dev_sweep_refresh_needed: None,
            last_hygiene_summary: None,
            touchid_status: None,
            last_touchid_detail: None,
            slim_candidates: Vec::new(),
            slim_root: None,
            slim_selected_paths: HashSet::new(),
            slim_selected: 0,
            last_slim_outcomes: Vec::new(),
            system_permissions,
            permissions_selected: 0,
            signing_stabilizing: false,
            last_signing_report: None,
            daemon_status_info: None,
            daemon_background_jobs: Vec::new(),
            daemon_job_selected: 0,
            sentinel_status: None,
            sentinel_events: Vec::new(),
            auto_start_status: None,
            last_uninstall_refs: None,
            startup_entries: Vec::new(),
            optimizations: None,
            tools_subview: ToolsSubView::Apps,
            last_apps_subview: ToolsSubView::Apps,
            last_system_subview: ToolsSubView::Optimize,
            tools_selected: 0,
            settings_selected: 0,
            settings_expanded_groups: [true, false, false, false],
            show_logs_jobs_overlay: false,
            logs_jobs_tab: LogsJobsOverlayTab::Logs,
            logs_jobs_tab_areas: Vec::new(),
            overlay_jobs_table_state: TableState::default(),
            diagnostic_logs: Vec::new(),
            log_filter: LogFilter::default(),
            log_session_filter: LogSessionFilter::default(),
            logs_cleared_after,
            last_saved_diagnostic_report_path: None,
            logs_selected: 0,
            unread_error_count: 0,
            update_check: None,
            update_install_target,
            last_update_apply: None,
            update_notified: false,
            update_cooldown_notice: false,
            update_force_after_check: false,
            update_modal_pending: false,
            dismissed_update_version: None,
            update_silent_auto_check: false,
            toasts: Vec::new(),
            toast_areas: Vec::new(),
            active_tasks: Vec::new(),
            last_completed_job: None,
            bottom_progress_area: Rect::default(),
            next_task_order: 0,
            tab_bar_areas: Vec::new(),
            subview_bar_areas: Vec::new(),
            radar_subview_bar_areas: Vec::new(),
            logs_action_areas: Vec::new(),
            view_action_areas: Vec::new(),
            list_body_area: Rect::default(),
            inspector_area: Rect::default(),
            content_area: Rect::default(),
            cleaner_list_state: ListState::default(),
            cleaner_os_traces_list_state: ListState::default(),
            cleaner_domains_list_state: ListState::default(),
            cleaner_cloud_list_state: ListState::default(),
            dev_table_state: TableState::default(),
            dev_list_state: ListState::default(),
            dev_ai_models_list_state: ListState::default(),
            dev_agent_storage_list_state: ListState::default(),
            dev_git_hygiene_list_state: ListState::default(),
            dev_infra_list_state: ListState::default(),
            disk_tree_table_state: TableState::default(),
            disk_flat_table_state: TableState::default(),
            disk_bar_list_state: ListState::default(),
            disk_large_table_state: TableState::default(),
            disk_dupes_list_state: ListState::default(),
            disk_media_dupes_list_state: ListState::default(),
            disk_basket_list_state: ListState::default(),
            disk_insights_list_state: ListState::default(),
            hygiene_list_state: ListState::default(),
            hygiene_body_area: Rect::default(),
            hygiene_row_map: Vec::new(),
            radar_writers_table_state: TableState::default(),
            radar_growth_table_state: TableState::default(),
            radar_audit_table_state: TableState::default(),
            radar_sentinel_table_state: TableState::default(),
            tools_apps_table_state: TableState::default(),
            tools_startup_table_state: TableState::default(),
            tools_optimize_list_state: ListState::default(),
            tools_persistence_table_state: TableState::default(),
            tools_secrets_table_state: TableState::default(),
            tools_privacy_table_state: TableState::default(),
            tools_settings_list_state: ListState::default(),
            tools_upgrades_table_state: TableState::default(),
            logs_table_state: TableState::default(),
            palette_list_state: ListState::default(),
            recovery_subview: RecoverySubView::TrashUndo,
            recovery_undo_sessions: Vec::new(),
            recovery_trash_items: Vec::new(),
            recovery_trash_permission_notices: Vec::new(),
            recovery_trash_scanned: false,
            recovery_last_empty_trash: None,
            recovery_trash_selected: 0,
            recovery_selected_trash_ids: HashSet::new(),
            recovery_snapshots: Vec::new(),
            recovery_snapshot_selected: 0,
            recovery_snapshot_browsing: None,
            recovery_snapshot_rel_path: PathBuf::new(),
            recovery_snapshot_entries: Vec::new(),
            recovery_snapshot_entry_selected: 0,
            recovery_selected_snapshot_paths: BTreeSet::new(),
            recovery_restore_dest,
            recovery_drives: Vec::new(),
            recovery_drive_selected: 0,
            recovery_inspection: None,
            recovery_allow_failing_drive: false,
            recovery_blocked_drive_reason: None,
            recovery_scan_mode: ScanMode::UnusedOnly,
            recovery_scan_session_id: None,
            recovery_scan_source_path: None,
            recovery_scan_progress: None,
            recovery_scan_summary: None,
            recovery_candidates: Vec::new(),
            recovery_candidate_index: HashMap::new(),
            recovery_virtual_tree: Vec::new(),
            recovery_candidate_selected: 0,
            recovery_selected_candidate_ids: BTreeSet::new(),
            recovery_view_tree_mode: false,
            recovery_preview: None,
            recovery_dest_check: None,
            recovery_export_dest,
            recovery_pending_export: false,
            recovery_last_export: None,
            recovery_sessions: Vec::new(),
            recovery_session_selected: 0,
            recovery_image_progress: None,
            recovery_image_summary: None,
            ddrescue_progress: None,
            ddrescue_summary: None,
            lost_partitions: None,
            lost_partition_selected: 0,
            recovery_partitions_table_state: TableState::default(),
            recovery_source_hex: None,
            recovery_hex_offset: 0,
            recovery_categories: ScanCategories::all(),
            recovery_recoverability_filter: RecoverabilityFilter::All,
            recovery_conflict_policy: ConflictPolicy::Rename,
            recovery_dry_run: false,
            ddrescue_max_retries: 2,
            ddrescue_block_size: None,
            ddrescue_skip_size: None,
            mp4_repair_dry_run: false,
            recovery_table_state: TableState::default(),
            recovery_list_state: ListState::default(),
            recovery_vault_list_state: ListState::default(),
            tools_orphans_table_state: TableState::default(),
            tools_extensions_table_state: TableState::default(),
            tools_permissions_list_state: ListState::default(),
            install_baseline: None,
            last_install_diff: None,
            install_traces: Vec::new(),
            install_trace_selected: 0,
            vault_entries: Vec::new(),
            vault_selected: 0,
            last_vault_protect: None,
            last_vault_restore: None,
            last_vault_prune: None,
            last_mp4_repair: None,
            space_analytics: None,
            smart_care_context: None,
            last_cleanerml_import: None,
            last_community_rule_install: None,
            package_ownership: None,
            last_emitted_script_path: None,
            last_winapp2_import: None,
            pending_winapp2_import_path: None,
            last_wipe_free_report: None,
            last_git_optimize: None,
            last_bundle_verify: None,
            pending_verify_bundle_path: None,
            dataset_selected_idx: 0,
            recovery_virtual_tree_expanded: HashSet::new(),
            filename_sanitize_report: None,
            last_filename_sanitize_apply: None,
            media_elf_hygiene: None,
            pup_scan_report: None,
            batch_uninstall_queue: Vec::new(),
            last_batch_uninstall: None,
            last_picked_window: None,
            quarantine_entries: Vec::new(),
            quarantine_selected: 0,
            recovery_quarantine_list_state: ListState::default(),
            last_quarantine_restore: None,
            dataset_statuses: Vec::new(),
            unlocked_volume_session_id: None,
            unlocked_volume_info: None,
            ddrescue_use_domain_map: false,
            ddrescue_allocated_only: true,
            ddrescue_domain_mapfile_path: None,
            ddrescue_domain_map_summary: None,
            ddrescue_fill_marker: "BROOMIE_BADSEC".to_string(),
            ddrescue_last_fill_report: None,
            ddrescue_bad_sector_impact: Vec::new(),
            mp4_mdat_strategy: MdatStrategy::InterleavedAvScan,
            macb_timeline: None,
            keyword_search_report: None,
            keyword_search_regex: false,
            keyword_search_case_insensitive: true,
            nsrl_skip_known_good: false,
            nsrl_filter_report: None,
            snapper_config_name: "root".to_string(),
            snapper_pre_id: 1,
            snapper_post_id: 2,
            snapper_diff: None,
            snapper_rollback_result: None,
            external_carving_rules_count: 0,
            smart_stories: Vec::new(),
            ssd_benchmark_report: None,
            smart_transition_alerts: Vec::new(),
            last_rma_bundle: None,
            evacuation_plan: None,
            evacuation_summary: None,
            acr_stitch_report: None,
            acr_include_lrv: false,
            virtual_raid_session_id: None,
            virtual_raid_inspection: None,
            remote_ssh_report: None,
            remote_upgrade_plan: None,
            remote_upgrade_report: None,
            ecmp_report: None,
            prometheus_metrics_preview: None,
            busy_ops: HashSet::new(),
            cleaner_scanned: false,
            dev_scanned: false,
            logs_loaded: false,
            backend_read_only: false,
            pending_clean_safe_after_scan: false,
            pending_smart_care_after_scan: false,
            sentinel_toggle_pending: false,
            auto_start_toggle_pending: false,
            update_manual_recheck: false,
            passwordless_elevation_active: false,
            passwordless_probe_gen: 0,
            pending_passwordless_fallback: None,
            session_elevation_password: None,
            pending_elevation_password: None,
            pending_cached_elevation_fallback: None,
            next_toast_id: 1,
            selection_dirty: false,
            selection_clamp_runs: 0,
            cached_rail_totals: std::cell::Cell::new(None),
            cached_cleaner_order: std::cell::RefCell::new(None),
            cleaner_row_map_gen: 0,
        }
    }

    /// Overrides the active backend runtime metadata (e.g. when attached to a daemon).
    pub fn with_runtime_info(mut self, runtime_info: BackendRuntimeInfo) -> Self {
        self.runtime_info = runtime_info;
        self
    }

    /// Records whether the attached core backend operates in read-only mode.
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.backend_read_only = read_only;
        self
    }

    /// Returns `true` when the `Logs & Jobs` overlay is open on the `Logs` tab.
    pub fn showing_logs_view(&self) -> bool {
        self.show_logs_jobs_overlay && self.logs_jobs_tab == LogsJobsOverlayTab::Logs
    }

    /// Returns `true` when Junk Radar is currently visible under Monitor or Agents.
    pub fn showing_junk_radar(&self) -> bool {
        (self.active_tab == TabId::Monitor && self.monitor_subview == MonitorSubView::JunkRadar)
            || (self.active_tab == TabId::Agents && self.agents_subview == AgentsSubView::JunkRadar)
    }

    /// Returns `true` when `[0] System & Settings -> Update` is currently visible.
    pub fn showing_update_view(&self) -> bool {
        self.active_tab == TabId::SystemSettings && self.tools_subview == ToolsSubView::Update
    }

    /// Active progressive disclosure mode (`Standard` or `Power`).
    pub fn ui_mode(&self) -> UiMode {
        self.config.ui_mode
    }

    /// Returns `true` when `Power` progressive disclosure mode is active.
    pub fn is_power_mode(&self) -> bool {
        self.config.ui_mode.is_power()
    }

    /// Ordered subviews for `[9] Apps & Upgrades` or `[0] System & Settings`.
    pub fn active_tools_subviews(&self) -> &'static [ToolsSubView] {
        if self.active_tab == TabId::AppsUpgrades {
            &APPS_UPGRADES_SUBVIEWS
        } else {
            &SYSTEM_SETTINGS_SUBVIEWS
        }
    }

    /// Ordered subviews visible in the current [`UiMode`] for `[9]` or `[0]`.
    pub fn visible_tools_subviews(&self) -> Vec<ToolsSubView> {
        let mode = self.ui_mode();
        self.active_tools_subviews()
            .iter()
            .copied()
            .filter(|s| s.visible_in(mode))
            .collect()
    }

    /// Mounted volumes filtered by `disk_include_readonly_mounts` (Power mode).
    pub fn filtered_mounted_volumes(&self) -> Vec<&MountedVolumeInfo> {
        self.mounted_volumes
            .iter()
            .filter(|v| {
                if self.is_power_mode() && self.disk_include_readonly_mounts {
                    true
                } else {
                    !v.is_read_only && !v.is_disk_image
                }
            })
            .collect()
    }

    /// Visible flattened rows in the 4-group collapsible Settings pane.
    pub fn visible_settings_rows(&self) -> Vec<SettingsRow> {
        let mode = self.ui_mode();
        let mut rows = Vec::with_capacity(4 + SETTINGS_COUNT);
        for group in SettingsGroup::ALL {
            rows.push(SettingsRow::GroupHeader(group));
            if self.settings_expanded_groups[group.index()] {
                for &id in group.setting_ids() {
                    if SettingsGroup::is_setting_visible_in(id, mode) {
                        rows.push(SettingsRow::Item(id));
                    }
                }
            }
        }
        rows
    }

    /// Currently selected row in the 4-group Settings view.
    pub fn selected_setting_row(&self) -> Option<SettingsRow> {
        self.visible_settings_rows()
            .get(self.settings_selected)
            .copied()
    }

    /// Toggles expansion state of a Settings group and clamps selection.
    pub fn toggle_settings_group(&mut self, group: SettingsGroup) {
        let idx = group.index();
        self.settings_expanded_groups[idx] = !self.settings_expanded_groups[idx];
        let len = self.visible_settings_rows().len();
        self.settings_selected = clamp_index(self.settings_selected, len);
    }

    /// Expands the group containing `id` and selects its row.
    pub fn expand_and_select_setting(&mut self, id: usize) {
        for group in SettingsGroup::ALL {
            if group.setting_ids().contains(&id) {
                self.settings_expanded_groups[group.index()] = true;
                break;
            }
        }
        if let Some(pos) = self
            .visible_settings_rows()
            .iter()
            .position(|row| *row == SettingsRow::Item(id))
        {
            self.settings_selected = pos;
        }
    }

    /// Returns `true` when the currently active tab/subview renders an interactive or scrollable
    /// inspector/detail pane that [`Action::ToggleFocusPane`] (`w`) can focus.
    pub fn active_view_has_inspector(&self) -> bool {
        if self.show_logs_jobs_overlay {
            return true;
        }
        match self.active_tab {
            TabId::Dashboard => false,
            TabId::Cleaner
            | TabId::DevCaches
            | TabId::Disk
            | TabId::Dupes
            | TabId::Agents
            | TabId::Recovery => true,
            TabId::Monitor => {
                self.last_layout_tier == LayoutTier::Compact
                    || self.monitor_subview != MonitorSubView::Overview
            }
            TabId::AppsUpgrades | TabId::SystemSettings => matches!(
                self.tools_subview,
                ToolsSubView::Apps
                    | ToolsSubView::Upgrades
                    | ToolsSubView::Orphans
                    | ToolsSubView::Extensions
                    | ToolsSubView::Optimize
                    | ToolsSubView::Persistence
                    | ToolsSubView::Secrets
                    | ToolsSubView::Privacy
                    | ToolsSubView::Permissions
                    | ToolsSubView::Update
            ),
        }
    }

    pub fn palette(&self) -> ThemePalette {
        ThemePalette::from_kind(self.theme_kind)
    }

    pub fn set_banner(&mut self, level: StatusLevel, message: impl Into<String>) {
        let msg = message.into();
        if matches!(
            level,
            StatusLevel::Error | StatusLevel::Warning | StatusLevel::Success
        ) {
            self.push_toast(level, "broomie", msg.clone());
        }
        self.status_banner = Some(StatusBanner {
            level,
            message: msg,
        });
    }

    pub(super) fn set_banner_only(&mut self, level: StatusLevel, message: impl Into<String>) {
        self.status_banner = Some(StatusBanner {
            level,
            message: message.into(),
        });
    }

    /// Returns the active Large/Old file size threshold in MiB.
    pub fn large_threshold_mb(&self) -> u64 {
        LARGE_FILE_THRESHOLDS_MB[self.large_threshold_idx % LARGE_FILE_THRESHOLDS_MB.len()]
    }

    /// Returns the active Large/Old file size threshold in bytes.
    pub fn large_threshold_bytes(&self) -> u64 {
        self.large_threshold_mb() * 1024 * 1024
    }

    /// Pushes a floating toast notification, deduplicating identical active `(level, message)` toasts.
    pub fn push_toast(
        &mut self,
        level: StatusLevel,
        source: impl Into<String>,
        message: impl Into<String>,
    ) {
        let source = source.into();
        let message = message.into();
        let now = Instant::now();
        let expires_at = now + toast_ttl(level);

        if let Some(existing) = self
            .toasts
            .iter_mut()
            .find(|t| t.level == level && t.message == message)
        {
            existing.repeat_count = existing.repeat_count.saturating_add(1);
            existing.expires_at = expires_at;
            existing.source = source;
            return;
        }

        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.saturating_add(1);
        self.toasts.insert(
            0,
            ToastNotification {
                id,
                level,
                source,
                message,
                repeat_count: 1,
                expires_at,
            },
        );
        self.toasts.truncate(MAX_QUEUED_TOASTS);
    }

    /// Records a diagnostic entry newest-first (capped at 500), updating unread error badge and optional toast.
    pub fn push_diagnostic(&mut self, entry: DiagnosticEntry, emit_toast: bool) {
        if is_benign_upstream_diagnostic(entry.level, &entry.source, &entry.message) {
            return;
        }
        const BURST_WINDOW_SECS: i64 = 60;

        if entry.id > 0
            && let Some(existing) = self.diagnostic_logs.iter_mut().find(|e| e.id == entry.id)
        {
            existing.occurrence_count = existing.occurrence_count.max(entry.occurrence_count);
            existing.first_seen_at = match (existing.first_seen_at, entry.first_seen_at) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            existing.last_seen_at = match (existing.last_seen_at, entry.last_seen_at) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            existing.timestamp = existing.timestamp.max(entry.timestamp);
            if existing.callsite.is_none() {
                existing.callsite = entry.callsite;
            }
            if existing.span_trace.is_empty() && !entry.span_trace.is_empty() {
                existing.span_trace = entry.span_trace;
            }
            if existing.os_errno.is_none() {
                existing.os_errno = entry.os_errno;
            }
            if existing.error_code.is_none() {
                existing.error_code = entry.error_code;
            }
            return;
        }

        let burst_match = self.diagnostic_logs.iter_mut().take(32).find(|e| {
            !e.is_persisted_history()
                && !entry.is_persisted_history()
                && e.level == entry.level
                && e.source == entry.source
                && e.message == entry.message
                && e.category == entry.category
                && e.callsite == entry.callsite
                && entry
                    .timestamp
                    .signed_duration_since(e.timestamp)
                    .num_seconds()
                    .abs()
                    <= BURST_WINDOW_SECS
        });
        if let Some(existing) = burst_match {
            let bump = entry.occurrence_count.max(1);
            existing.occurrence_count = existing.occurrence_count.saturating_add(bump);
            let earliest = existing
                .first_seen_at
                .unwrap_or(existing.timestamp)
                .min(entry.first_seen_at.unwrap_or(entry.timestamp));
            let latest = existing
                .last_seen_at
                .unwrap_or(existing.timestamp)
                .max(entry.last_seen_at.unwrap_or(entry.timestamp));
            existing.first_seen_at = Some(earliest);
            existing.last_seen_at = Some(latest);
            existing.timestamp = latest;
            if existing.detail.is_none() {
                existing.detail = entry.detail;
            }
            if existing.callsite.is_none() {
                existing.callsite = entry.callsite;
            }
            if existing.span_trace.is_empty() && !entry.span_trace.is_empty() {
                existing.span_trace = entry.span_trace;
            }
            if existing.os_errno.is_none() {
                existing.os_errno = entry.os_errno;
            }
            if existing.error_code.is_none() {
                existing.error_code = entry.error_code;
            }
            if existing.session_id.is_none() {
                existing.session_id = entry.session_id;
            }
            return;
        }

        if entry.level == DiagnosticLevel::Error && !self.showing_logs_view() {
            self.unread_error_count = self.unread_error_count.saturating_add(1);
        }

        if emit_toast {
            match entry.level {
                DiagnosticLevel::Error => {
                    self.push_toast(
                        StatusLevel::Error,
                        entry.source.clone(),
                        entry.message.clone(),
                    );
                }
                DiagnosticLevel::Warn => {
                    self.push_toast(
                        StatusLevel::Warning,
                        entry.source.clone(),
                        entry.message.clone(),
                    );
                }
                DiagnosticLevel::Info => {}
            }
        }

        self.diagnostic_logs.insert(0, entry);
        self.diagnostic_logs.truncate(MAX_DIAGNOSTIC_LOGS);
        if self.showing_logs_view() {
            let logs_len = self.filtered_diagnostic_logs().len();
            self.logs_selected = clamp_index(self.logs_selected, logs_len);
        } else {
            self.selection_dirty = true;
        }
    }

    pub(super) fn merge_historical_diagnostics(&mut self, entries: Vec<DiagnosticEntry>) {
        for entry in entries {
            if let Some(cleared_at) = self.logs_cleared_after
                && entry.timestamp <= cleared_at
            {
                continue;
            }
            if is_benign_upstream_diagnostic(entry.level, &entry.source, &entry.message) {
                continue;
            }
            if is_resolved_historical_schema_warning(
                &entry,
                broomie_core::storage::LATEST_SCHEMA_VERSION,
            ) {
                continue;
            }
            if entry.is_persisted_history() && entry.level < DiagnosticLevel::Warn {
                continue;
            }
            if entry.id > 0
                && let Some(existing) = self.diagnostic_logs.iter_mut().find(|e| {
                    e.id == entry.id
                        && e.level == entry.level
                        && e.source == entry.source
                        && e.message == entry.message
                })
            {
                existing.occurrence_count = existing.occurrence_count.max(entry.occurrence_count);
                existing.first_seen_at = existing.first_seen_at.or(entry.first_seen_at);
                existing.last_seen_at = existing.last_seen_at.or(entry.last_seen_at);
                if existing.callsite.is_none() {
                    existing.callsite = entry.callsite;
                }
                if existing.span_trace.is_empty() && !entry.span_trace.is_empty() {
                    existing.span_trace = entry.span_trace;
                }
                continue;
            }
            let duplicate = self.diagnostic_logs.iter().any(|e| {
                e.origin == entry.origin
                    && e.level == entry.level
                    && e.source == entry.source
                    && e.message == entry.message
            });
            if !duplicate {
                self.diagnostic_logs.push(entry);
            }
        }
        self.diagnostic_logs
            .sort_by_key(|a| std::cmp::Reverse(a.timestamp));
        self.diagnostic_logs.truncate(MAX_DIAGNOSTIC_LOGS);
        if self.showing_logs_view() {
            let logs_len = self.filtered_diagnostic_logs().len();
            self.logs_selected = clamp_index(self.logs_selected, logs_len);
        } else {
            self.selection_dirty = true;
        }
    }

    /// Builds a zero-I/O [`DiagnosticEnvironment`] snapshot from cached TUI state.
    pub fn build_diagnostic_environment(&self) -> DiagnosticEnvironment {
        let runtime_mode = match &self.runtime_info.mode {
            BackendMode::Standalone => "Standalone".to_string(),
            BackendMode::Daemon {
                pid,
                active_jobs,
                persistent,
                ..
            } => format!("Daemon (pid={pid}, jobs={active_jobs}, persistent={persistent})"),
        };
        let install_source = match &self.update_install_target {
            UpdateInstallTarget::StandaloneBinary { .. } => "StandaloneBinary".to_string(),
            UpdateInstallTarget::MacAppBundle { .. } => "MacAppBundle".to_string(),
            UpdateInstallTarget::LinuxAppImage { .. } => "LinuxAppImage".to_string(),
            UpdateInstallTarget::WindowsInstaller { .. } => "WindowsInstaller".to_string(),
            UpdateInstallTarget::Homebrew { formula, .. } => format!("Homebrew({formula})"),
            UpdateInstallTarget::ExternalPackageManager { manager, .. } => {
                format!("External({manager})")
            }
        };
        let macos_signing_mode = self
            .system_permissions
            .macos_signature
            .as_ref()
            .map(|sig| format!("{:?}", sig.kind));
        let tcc_fda_status = if self.system_permissions.is_macos {
            self.system_permissions
                .entries
                .iter()
                .find(|e| e.id == PermissionId::FullDiskAccess)
                .map(|e| format!("{:?}", e.status))
        } else {
            None
        };
        let active_view = self.active_view_breadcrumb_label();
        DiagnosticEnvironment {
            ui_frontend: "TUI".to_string(),
            build_id: self.runtime_info.build_id.clone(),
            git_sha: current_git_sha(),
            build_target: current_build_target(),
            session_id: current_session_id().to_string(),
            schema_version: broomie_core::storage::LATEST_SCHEMA_VERSION,
            runtime_mode,
            install_source,
            macos_signing_mode,
            tcc_fda_status,
            ui_mode: if self.is_power_mode() {
                "Power".to_string()
            } else {
                "Standard".to_string()
            },
            active_view,
            locale: if self.language == Language::Vi {
                "vi".to_string()
            } else {
                "en".to_string()
            },
            breadcrumbs: global_breadcrumbs().snapshot(),
        }
    }

    pub(super) fn active_view_breadcrumb_label(&self) -> String {
        match self.active_tab {
            TabId::Dashboard => "Dashboard".to_string(),
            TabId::Cleaner => format!("Cleaner -> {:?}", self.cleaner_subview),
            TabId::DevCaches => format!("DevCaches -> {:?}", self.dev_subview),
            TabId::Disk => format!("Storage -> {:?}", self.disk_subview),
            TabId::Dupes => "Storage -> Duplicates".to_string(),
            TabId::Recovery => format!("Recovery -> {:?}", self.recovery_subview),
            TabId::Monitor => format!("Monitor -> {:?}", self.monitor_subview),
            TabId::Agents => format!("Agents -> {:?}", self.agents_subview),
            TabId::AppsUpgrades => format!("AppsUpgrades -> {:?}", self.tools_subview),
            TabId::SystemSettings => format!("SystemSettings -> {:?}", self.tools_subview),
        }
    }

    pub(super) fn record_nav_breadcrumb(&self) {
        record_breadcrumb(BreadcrumbKind::Nav, self.active_view_breadcrumb_label());
    }

    /// Removes expired toasts and expired live Trash Undo banners, returning `true` if UI state changed.
    pub fn prune_expired_toasts(&mut self, now: Instant) -> bool {
        let before = self.toasts.len();
        self.toasts.retain(|t| t.expires_at > now);
        let mut changed = self.toasts.len() != before;
        if changed && self.toasts.is_empty() {
            self.toast_areas.clear();
        }
        if let Some(banner) = &self.active_undo_banner
            && banner.expires_at <= now
            && !self.pending_quick_undo
        {
            self.active_undo_banner = None;
            changed = true;
        }
        changed
    }

    /// Dismisses all currently active toast notifications.
    pub fn dismiss_toasts(&mut self) {
        self.toasts.clear();
        self.toast_areas.clear();
    }

    /// Returns severity counts for diagnostic logs currently held in TUI state.
    pub fn diagnostic_counts(&self) -> DiagnosticCounts {
        let mut counts = DiagnosticCounts::default();
        for entry in &self.diagnostic_logs {
            match entry.level {
                DiagnosticLevel::Error => counts.errors += 1,
                DiagnosticLevel::Warn => counts.warnings += 1,
                DiagnosticLevel::Info => counts.infos += 1,
            }
        }
        counts
    }

    /// Returns diagnostic entries matching the active [`LogFilter`] and `/` search query (newest-first).
    /// Returns OS traces matching the active inline search query, sorted by `os_trace_sort_by`.
    pub fn filtered_os_traces(&self) -> Vec<&OsTraceEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut traces: Vec<&OsTraceEntry> = self
            .os_traces
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.name.to_ascii_lowercase().contains(&needle)
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.note.to_ascii_lowercase().contains(&needle)
            })
            .collect();
        let desc = self.os_trace_sort_desc;
        traces.sort_by(|a, b| {
            let primary = match self.os_trace_sort_by {
                CleanupSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                CleanupSortBy::Name => cmp_dir(
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase()),
                    desc,
                ),
                CleanupSortBy::Risk => {
                    // Safe items sort before audit-only items when ascending.
                    let ra = u8::from(!a.safe_to_clean);
                    let rb = u8::from(!b.safe_to_clean);
                    cmp_dir(ra.cmp(&rb), desc)
                }
                CleanupSortBy::Category => {
                    let ka = os_trace_kind_label(a.kind, self.language);
                    let kb = os_trace_kind_label(b.kind, self.language);
                    cmp_dir(ka.cmp(kb), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        traces
    }

    /// Returns flattened selectable rows for `DevSubView::AiModels` matching search query and sorted by `dev_sort_by`.
    pub fn ai_model_rows(&self) -> Vec<AiModelListRow> {
        let Some(inv) = &self.ai_models else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let desc = self.dev_sort_desc;
        let mut rows = Vec::new();

        let mut cluster_indices: Vec<usize> = inv
            .duplicate_clusters
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                needle.is_empty()
                    || c.sha256_or_key.to_ascii_lowercase().contains(&needle)
                    || c.entries.iter().any(|e| {
                        e.model_name.to_ascii_lowercase().contains(&needle)
                            || e.runtime
                                .display_name()
                                .to_ascii_lowercase()
                                .contains(&needle)
                    })
            })
            .map(|(idx, _)| idx)
            .collect();
        cluster_indices.sort_by(|&ia, &ib| {
            let a = &inv.duplicate_clusters[ia];
            let b = &inv.duplicate_clusters[ib];
            let a_name = a
                .entries
                .first()
                .map(|e| e.model_name.to_ascii_lowercase())
                .unwrap_or_default();
            let b_name = b
                .entries
                .first()
                .map(|e| e.model_name.to_ascii_lowercase())
                .unwrap_or_default();
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.reclaimable_bytes.cmp(&b.reclaimable_bytes), desc),
                DevSortBy::Name => cmp_dir(a_name.cmp(&b_name), desc),
                DevSortBy::Risk => cmp_dir(a.entries.len().cmp(&b.entries.len()), desc),
                DevSortBy::Ecosystem => {
                    let ra = a.entries.first().map_or("", |e| e.runtime.display_name());
                    let rb = b.entries.first().map_or("", |e| e.runtime.display_name());
                    cmp_dir(ra.cmp(rb), desc)
                }
            };
            primary
                .then_with(|| b.reclaimable_bytes.cmp(&a.reclaimable_bytes))
                .then_with(|| a_name.cmp(&b_name))
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(
            cluster_indices
                .into_iter()
                .map(AiModelListRow::DuplicateCluster),
        );

        let mut orphan_indices: Vec<usize> = inv
            .orphan_blobs
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                needle.is_empty()
                    || o.model_name.to_ascii_lowercase().contains(&needle)
                    || o.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .map(|(idx, _)| idx)
            .collect();
        orphan_indices.sort_by(|&ia, &ib| {
            let a = &inv.orphan_blobs[ia];
            let b = &inv.orphan_blobs[ib];
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name | DevSortBy::Risk => cmp_dir(
                    a.model_name
                        .to_ascii_lowercase()
                        .cmp(&b.model_name.to_ascii_lowercase()),
                    desc,
                ),
                DevSortBy::Ecosystem => {
                    cmp_dir(a.runtime.display_name().cmp(b.runtime.display_name()), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.model_name
                        .to_ascii_lowercase()
                        .cmp(&b.model_name.to_ascii_lowercase())
                })
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(orphan_indices.into_iter().map(AiModelListRow::Orphan));

        let mut model_indices: Vec<usize> = inv
            .models
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                needle.is_empty()
                    || m.model_name.to_ascii_lowercase().contains(&needle)
                    || m.runtime
                        .display_name()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || m.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .map(|(idx, _)| idx)
            .collect();
        model_indices.sort_by(|&ia, &ib| {
            let a = &inv.models[ia];
            let b = &inv.models[ib];
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name | DevSortBy::Risk => cmp_dir(
                    a.model_name
                        .to_ascii_lowercase()
                        .cmp(&b.model_name.to_ascii_lowercase()),
                    desc,
                ),
                DevSortBy::Ecosystem => {
                    cmp_dir(a.runtime.display_name().cmp(b.runtime.display_name()), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.model_name
                        .to_ascii_lowercase()
                        .cmp(&b.model_name.to_ascii_lowercase())
                })
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(model_indices.into_iter().map(AiModelListRow::Model));
        rows
    }

    /// Returns coding agent storage entries matching the active search query and sorted by `dev_sort_by`.
    pub fn filtered_agent_storage_entries(&self) -> Vec<&AgentStorageEntry> {
        let Some(report) = &self.agent_storage else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut entries: Vec<&AgentStorageEntry> = report
            .entries
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.agent_name.to_ascii_lowercase().contains(&needle)
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.safe_action_hint.to_ascii_lowercase().contains(&needle)
            })
            .collect();
        let desc = self.dev_sort_desc;
        entries.sort_by(|a, b| {
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name => cmp_dir(
                    a.agent_name
                        .to_ascii_lowercase()
                        .cmp(&b.agent_name.to_ascii_lowercase()),
                    desc,
                ),
                DevSortBy::Risk => {
                    let ra = u8::from(!a.can_vacuum);
                    let rb = u8::from(!b.can_vacuum);
                    cmp_dir(ra.cmp(&rb), desc)
                }
                DevSortBy::Ecosystem => cmp_dir(
                    agent_storage_kind_rank(a.kind).cmp(&agent_storage_kind_rank(b.kind)),
                    desc,
                ),
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.agent_name
                        .to_ascii_lowercase()
                        .cmp(&b.agent_name.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        entries
    }

    /// Returns flattened selectable rows for `DevSubView::GitHygiene` matching search query and sorted by `dev_sort_by`.
    pub fn git_hygiene_rows(&self) -> Vec<GitHygieneRow> {
        let Some(report) = &self.git_hygiene else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let desc = self.dev_sort_desc;
        let mut rows = Vec::new();

        let mut wt_indices: Vec<usize> = report
            .worktrees
            .iter()
            .enumerate()
            .filter(|(_, wt)| {
                needle.is_empty()
                    || wt.worktree_name.to_ascii_lowercase().contains(&needle)
                    || wt
                        .worktree_path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || wt
                        .branch
                        .as_deref()
                        .is_some_and(|b| b.to_ascii_lowercase().contains(&needle))
            })
            .map(|(idx, _)| idx)
            .collect();
        wt_indices.sort_by(|&ia, &ib| {
            let a = &report.worktrees[ia];
            let b = &report.worktrees[ib];
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name => cmp_dir(
                    a.worktree_name
                        .to_ascii_lowercase()
                        .cmp(&b.worktree_name.to_ascii_lowercase()),
                    desc,
                ),
                DevSortBy::Risk => {
                    let rank = |w: &broomie_core::cleaners::GitWorktreeInfo| -> u8 {
                        if w.is_dirty {
                            3
                        } else if w.is_unmerged {
                            2
                        } else if w.is_primary_worktree() {
                            0
                        } else {
                            1
                        }
                    };
                    cmp_dir(rank(a).cmp(&rank(b)), desc)
                }
                DevSortBy::Ecosystem => cmp_dir(a.repo_root.cmp(&b.repo_root), desc),
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.worktree_name
                        .to_ascii_lowercase()
                        .cmp(&b.worktree_name.to_ascii_lowercase())
                })
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(wt_indices.into_iter().map(GitHygieneRow::Worktree));

        let mut repo_indices: Vec<usize> = report
            .repos
            .iter()
            .enumerate()
            .filter(|(_, repo)| {
                needle.is_empty()
                    || repo
                        .repo_root
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || repo
                        .branch
                        .as_deref()
                        .is_some_and(|b| b.to_ascii_lowercase().contains(&needle))
            })
            .map(|(idx, _)| idx)
            .collect();
        repo_indices.sort_by(|&ia, &ib| {
            let a = &report.repos[ia];
            let b = &report.repos[ib];
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.git_dir_bytes.cmp(&b.git_dir_bytes), desc),
                DevSortBy::Name | DevSortBy::Ecosystem => {
                    cmp_dir(a.repo_root.cmp(&b.repo_root), desc)
                }
                DevSortBy::Risk => cmp_dir(a.is_dirty.cmp(&b.is_dirty), desc),
            };
            primary
                .then_with(|| b.git_dir_bytes.cmp(&a.git_dir_bytes))
                .then_with(|| a.repo_root.cmp(&b.repo_root))
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(repo_indices.into_iter().map(GitHygieneRow::Repo));
        rows
    }

    /// Returns flattened selectable rows for `DevSubView::DevInfra` matching search query and sorted by `dev_sort_by`.
    pub fn dev_infra_rows(&self) -> Vec<DevInfraRow> {
        let Some(inv) = &self.dev_infra else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let desc = self.dev_sort_desc;
        let sort_by = self.dev_sort_by;
        let mut rows = Vec::new();

        let mut xcode_indices: Vec<usize> = inv
            .xcode
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                needle.is_empty()
                    || e.name.to_ascii_lowercase().contains(&needle)
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .map(|(idx, _)| idx)
            .collect();
        xcode_indices.sort_by(|&ia, &ib| {
            let a = &inv.xcode.entries[ia];
            let b = &inv.xcode.entries[ib];
            let primary = match sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase()),
                    desc,
                ),
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(xcode_indices.into_iter().map(DevInfraRow::Xcode));

        let mut android_indices: Vec<usize> = inv
            .android_gradle
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                needle.is_empty()
                    || e.name.to_ascii_lowercase().contains(&needle)
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .map(|(idx, _)| idx)
            .collect();
        android_indices.sort_by(|&ia, &ib| {
            let a = &inv.android_gradle.entries[ia];
            let b = &inv.android_gradle.entries[ib];
            let primary = match sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase()),
                    desc,
                ),
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(android_indices.into_iter().map(DevInfraRow::AndroidGradle));

        let mut tool_indices: Vec<usize> = inv
            .toolchains
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                needle.is_empty()
                    || e.name.to_ascii_lowercase().contains(&needle)
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .map(|(idx, _)| idx)
            .collect();
        tool_indices.sort_by(|&ia, &ib| {
            let a = &inv.toolchains.entries[ia];
            let b = &inv.toolchains.entries[ib];
            let primary = match sort_by {
                DevSortBy::Size => cmp_dir(a.dedup_bytes.cmp(&b.dedup_bytes), desc),
                DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase()),
                    desc,
                ),
            };
            primary
                .then_with(|| b.dedup_bytes.cmp(&a.dedup_bytes))
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(tool_indices.into_iter().map(DevInfraRow::Toolchain));

        if inv.containers.runtime.is_some()
            && (needle.is_empty() || "docker podman container".contains(&needle))
        {
            rows.push(DevInfraRow::ContainerSummary);
        }

        let mut img_indices: Vec<usize> = inv
            .containers
            .images
            .iter()
            .enumerate()
            .filter(|(_, img)| {
                needle.is_empty()
                    || img.repository.to_ascii_lowercase().contains(&needle)
                    || img.tag.to_ascii_lowercase().contains(&needle)
            })
            .map(|(idx, _)| idx)
            .collect();
        img_indices.sort_by(|&ia, &ib| {
            let a = &inv.containers.images[ia];
            let b = &inv.containers.images[ib];
            let primary = match sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                    a.repository
                        .to_ascii_lowercase()
                        .cmp(&b.repository.to_ascii_lowercase()),
                    desc,
                ),
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(img_indices.into_iter().map(DevInfraRow::ContainerImage));

        let mut vol_indices: Vec<usize> = inv
            .containers
            .volumes
            .iter()
            .enumerate()
            .filter(|(_, vol)| needle.is_empty() || vol.name.to_ascii_lowercase().contains(&needle))
            .map(|(idx, _)| idx)
            .collect();
        vol_indices.sort_by(|&ia, &ib| {
            let a = &inv.containers.volumes[ia];
            let b = &inv.containers.volumes[ib];
            let primary = match sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase()),
                    desc,
                ),
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(vol_indices.into_iter().map(DevInfraRow::ContainerVolume));

        let mut vm_indices: Vec<usize> = inv
            .vm_disks
            .disks
            .iter()
            .enumerate()
            .filter(|(_, disk)| {
                needle.is_empty()
                    || disk.label.to_ascii_lowercase().contains(&needle)
                    || disk
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .map(|(idx, _)| idx)
            .collect();
        vm_indices.sort_by(|&ia, &ib| {
            let a = &inv.vm_disks.disks[ia];
            let b = &inv.vm_disks.disks[ib];
            let primary = match sort_by {
                DevSortBy::Size => cmp_dir(a.physical_bytes.cmp(&b.physical_bytes), desc),
                DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                    a.label
                        .to_ascii_lowercase()
                        .cmp(&b.label.to_ascii_lowercase()),
                    desc,
                ),
            };
            primary
                .then_with(|| b.physical_bytes.cmp(&a.physical_bytes))
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(vm_indices.into_iter().map(DevInfraRow::VmDisk));
        rows
    }

    /// Returns audited persistence entries matching `persistence_hide_verified_os` and search filter.
    pub fn filtered_persistence_entries(&self) -> Vec<&PersistenceEntry> {
        let Some(report) = &self.persistence_audit else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .entries
            .iter()
            .filter(|e| {
                !self.persistence_hide_verified_os || e.trust.status != TrustStatus::VerifiedOs
            })
            .filter(|e| {
                needle.is_empty()
                    || e.name.to_ascii_lowercase().contains(&needle)
                    || e.id.to_ascii_lowercase().contains(&needle)
                    || e.executable_path
                        .as_ref()
                        .is_some_and(|p| p.to_string_lossy().to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Returns redacted secret hygiene findings matching the active search query.
    pub fn filtered_secret_findings(&self) -> Vec<&SecretHygieneFinding> {
        let Some(report) = &self.secret_hygiene else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .findings
            .iter()
            .filter(|f| {
                needle.is_empty()
                    || f.rule_id.to_ascii_lowercase().contains(&needle)
                    || f.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || f.redacted_preview.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Returns application privacy permission entries matching the active search query.
    pub fn filtered_privacy_permissions(&self) -> Vec<&AppPermissionEntry> {
        let Some(report) = &self.privacy_permissions else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .entries
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.app_name.to_ascii_lowercase().contains(&needle)
                    || e.app_id.to_ascii_lowercase().contains(&needle)
                    || e.detail.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn diagnostic_origin_counts(&self) -> (usize, usize) {
        let mut live = 0usize;
        let mut history = 0usize;
        for entry in &self.diagnostic_logs {
            if entry.is_persisted_history() {
                history += 1;
            } else {
                live += 1;
            }
        }
        (live, history)
    }

    pub fn filtered_diagnostic_logs(&self) -> Vec<&DiagnosticEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.diagnostic_logs
            .iter()
            .filter(|entry| match self.log_filter {
                LogFilter::All => true,
                LogFilter::Errors => entry.level == DiagnosticLevel::Error,
                LogFilter::Warnings => entry.level == DiagnosticLevel::Warn,
            })
            .filter(|entry| match self.log_session_filter {
                LogSessionFilter::All => true,
                LogSessionFilter::CurrentSession => !entry.is_persisted_history(),
                LogSessionFilter::History => entry.is_persisted_history(),
            })
            .filter(|entry| {
                needle.is_empty()
                    || entry.source.to_ascii_lowercase().contains(&needle)
                    || entry.message.to_ascii_lowercase().contains(&needle)
                    || entry.level.as_str().to_ascii_lowercase().contains(&needle)
                    || entry
                        .detail
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Records a core error into diagnostic logs, toast stack, and Mini-HUD status banner.
    pub fn record_core_error(&mut self, msg: String) {
        self.push_diagnostic(
            DiagnosticEntry {
                id: 0,
                timestamp: Utc::now(),
                level: DiagnosticLevel::Error,
                source: "core".to_string(),
                message: msg.clone(),
                detail: None,
                origin: DiagnosticOrigin::Live,
                ..DiagnosticEntry::default()
            },
            true,
        );
        self.set_banner_only(StatusLevel::Error, msg);
    }

    /// Records a core error enriched with originating subsystem module, feature, tab, task, and backend mode.
    pub fn record_structured_core_error(
        &mut self,
        module: &str,
        feature: &str,
        task: &str,
        msg: String,
    ) {
        let backend_label = match &self.runtime_info.mode {
            BackendMode::Standalone => "Standalone".to_string(),
            BackendMode::Daemon {
                pid, socket_path, ..
            } => format!("Daemon(pid={pid}, socket={socket_path})"),
        };
        let detail = format!(
            "module={module}\nfeature={feature}\ntab={:?}\ntask={task}\nbackend={backend_label}",
            self.active_tab
        );
        self.push_diagnostic(
            DiagnosticEntry {
                id: 0,
                timestamp: Utc::now(),
                level: DiagnosticLevel::Error,
                source: module.to_string(),
                message: msg.clone(),
                detail: Some(detail),
                origin: DiagnosticOrigin::Live,
                ..DiagnosticEntry::default()
            },
            true,
        );
        self.set_banner_only(StatusLevel::Error, msg);
    }

    pub(crate) fn cleaner_order_cache(&self) -> Option<std::sync::Arc<CleanerOrderCache>> {
        let summary = self.scan_summary.as_ref()?;
        if !self.search_input.value().trim().is_empty() {
            return None;
        }
        let ptr = summary.items.as_ptr() as usize;
        let len = summary.items.len();
        let total_bytes = summary.total_bytes;
        let first_size = summary.items.first().map_or(0, |i| i.size_bytes);
        let last_size = summary.items.last().map_or(0, |i| i.size_bytes);
        if let Some(existing) = self.cached_cleaner_order.borrow().as_ref()
            && existing.ptr == ptr
            && existing.len == len
            && existing.total_bytes == total_bytes
            && existing.first_size == first_size
            && existing.last_size == last_size
            && existing.filter == self.cleaner_category_filter
            && existing.sort_by == self.cleaner_sort_by
            && existing.sort_desc == self.cleaner_sort_desc
        {
            return Some(std::sync::Arc::clone(existing));
        }

        let mut cat_total_count = 0usize;
        let mut indices: Vec<usize> = Vec::new();
        for (idx, item) in summary.items.iter().enumerate() {
            if !matches!(
                item.category,
                CleanerCategory::System
                    | CleanerCategory::Browser
                    | CleanerCategory::App
                    | CleanerCategory::Privacy
                    | CleanerCategory::Remnant
            ) {
                continue;
            }
            cat_total_count += 1;
            let matches_filter = match self.cleaner_category_filter {
                CleanerCategoryFilter::All => true,
                CleanerCategoryFilter::System => {
                    item.category == CleanerCategory::System && !is_installer_clean_item(item)
                }
                CleanerCategoryFilter::UserCache => is_user_cache_clean_item(item),
                CleanerCategoryFilter::Browser => item.category == CleanerCategory::Browser,
                CleanerCategoryFilter::App => item.category == CleanerCategory::App,
                CleanerCategoryFilter::Privacy => item.category == CleanerCategory::Privacy,
                CleanerCategoryFilter::Installers => is_installer_clean_item(item),
            };
            if matches_filter {
                indices.push(idx);
            }
        }
        let sort_by = self.cleaner_sort_by;
        let sort_desc = self.cleaner_sort_desc;
        if !indices.is_sorted_by(|&a, &b| {
            cmp_clean_items(&summary.items[a], &summary.items[b], sort_by, sort_desc)
                != std::cmp::Ordering::Greater
        }) {
            indices.sort_unstable_by(|&a, &b| {
                cmp_clean_items(&summary.items[a], &summary.items[b], sort_by, sort_desc)
            });
        }

        let items_len = indices.len();
        let mut max_size = 1u64;
        let mut id_to_raw_idx = HashMap::with_capacity(items_len);
        for &idx in &indices {
            let item = &summary.items[idx];
            max_size = max_size.max(item.size_bytes);
            id_to_raw_idx.insert(item.id.clone(), idx);
        }
        let show_cat_tag = sort_by != CleanupSortBy::Category;
        let mut row_map = Vec::with_capacity(items_len + 6);
        let mut item_to_row = vec![0usize; items_len];
        let mut cat_headers = Vec::new();
        if sort_by == CleanupSortBy::Category {
            let categories = if sort_desc {
                [
                    CleanerCategory::Remnant,
                    CleanerCategory::Privacy,
                    CleanerCategory::App,
                    CleanerCategory::Browser,
                    CleanerCategory::System,
                ]
            } else {
                [
                    CleanerCategory::System,
                    CleanerCategory::Browser,
                    CleanerCategory::App,
                    CleanerCategory::Privacy,
                    CleanerCategory::Remnant,
                ]
            };
            let mut cursor = 0usize;
            for cat in categories {
                let start = cursor;
                while cursor < items_len && summary.items[indices[cursor]].category == cat {
                    cursor += 1;
                }
                if cursor == start {
                    continue;
                }
                let cat_bytes = indices[start..cursor].iter().fold(0u64, |acc, &i| {
                    acc.saturating_add(summary.items[i].size_bytes)
                });
                let header_row = row_map.len();
                cat_headers.push((header_row, cat, cursor - start, cat_bytes));
                row_map.push(None);
                for (item_idx, slot) in item_to_row.iter_mut().enumerate().take(cursor).skip(start)
                {
                    *slot = row_map.len();
                    row_map.push(Some(item_idx));
                }
            }
        } else {
            for (item_idx, slot) in item_to_row.iter_mut().enumerate().take(items_len) {
                *slot = row_map.len();
                row_map.push(Some(item_idx));
            }
        }

        let next_epoch = self
            .cached_cleaner_order
            .borrow()
            .as_ref()
            .map_or(1, |prev| prev.epoch.saturating_add(1));
        let built = std::sync::Arc::new(CleanerOrderCache {
            ptr,
            len,
            total_bytes,
            first_size,
            last_size,
            filter: self.cleaner_category_filter,
            sort_by,
            sort_desc,
            epoch: next_epoch,
            indices,
            max_size,
            cat_total_count,
            show_cat_tag,
            row_map,
            item_to_row,
            cat_headers,
            id_to_raw_idx,
        });
        *self.cached_cleaner_order.borrow_mut() = Some(std::sync::Arc::clone(&built));
        Some(built)
    }

    pub fn cleaner_selected_summary(&self) -> (usize, u64) {
        if self.selected_item_ids.is_empty() {
            return (0, 0);
        }
        let Some(summary) = &self.scan_summary else {
            return (0, 0);
        };
        if let Some(cache) = self.cleaner_order_cache() {
            let mut count = 0usize;
            let mut bytes = 0u64;
            if self.selected_item_ids.len().saturating_mul(4) <= cache.indices.len() {
                for id in &self.selected_item_ids {
                    if let Some(&raw_idx) = cache.id_to_raw_idx.get(id)
                        && let Some(item) = summary.items.get(raw_idx)
                    {
                        count += 1;
                        bytes = bytes.saturating_add(item.size_bytes);
                    }
                }
            } else {
                for &raw_idx in &cache.indices {
                    if let Some(item) = summary.items.get(raw_idx)
                        && self.selected_item_ids.contains(&item.id)
                    {
                        count += 1;
                        bytes = bytes.saturating_add(item.size_bytes);
                    }
                }
            }
            return (count, bytes);
        }
        let mut count = 0usize;
        let mut bytes = 0u64;
        for item in self.cleaner_items() {
            if self.selected_item_ids.contains(&item.id) {
                count += 1;
                bytes = bytes.saturating_add(item.size_bytes);
            }
        }
        (count, bytes)
    }

    pub fn cleaner_item_at(&self, selected: usize) -> Option<&CleanItem> {
        if let Some(cache) = self.cleaner_order_cache() {
            let summary = self.scan_summary.as_ref()?;
            let len = cache.indices.len();
            if len == 0 {
                return None;
            }
            let &raw_idx = cache.indices.get(selected.min(len - 1))?;
            return summary.items.get(raw_idx);
        }
        let items = self.cleaner_items();
        if items.is_empty() {
            return None;
        }
        items.get(selected.min(items.len() - 1)).copied()
    }

    pub fn cleaner_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut items: Vec<&CleanItem> = summary
            .items
            .iter()
            .filter(|item| {
                matches!(
                    item.category,
                    CleanerCategory::System
                        | CleanerCategory::Browser
                        | CleanerCategory::App
                        | CleanerCategory::Privacy
                        | CleanerCategory::Remnant
                )
            })
            .filter(|item| match self.cleaner_category_filter {
                CleanerCategoryFilter::All => true,
                CleanerCategoryFilter::System => {
                    item.category == CleanerCategory::System && !is_installer_clean_item(item)
                }
                CleanerCategoryFilter::UserCache => is_user_cache_clean_item(item),
                CleanerCategoryFilter::Browser => item.category == CleanerCategory::Browser,
                CleanerCategoryFilter::App => item.category == CleanerCategory::App,
                CleanerCategoryFilter::Privacy => item.category == CleanerCategory::Privacy,
                CleanerCategoryFilter::Installers => is_installer_clean_item(item),
            })
            .filter(|item| {
                needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();
        sort_clean_items_by_cleanup(&mut items, self.cleaner_sort_by, self.cleaner_sort_desc);
        items
    }

    pub fn cleaner_total_count(&self) -> usize {
        let Some(summary) = &self.scan_summary else {
            return 0;
        };
        summary
            .items
            .iter()
            .filter(|item| {
                matches!(
                    item.category,
                    CleanerCategory::System
                        | CleanerCategory::Browser
                        | CleanerCategory::App
                        | CleanerCategory::Privacy
                        | CleanerCategory::Remnant
                )
            })
            .count()
    }

    pub fn rail_summary_bytes(&self) -> (u64, u64) {
        let Some(summary) = &self.scan_summary else {
            return (0, 0);
        };
        if self.search_input.value().trim().is_empty() {
            let key = (
                summary.items.len(),
                summary.total_bytes,
                self.cleaner_category_filter,
                self.dev_ecosystem_filter,
            );
            if let Some((len, tot, cat, eco, c_bytes, d_bytes)) = self.cached_rail_totals.get()
                && (len, tot, cat, eco) == key
            {
                return (c_bytes, d_bytes);
            }
            let c_bytes = self.cleaner_total_bytes();
            let d_bytes = self.dev_total_bytes();
            self.cached_rail_totals
                .set(Some((key.0, key.1, key.2, key.3, c_bytes, d_bytes)));
            (c_bytes, d_bytes)
        } else {
            (self.cleaner_total_bytes(), self.dev_total_bytes())
        }
    }

    pub fn cleaner_total_bytes(&self) -> u64 {
        let Some(summary) = &self.scan_summary else {
            return 0;
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        summary
            .items
            .iter()
            .filter(|item| {
                matches!(
                    item.category,
                    CleanerCategory::System
                        | CleanerCategory::Browser
                        | CleanerCategory::App
                        | CleanerCategory::Privacy
                        | CleanerCategory::Remnant
                )
            })
            .filter(|item| match self.cleaner_category_filter {
                CleanerCategoryFilter::All => true,
                CleanerCategoryFilter::System => {
                    item.category == CleanerCategory::System && !is_installer_clean_item(item)
                }
                CleanerCategoryFilter::UserCache => is_user_cache_clean_item(item),
                CleanerCategoryFilter::Browser => item.category == CleanerCategory::Browser,
                CleanerCategoryFilter::App => item.category == CleanerCategory::App,
                CleanerCategoryFilter::Privacy => item.category == CleanerCategory::Privacy,
                CleanerCategoryFilter::Installers => is_installer_clean_item(item),
            })
            .filter(|item| {
                needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes))
    }

    pub fn dev_total_bytes(&self) -> u64 {
        let Some(summary) = &self.scan_summary else {
            return 0;
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let eco_filter = self.dev_ecosystem_filter;
        summary
            .items
            .iter()
            .filter(|i| {
                matches!(
                    i.category,
                    CleanerCategory::DevGlobal
                        | CleanerCategory::AiAgent
                        | CleanerCategory::DevProject
                )
            })
            .filter(|item| {
                let matches_eco = eco_filter.is_none_or(|eco| classify_dev_ecosystem(item) == eco);
                let matches_search = needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle);
                matches_eco && matches_search
            })
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes))
    }

    pub fn filtered_browser_domains(&self) -> Vec<&DomainStorageEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut domains: Vec<&DomainStorageEntry> = self
            .browser_domains
            .iter()
            .filter(|entry| match self.domain_filter_mode {
                DomainFilterMode::All => true,
                DomainFilterMode::Protected => entry.is_allowlisted,
                DomainFilterMode::Unprotected => !entry.is_allowlisted,
                DomainFilterMode::SuggestedLogins => entry.is_suggested_login,
            })
            .filter(|entry| {
                needle.is_empty()
                    || entry.domain.to_ascii_lowercase().contains(&needle)
                    || entry
                        .browsers
                        .iter()
                        .any(|b| b.to_ascii_lowercase().contains(&needle))
            })
            .collect();
        let desc = self.domain_sort_desc;
        domains.sort_by(|a, b| {
            let primary = match self.domain_sort_by {
                DomainSortBy::Size => cmp_dir(a.total_bytes.cmp(&b.total_bytes), desc),
                DomainSortBy::Domain => cmp_dir(
                    a.domain
                        .to_ascii_lowercase()
                        .cmp(&b.domain.to_ascii_lowercase()),
                    desc,
                ),
                DomainSortBy::Browser => {
                    let lhs_browser = a
                        .browsers
                        .first()
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    let rhs_browser = b
                        .browsers
                        .first()
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    match (lhs_browser.is_empty(), rhs_browser.is_empty()) {
                        (false, true) => std::cmp::Ordering::Less,
                        (true, false) => std::cmp::Ordering::Greater,
                        _ => cmp_dir(lhs_browser.cmp(&rhs_browser), desc),
                    }
                }
                DomainSortBy::Cookies => cmp_dir(a.cookie_count.cmp(&b.cookie_count), desc),
            };
            primary
                .then_with(|| b.total_bytes.cmp(&a.total_bytes))
                .then_with(|| {
                    a.domain
                        .to_ascii_lowercase()
                        .cmp(&b.domain.to_ascii_lowercase())
                })
        });
        domains
    }

    pub fn cloud_clean_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut items: Vec<&CleanItem> = summary
            .items
            .iter()
            .filter(|item| {
                item.cleaner_id == "system.cloud_dehydrate"
                    || item.cleaner_id == "cloud.dehydrate"
                    || matches!(item.method, CleanMethod::CloudDehydrate)
            })
            .filter(|item| {
                needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();
        let desc = self.cloud_sort_desc;
        items.sort_by(|a, b| {
            let primary = match self.cloud_sort_by {
                CloudSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                CloudSortBy::Name => cmp_dir(
                    a.label
                        .to_ascii_lowercase()
                        .cmp(&b.label.to_ascii_lowercase()),
                    desc,
                ),
                CloudSortBy::Provider => cmp_dir(
                    classify_cloud_provider(a).cmp(classify_cloud_provider(b)),
                    desc,
                ),
                CloudSortBy::Status => {
                    let sa = u8::from(!matches!(a.method, CleanMethod::CloudDehydrate));
                    let sb = u8::from(!matches!(b.method, CleanMethod::CloudDehydrate));
                    cmp_dir(sa.cmp(&sb), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.label
                        .to_ascii_lowercase()
                        .cmp(&b.label.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        items
    }

    pub fn eligible_safe_cleaner_items(&self, ignore_filters: bool) -> Vec<CleanItem> {
        let candidates: Vec<&CleanItem> = if ignore_filters {
            self.scan_summary
                .as_ref()
                .map(|s| {
                    s.items
                        .iter()
                        .filter(|item| {
                            matches!(
                                item.category,
                                CleanerCategory::System
                                    | CleanerCategory::Browser
                                    | CleanerCategory::App
                                    | CleanerCategory::Privacy
                                    | CleanerCategory::Remnant
                            )
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            self.cleaner_items()
        };
        candidates
            .into_iter()
            .filter(|item| {
                item.risk == RiskLevel::Safe
                    && item.requires_elevation.is_none()
                    && item.active_pids.is_empty()
            })
            .cloned()
            .collect()
    }

    pub fn browser_privacy_clean_items(&self) -> Vec<CleanItem> {
        let Some(scan) = &self.scan_summary else {
            return Vec::new();
        };
        scan.items
            .iter()
            .filter(|item| item.cleaner_id == "privacy.browser")
            .cloned()
            .map(|mut item| {
                if let CleanMethod::SqliteDomainPrune {
                    ref mut whitelist_domains,
                    ..
                } = item.method
                {
                    *whitelist_domains = self.config.whitelist_domains.clone();
                }
                item
            })
            .collect()
    }

    pub fn toggle_domain_allowlist(&mut self, domain: &str) -> Option<bool> {
        let trimmed = domain.trim();
        if trimmed.is_empty() {
            return None;
        }
        let exists = self
            .config
            .whitelist_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(trimmed));
        let protect = !exists;
        if protect {
            self.config.whitelist_domains.push(trimmed.to_string());
        } else {
            self.config
                .whitelist_domains
                .retain(|d| !d.eq_ignore_ascii_case(trimmed));
        }
        for entry in &mut self.browser_domains {
            if entry.domain.eq_ignore_ascii_case(trimmed) {
                entry.is_allowlisted = protect;
            }
        }
        self.config_dirty = true;
        Some(protect)
    }

    /// Opens the Smart Care safe-fixes confirmation modal when safe items exist, or emits
    /// immediate status + toast feedback when blocked, unscanned, or empty.
    pub fn open_smart_care_confirm_modal_or_feedback(&mut self) -> bool {
        let lang = self.language;
        if self.backend_read_only {
            let msg = tr(lang, "gui.dash.smart_care_readonly").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "smart_care", msg);
            return false;
        }
        let Some(report) = &self.smart_care_report else {
            let msg = tr(lang, "gui.dash.smart_care_unscanned_hint").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "smart_care", msg);
            return false;
        };
        if report.safe_clean_items.is_empty() {
            let msg = tr(lang, "gui.dash.smart_care_empty_msg").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "smart_care", msg);
            return false;
        }
        let safe_count = report.safe_clean_items.len();
        let size_str = crate::components::widgets::format_bytes(report.safe_reclaimable_bytes);
        let skipped = report.skipped_non_safe_count;
        let message = tr_pick(
            lang,
            &format!(
                "Safely move {safe_count} Safe non-elevated item(s) ({size_str}) to Trash?\n{skipped} non-safe or elevated item(s) will remain untouched."
            ),
            &format!(
                "Chuyển an toàn {safe_count} mục An toàn không cần quyền quản trị ({size_str}) vào Thùng rác?\n{skipped} mục không an toàn hoặc cần quyền cao sẽ được giữ nguyên."
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(lang, "modal.confirm_smart_care_title").to_string(),
            message,
            action: ConfirmAction::ApplySmartCareSafe,
        });
        true
    }

    /// Opens the Clean Safe Items confirmation modal when eligible safe non-elevated Cleaner
    /// items exist, or emits immediate toast & banner feedback when blocked, unscanned,
    /// filtered out, or empty.
    pub fn open_clean_safe_confirm_modal_or_feedback(&mut self) -> bool {
        let lang = self.language;
        if self.backend_read_only {
            let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "cleaner", msg);
            return false;
        }
        if self.scan_summary.is_none() {
            let msg = tr(lang, "gui.cleaner.clean_safe_empty").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "cleaner", msg);
            return false;
        }
        let ignore_filters = self.active_tab != TabId::Cleaner;
        let items = self.eligible_safe_cleaner_items(ignore_filters);
        if items.is_empty() {
            let filtered_out =
                !ignore_filters && !self.eligible_safe_cleaner_items(true).is_empty();
            let (level, msg) = if filtered_out {
                (
                    StatusLevel::Warning,
                    tr(lang, "gui.cleaner.clean_safe_filtered_empty").to_string(),
                )
            } else {
                (
                    StatusLevel::Info,
                    tr(lang, "gui.cleaner.clean_safe_empty").to_string(),
                )
            };
            self.set_banner_only(level, msg.clone());
            self.push_toast(level, "cleaner", msg);
            return false;
        }
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let size_str = crate::components::widgets::format_bytes(total_bytes);
        let message = tr_pick(
            lang,
            &format!(
                "Move {} Safe non-elevated item(s) ({size_str}) to Trash?",
                items.len()
            ),
            &format!(
                "Chuyển {} mục An toàn không cần quyền quản trị ({size_str}) vào Thùng rác?",
                items.len()
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(lang, "gui.cleaner.clean_safe").to_string(),
            message,
            action: ConfirmAction::CleanExplicitItems {
                items,
                mode: DeletionMode::Trash,
            },
        });
        true
    }

    /// Detected ecosystems present in scanned developer caches, sorted by total size desc.
    pub fn detected_dev_ecosystems(&self) -> Vec<(DevEcosystem, usize, u64)> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let mut totals: HashMap<DevEcosystem, (usize, u64)> = HashMap::new();
        for item in &summary.items {
            if matches!(
                item.category,
                CleanerCategory::DevGlobal | CleanerCategory::DevProject | CleanerCategory::AiAgent
            ) {
                let eco = classify_dev_ecosystem(item);
                let entry = totals.entry(eco).or_insert((0, 0));
                entry.0 += 1;
                entry.1 = entry.1.saturating_add(item.size_bytes);
            }
        }
        let mut out: Vec<(DevEcosystem, usize, u64)> =
            totals.into_iter().map(|(e, (c, b))| (e, c, b)).collect();
        out.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));
        out
    }

    /// Cycles [`Self::dev_ecosystem_filter`] across `None` (All) and detected ecosystems.
    pub fn cycle_dev_ecosystem_filter(&mut self) {
        let detected: Vec<DevEcosystem> = self
            .detected_dev_ecosystems()
            .into_iter()
            .map(|(e, _, _)| e)
            .collect();
        if detected.is_empty() {
            self.dev_ecosystem_filter = None;
            return;
        }
        self.dev_ecosystem_filter = match self.dev_ecosystem_filter {
            None => Some(detected[0]),
            Some(cur) => detected
                .iter()
                .position(|&e| e == cur)
                .and_then(|pos| detected.get(pos + 1).copied()),
        };
    }

    /// Toggles a Git worktree clean ID in [`Self::selected_worktree_ids`], enforcing primary and
    /// locked/active-CWD safety checks.
    pub fn toggle_worktree_selection(&mut self, clean_id: &str) -> Result<bool, String> {
        let Some(report) = &self.git_hygiene else {
            return Err(tr(self.language, "git_hygiene.empty").to_string());
        };
        let Some(wt) = report
            .worktrees
            .iter()
            .find(|w| w.clean_item_id() == clean_id)
        else {
            return Err(tr(self.language, "git_hygiene.empty").to_string());
        };
        if wt.is_primary_worktree() {
            return Err(tr(self.language, "git_hygiene.badge_primary").to_string());
        }
        if !wt.is_removable() {
            let msg = if wt.is_locked {
                tr(self.language, "git_hygiene.badge_locked").to_string()
            } else {
                tr(self.language, "git_hygiene.dirty_guard").to_string()
            };
            return Err(msg);
        }
        if self.selected_worktree_ids.remove(clean_id) {
            Ok(false)
        } else {
            self.selected_worktree_ids.insert(clean_id.to_string());
            Ok(true)
        }
    }

    /// Selects all safe removable Git worktrees (orphaned or stale agent, never primary/locked/dirty/unmerged).
    pub fn select_all_safe_worktrees(&mut self) -> usize {
        let before = self.selected_worktree_ids.len();
        if let Some(report) = &self.git_hygiene {
            for wt in &report.worktrees {
                if wt.is_safe_for_select_all() {
                    self.selected_worktree_ids.insert(wt.clean_item_id());
                }
            }
        }
        self.selected_worktree_ids.len().saturating_sub(before)
    }

    pub fn dev_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let eco_filter = self.dev_ecosystem_filter;
        let mut items: Vec<&CleanItem> = summary
            .items
            .iter()
            .filter(|i| {
                matches!(
                    i.category,
                    CleanerCategory::DevGlobal
                        | CleanerCategory::AiAgent
                        | CleanerCategory::DevProject
                )
            })
            .filter(|item| {
                let matches_eco = eco_filter.is_none_or(|eco| classify_dev_ecosystem(item) == eco);
                let matches_search = needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle);
                matches_eco && matches_search
            })
            .collect();
        let desc = self.dev_sort_desc;
        items.sort_by(|a, b| {
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name => cmp_dir(
                    a.label
                        .to_ascii_lowercase()
                        .cmp(&b.label.to_ascii_lowercase()),
                    desc,
                ),
                DevSortBy::Risk => cmp_dir(a.risk.cmp(&b.risk), desc),
                DevSortBy::Ecosystem => {
                    let ea = tr(self.language, classify_dev_ecosystem(a).i18n_key());
                    let eb = tr(self.language, classify_dev_ecosystem(b).i18n_key());
                    cmp_dir(ea.cmp(eb), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.label
                        .to_ascii_lowercase()
                        .cmp(&b.label.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        items
    }

    pub fn dev_total_count(&self) -> usize {
        let Some(summary) = &self.scan_summary else {
            return 0;
        };
        summary
            .items
            .iter()
            .filter(|item| {
                matches!(
                    item.category,
                    CleanerCategory::DevGlobal
                        | CleanerCategory::DevProject
                        | CleanerCategory::AiAgent
                )
            })
            .count()
    }

    /// Returns the tree identifier path (`Vec<pid>`) and whether the currently highlighted
    /// agent node has visible children under the active filter.
    pub fn selected_agent_tree_path(&self) -> Option<(Vec<u32>, bool)> {
        fn collect<'a>(
            nodes: &'a [AgentNode],
            prefix: &[u32],
            needle: &str,
            opened: &HashSet<Vec<u32>>,
            seen: &HashSet<Vec<u32>>,
            out: &mut Vec<(Vec<u32>, &'a AgentNode)>,
        ) {
            for node in nodes {
                if !agent_node_or_descendant_matches(node, needle) {
                    continue;
                }
                let mut path = prefix.to_vec();
                path.push(node.pid);
                out.push((path.clone(), node));
                let is_expanded =
                    !needle.is_empty() || opened.contains(&path) || !seen.contains(&path);
                if is_expanded {
                    collect(&node.children, &path, needle, opened, seen, out);
                }
            }
        }
        let snap = self.agents.as_ref()?;
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let opened = self.agent_tree_state.opened();
        let mut all = Vec::new();
        collect(
            &snap.roots,
            &[],
            &needle,
            opened,
            &self.seen_agent_paths,
            &mut all,
        );
        all.get(self.agent_selected.min(all.len().saturating_sub(1)))
            .map(|(path, node)| {
                let has_visible_children = node
                    .children
                    .iter()
                    .any(|child| agent_node_or_descendant_matches(child, &needle));
                (path.clone(), has_visible_children)
            })
    }

    pub fn flattened_agents(&self) -> Vec<(usize, &AgentNode)> {
        fn push_node<'a>(
            out: &mut Vec<(usize, &'a AgentNode)>,
            depth: usize,
            prefix: &[u32],
            node: &'a AgentNode,
            needle: &str,
            opened: &HashSet<Vec<u32>>,
            seen: &HashSet<Vec<u32>>,
        ) {
            if !agent_node_or_descendant_matches(node, needle) {
                return;
            }
            let mut path = prefix.to_vec();
            path.push(node.pid);
            out.push((depth, node));
            let is_expanded = !needle.is_empty() || opened.contains(&path) || !seen.contains(&path);
            if is_expanded {
                for child in &node.children {
                    push_node(out, depth + 1, &path, child, needle, opened, seen);
                }
            }
        }
        let Some(snap) = &self.agents else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let opened = self.agent_tree_state.opened();
        let mut out = Vec::new();
        for root in &snap.roots {
            push_node(
                &mut out,
                0,
                &[],
                root,
                &needle,
                opened,
                &self.seen_agent_paths,
            );
        }
        out
    }

    pub fn agent_total_count(&self) -> usize {
        fn count_nodes(nodes: &[AgentNode]) -> usize {
            nodes.iter().map(|n| 1 + count_nodes(&n.children)).sum()
        }
        self.agents.as_ref().map_or(0, |s| count_nodes(&s.roots))
    }

    /// Returns [`BasketPathStatus`] indicating whether `path` is staged directly, covered
    /// by a staged ancestor directory, or contains staged descendants in [`Self::collector_basket`].
    pub fn basket_path_status(&self, path: &Path) -> BasketPathStatus {
        let items = self.collector_basket.items();
        if items.iter().any(|item| item.path == path) {
            return BasketPathStatus::StagedDirect;
        }
        if items
            .iter()
            .any(|item| item.is_dir && path != item.path && path.starts_with(&item.path))
        {
            return BasketPathStatus::CoveredByAncestor;
        }
        let nested = items
            .iter()
            .filter(|item| item.path != path && item.path.starts_with(path))
            .count();
        if nested > 0 {
            BasketPathStatus::ContainsStagedDescendants(nested)
        } else {
            BasketPathStatus::Unstaged
        }
    }

    pub(super) fn trim_disk_breadcrumb_to_tree(&mut self, tree: &DiskTreeNode) {
        let mut valid_depth = 0usize;
        let mut cur = tree;
        for seg in &self.disk_breadcrumb {
            if let Some(child) = cur.children.iter().find(|c| &c.name == seg) {
                cur = child;
                valid_depth += 1;
            } else {
                break;
            }
        }
        self.disk_breadcrumb.truncate(valid_depth);
    }

    pub fn current_disk_node(&self) -> Option<&DiskTreeNode> {
        let mut cur = self.disk_tree.as_ref()?;
        for seg in &self.disk_breadcrumb {
            if let Some(child) = cur.children.iter().find(|c| &c.name == seg) {
                cur = child;
            } else {
                break;
            }
        }
        Some(cur)
    }

    /// Returns `Some(path)` when the currently drilled-in directory was pruned by `max_depth` or
    /// IPC compaction (empty `children` despite having files or subdirectories) and has not yet
    /// been lazily scanned.
    pub fn active_disk_node_needs_drill_scan(&self) -> Option<PathBuf> {
        let active = self.current_disk_node()?;
        if active.is_dir
            && active.children.is_empty()
            && (active.file_count > 0 || active.dir_count > 0)
            && !self.disk_drill_scanned_paths.contains(&active.path)
        {
            Some(active.path.clone())
        } else {
            None
        }
    }

    /// Splices a lazily scanned subdirectory [`DiskTreeNode`] into [`Self::disk_tree`] while
    /// preserving [`Self::disk_breadcrumb`].
    pub fn merge_disk_subtree(&mut self, subtree: &DiskTreeNode) -> bool {
        let Some(root) = self.disk_tree.as_mut() else {
            return false;
        };
        merge_disk_subtree_recursive(root, subtree)
    }

    pub fn filtered_palette_commands(&self) -> Vec<&PaletteCommand> {
        let Some(palette) = &self.command_palette else {
            return Vec::new();
        };
        let needle = palette.input.value().trim().to_ascii_lowercase();
        palette
            .commands
            .iter()
            .filter(|cmd| {
                needle.is_empty()
                    || cmd.label.to_ascii_lowercase().contains(&needle)
                    || cmd.id.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_disk_children(&self) -> Vec<&DiskTreeNode> {
        let Some(node) = self.current_disk_node() else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut children: Vec<_> = node
            .children
            .iter()
            .filter(|c| needle.is_empty() || c.name.to_ascii_lowercase().contains(&needle))
            .collect();
        let basis = self.disk_size_basis;
        if !children.is_sorted_by_key(|a| std::cmp::Reverse(basis.node_bytes(a))) {
            children.sort_by_key(|a| std::cmp::Reverse(basis.node_bytes(a)));
        }
        children
    }

    /// Returns the parent [`DiskTreeNode`] of [`Self::current_disk_node`] when drilled down.
    pub fn parent_disk_node(&self) -> Option<&DiskTreeNode> {
        if self.disk_breadcrumb.is_empty() {
            return None;
        }
        let mut cur = self.disk_tree.as_ref()?;
        for seg in &self.disk_breadcrumb[..self.disk_breadcrumb.len() - 1] {
            cur = cur.children.iter().find(|c| &c.name == seg)?;
        }
        Some(cur)
    }

    /// Returns `true` when a staged Collector Basket item is a cloud-only dataless placeholder.
    pub fn is_basket_item_cloud_placeholder(&self, item: &BasketItem) -> bool {
        self.disk_scan_extras
            .as_ref()
            .and_then(|e| e.provenance_by_path.get(&item.path))
            .is_some_and(|f| f.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER))
            || (!item.is_dir
                && item.size_bytes == 0
                && broomie_core::platform::detect_cloud_provider_for_path(&item.path).is_some())
    }

    /// Returns combined [`NodeProvenanceFlags`] for `node` from scan extras plus sparse heuristics.
    pub fn provenance_flags_for_node(&self, node: &DiskTreeNode) -> NodeProvenanceFlags {
        let mut flags = self
            .disk_scan_extras
            .as_ref()
            .and_then(|e| e.provenance_by_path.get(&node.path).copied())
            .unwrap_or(NodeProvenanceFlags::NONE);
        if is_sparse_file_entry(
            &node.name,
            node.is_dir,
            flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER),
            node.size_bytes,
            node.apparent_bytes,
        ) {
            flags.insert(NodeProvenanceFlags::SPARSE_FILE);
        }
        flags
    }

    /// Returns global top flat files for the active [`DiskSizeBasis`], preferring pre-compacted
    /// scan extras when available.
    pub fn disk_flat_files(&self) -> Vec<FlatFileEntry> {
        if let Some(extras) = &self.disk_scan_extras {
            let pre = match self.disk_size_basis {
                DiskSizeBasis::Allocated => &extras.precompacted_allocated_flat,
                DiskSizeBasis::Apparent => &extras.precompacted_apparent_flat,
            };
            if !pre.is_empty() {
                return pre.clone();
            }
        }
        let Some(tree) = &self.disk_tree else {
            return Vec::new();
        };
        build_flat_file_index(tree, self.disk_size_basis, 500).0
    }

    /// Returns [`Self::disk_flat_files`] filtered by the active inline search query.
    pub fn filtered_flat_files(&self) -> Vec<FlatFileEntry> {
        let files = self.disk_flat_files();
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        if needle.is_empty() {
            files
        } else {
            files
                .into_iter()
                .filter(|f| {
                    f.name.to_ascii_lowercase().contains(&needle)
                        || f.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                        || f.extension.to_ascii_lowercase().contains(&needle)
                })
                .collect()
        }
    }

    /// Returns aggregated file extension breakdown for the active [`DiskSizeBasis`].
    pub fn disk_extension_breakdown(&self) -> Vec<ExtensionBreakdownEntry> {
        if self.disk_size_basis == DiskSizeBasis::Allocated
            && let Some(extras) = &self.disk_scan_extras
            && !extras.precompacted_extensions.is_empty()
        {
            return extras.precompacted_extensions.clone();
        }
        let Some(tree) = &self.disk_tree else {
            return Vec::new();
        };
        build_flat_file_index(tree, self.disk_size_basis, 0).1
    }

    /// Returns full-tree `(age_matrix, mime_histogram)` for the active [`DiskSizeBasis`].
    pub fn disk_age_and_mime(&self) -> (Vec<AgeMatrixCell>, Vec<MimeHistogramEntry>) {
        if self.disk_size_basis == DiskSizeBasis::Allocated
            && let Some(extras) = &self.disk_scan_extras
            && (!extras.precompacted_age_matrix.is_empty()
                || !extras.precompacted_mime_histogram.is_empty())
        {
            return (
                extras.precompacted_age_matrix.clone(),
                extras.precompacted_mime_histogram.clone(),
            );
        }
        let Some(tree) = &self.disk_tree else {
            return (Vec::new(), Vec::new());
        };
        build_age_matrix_and_mime_histogram(tree, self.disk_size_basis)
    }

    pub fn disk_tree_total_count(&self) -> usize {
        if self.disk_view_mode == SpaceLensViewMode::FlatFiles {
            return self.disk_flat_files().len();
        }
        self.current_disk_node()
            .map_or(0, |node| node.children.len())
    }

    pub fn disk_tree_selectable_len(&self) -> usize {
        if self.current_disk_node().is_none() {
            return 0;
        }
        if self.disk_view_mode == SpaceLensViewMode::FlatFiles {
            return self.filtered_flat_files().len();
        }
        if self.disk_view_mode == SpaceLensViewMode::Tree && self.disk_bar_mode {
            let parent_row = usize::from(!self.disk_breadcrumb.is_empty());
            return self.disk_nested_bar_rows(12).len() + parent_row;
        }
        let children_len = self.filtered_disk_children().len();
        if self.disk_breadcrumb.is_empty() {
            children_len
        } else {
            children_len + 1
        }
    }

    /// Computes `dust`-style nested proportional bar rows for the active disk tree node.
    pub fn disk_nested_bar_rows(&self, bar_width: usize) -> Vec<NestedBarRow> {
        let Some(node) = self.current_disk_node() else {
            return Vec::new();
        };
        let rows = match self.disk_size_basis {
            DiskSizeBasis::Allocated => build_nested_bar_rows(node, 4, 48, bar_width),
            DiskSizeBasis::Apparent => {
                let rebased = clone_disk_node_apparent_basis(node, 4);
                build_nested_bar_rows(&rebased, 4, 48, bar_width)
            }
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        if needle.is_empty() {
            rows
        } else {
            rows.into_iter()
                .filter(|r| {
                    r.depth == 0
                        || r.name.to_ascii_lowercase().contains(&needle)
                        || r.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                })
                .collect()
        }
    }

    pub fn filtered_large_files(&self) -> Vec<&LargeFileEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let min_days = self.large_age_filter.min_days();
        let cat_filter = self.large_category_filter;
        let include_cloud = self.large_include_cloud_placeholders;
        let mut out: Vec<&LargeFileEntry> = self
            .large_files
            .iter()
            .filter(|e| include_cloud || !e.is_cloud_placeholder)
            .filter(|e| min_days.is_none_or(|d| e.age_days >= d))
            .filter(|e| cat_filter.is_none_or(|c| LargeFileCategory::classify(&e.path) == c))
            .filter(|e| {
                needle.is_empty()
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();
        let desc = self.large_sort_desc;
        out.sort_by(|a, b| {
            let ord = match self.large_sort_by {
                LargeSortBy::Size => cmp_dir(
                    a.local_bytes()
                        .cmp(&b.local_bytes())
                        .then_with(|| a.size_bytes.cmp(&b.size_bytes)),
                    desc,
                ),
                LargeSortBy::Age => cmp_dir(a.age_days.cmp(&b.age_days), desc),
                LargeSortBy::Name => {
                    let an = a
                        .path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let bn = b
                        .path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    cmp_dir(an.cmp(&bn), desc)
                }
                LargeSortBy::Category => {
                    let ac = LargeFileCategory::classify(&a.path) as u8;
                    let bc = LargeFileCategory::classify(&b.path) as u8;
                    cmp_dir(ac.cmp(&bc), desc)
                }
            };
            ord.then_with(|| b.local_bytes().cmp(&a.local_bytes()))
                .then_with(|| a.path.cmp(&b.path))
        });
        out
    }

    /// Flattened rows for `Recovery -> DeepScan` Virtual Tree mode (`recovery_view_tree_mode == true`).
    pub fn recovery_virtual_tree_rows(&self) -> Vec<RecoveryVirtualTreeRow> {
        fn walk(
            nodes: &[VirtualTreeNode],
            depth: usize,
            expanded_set: &HashSet<String>,
            needle: &str,
            out: &mut Vec<RecoveryVirtualTreeRow>,
        ) {
            for node in nodes {
                let matches_needle = needle.is_empty()
                    || node.name.to_ascii_lowercase().contains(needle)
                    || node.virtual_path.to_ascii_lowercase().contains(needle)
                    || node_descendant_matches(&node.children, needle);
                if !matches_needle {
                    continue;
                }
                let expanded = !needle.is_empty() || expanded_set.contains(&node.virtual_path);
                out.push(RecoveryVirtualTreeRow {
                    virtual_path: node.virtual_path.clone(),
                    name: node.name.clone(),
                    depth,
                    is_dir: node.is_dir,
                    expanded,
                    child_count: node.children.len(),
                    size_bytes: node.size_bytes,
                    candidate_id: node.candidate_id,
                });
                if node.is_dir && expanded {
                    walk(&node.children, depth + 1, expanded_set, needle, out);
                }
            }
        }
        fn node_descendant_matches(children: &[VirtualTreeNode], needle: &str) -> bool {
            children.iter().any(|c| {
                c.name.to_ascii_lowercase().contains(needle)
                    || c.virtual_path.to_ascii_lowercase().contains(needle)
                    || node_descendant_matches(&c.children, needle)
            })
        }

        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut rows = Vec::new();
        walk(
            &self.recovery_virtual_tree,
            0,
            &self.recovery_virtual_tree_expanded,
            &needle,
            &mut rows,
        );
        rows
    }

    pub fn filtered_duplicate_groups(&self) -> Vec<&DuplicateGroup> {
        let Some(report) = &self.duplicates else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .groups
            .iter()
            .filter(|g| {
                needle.is_empty()
                    || g.hash_hex.to_ascii_lowercase().contains(&needle)
                    || g.paths
                        .iter()
                        .any(|p| p.to_string_lossy().to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    pub fn duplicates_total_count(&self) -> usize {
        self.duplicates.as_ref().map_or(0, |r| r.groups.len())
    }

    /// Returns the flattened list of duplicate group headers and expanded file copy rows.
    pub fn flattened_dupe_rows(&self) -> Vec<DupeListRow> {
        let mut rows = Vec::new();
        for g in self.filtered_duplicate_groups() {
            let expanded = self.expanded_dupe_groups.contains(&g.hash_hex);
            let first_path = g.paths.first().cloned().unwrap_or_default();
            rows.push(DupeListRow::GroupHeader {
                hash_hex: g.hash_hex.clone(),
                file_size: g.file_size,
                copy_count: g.paths.len(),
                wasted_bytes: g.wasted_bytes,
                first_path,
                expanded,
            });
            if expanded {
                for (idx, path) in g.paths.iter().enumerate() {
                    rows.push(DupeListRow::FileCopy {
                        hash_hex: g.hash_hex.clone(),
                        path: path.clone(),
                        file_size: g.file_size,
                        copy_index: idx,
                        total_copies: g.paths.len(),
                    });
                }
            }
        }
        rows
    }

    /// Returns perceptual media duplicate groups matching the active search query.
    pub fn filtered_media_duplicate_groups(&self) -> Vec<&MediaDuplicateGroup> {
        let Some(report) = &self.media_duplicates else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .groups
            .iter()
            .filter(|g| {
                needle.is_empty()
                    || g.group_key.to_ascii_lowercase().contains(&needle)
                    || g.items.iter().any(|i| {
                        i.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                    })
            })
            .collect()
    }

    pub fn media_duplicates_total_count(&self) -> usize {
        self.media_duplicates.as_ref().map_or(0, |r| r.groups.len())
    }

    /// Total number of pagination pages across [`Self::filtered_media_duplicate_groups`].
    pub fn media_total_pages(&self) -> usize {
        let total = self.filtered_media_duplicate_groups().len();
        if total == 0 {
            1
        } else {
            total.div_ceil(MEDIA_DUPE_GROUPS_PER_PAGE)
        }
    }

    /// Returns the active page slice of [`Self::filtered_media_duplicate_groups`].
    pub fn paged_media_duplicate_groups(&self) -> Vec<&MediaDuplicateGroup> {
        let groups = self.filtered_media_duplicate_groups();
        let pages = if groups.is_empty() {
            1
        } else {
            groups.len().div_ceil(MEDIA_DUPE_GROUPS_PER_PAGE)
        };
        let page = self.media_page.min(pages.saturating_sub(1));
        let start = page * MEDIA_DUPE_GROUPS_PER_PAGE;
        groups
            .into_iter()
            .skip(start)
            .take(MEDIA_DUPE_GROUPS_PER_PAGE)
            .collect()
    }

    /// Returns the flattened list of perceptual media duplicate group headers and item rows
    /// for the active pagination page.
    pub fn flattened_media_dupe_rows(&self) -> Vec<MediaDupeListRow> {
        let mut rows = Vec::new();
        for g in self.paged_media_duplicate_groups() {
            let expanded = !self.collapsed_media_groups.contains(&g.group_key);
            rows.push(MediaDupeListRow::GroupHeader {
                group_key: g.group_key.clone(),
                kind: g.kind,
                max_hamming_distance: g.max_hamming_distance,
                item_count: g.items.len(),
                wasted_bytes: g.wasted_bytes,
                expanded,
            });
            if expanded {
                for item in &g.items {
                    rows.push(MediaDupeListRow::MediaFile {
                        group_key: g.group_key.clone(),
                        item: item.clone(),
                    });
                }
            }
        }
        rows
    }

    /// Returns all hygiene entries `(is_broken_symlink, &PathBuf)` matching the active search query.
    pub fn hygiene_entries(&self) -> Vec<(bool, &PathBuf)> {
        let Some(hyg) = &self.hygiene else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut out = Vec::new();
        for p in &hyg.empty_dirs {
            if needle.is_empty() || p.to_string_lossy().to_ascii_lowercase().contains(&needle) {
                out.push((false, p));
            }
        }
        for p in &hyg.broken_symlinks {
            if needle.is_empty() || p.to_string_lossy().to_ascii_lowercase().contains(&needle) {
                out.push((true, p));
            }
        }
        out
    }

    /// Returns structurally broken files matching the active search query.
    pub fn filtered_broken_files(&self) -> Vec<&BrokenFileEntry> {
        let Some(report) = &self.broken_files else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .broken_files
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.format.to_ascii_lowercase().contains(&needle)
                    || e.reason.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Returns mismatched-extension files matching the active search query.
    pub fn filtered_bad_extensions(&self) -> Vec<&BadExtensionEntry> {
        let Some(report) = &self.broken_files else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .bad_extensions
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.current_extension.to_ascii_lowercase().contains(&needle)
                    || e.detected_extension.to_ascii_lowercase().contains(&needle)
                    || e.detected_mime.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Total number of rows rendered in the Disk Hygiene pane (empty dirs, broken symlinks,
    /// structurally broken files, and mismatched extensions).
    pub fn hygiene_display_len(&self) -> usize {
        self.hygiene_entries().len()
            + self.filtered_broken_files().len()
            + self.filtered_bad_extensions().len()
    }

    pub fn filtered_writers(&self) -> Vec<&ProcessWriteSummary> {
        let Some(report) = &self.junk_report else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .top_writers
            .iter()
            .filter(|w| {
                needle.is_empty()
                    || w.app_group.to_ascii_lowercase().contains(&needle)
                    || w.process_name.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_growth(&self) -> Vec<&DirGrowthRecord> {
        let Some(report) = &self.junk_report else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .dir_growth
            .iter()
            .filter(|g| {
                needle.is_empty()
                    || g.category.to_ascii_lowercase().contains(&needle)
                    || g.dir_path.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_audit_logs(&self) -> Vec<&AuditRecord> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.audit_logs
            .iter()
            .filter(|log| match self.audit_mode_filter {
                AuditModeFilter::All => true,
                AuditModeFilter::DryRun => log.deletion_mode.eq_ignore_ascii_case("DryRun"),
                AuditModeFilter::Live => !log.deletion_mode.eq_ignore_ascii_case("DryRun"),
            })
            .filter(|log| match self.audit_outcome_filter {
                AuditOutcomeFilter::All => true,
                AuditOutcomeFilter::Succeeded => !matches!(
                    log.outcome.to_ascii_lowercase().as_str(),
                    "skipped" | "failed" | "error"
                ),
                AuditOutcomeFilter::Skipped => log.outcome.eq_ignore_ascii_case("skipped"),
                AuditOutcomeFilter::Failed => matches!(
                    log.outcome.to_ascii_lowercase().as_str(),
                    "failed" | "error"
                ),
            })
            .filter(|log| {
                needle.is_empty()
                    || log.cleaner_id.to_ascii_lowercase().contains(&needle)
                    || log.outcome.to_ascii_lowercase().contains(&needle)
                    || log.path.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_sentinel_events(&self) -> Vec<&SentinelEventRecord> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.sentinel_events
            .iter()
            .filter(|ev| {
                needle.is_empty()
                    || ev.app_name.to_ascii_lowercase().contains(&needle)
                    || ev.trigger_path.to_ascii_lowercase().contains(&needle)
                    || ev.event_kind.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_installed_apps(&self) -> Vec<&InstalledApp> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut apps: Vec<&InstalledApp> = self
            .installed_apps
            .iter()
            .filter(|a| {
                needle.is_empty()
                    || a.name.to_ascii_lowercase().contains(&needle)
                    || a.identifier.to_ascii_lowercase().contains(&needle)
            })
            .collect();
        let desc = self.apps_sort_desc;
        apps.sort_by(|a, b| {
            let ord = match self.apps_sort_by {
                AppSortBy::Name => {
                    let c = a
                        .name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase());
                    if desc { c.reverse() } else { c }
                }
                AppSortBy::Size => match (a.estimated_size_bytes, b.estimated_size_bytes) {
                    (Some(sa), Some(sb)) => {
                        if desc {
                            sb.cmp(&sa)
                        } else {
                            sa.cmp(&sb)
                        }
                    }
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                },
                AppSortBy::InstallDate => match (a.installed_at, b.installed_at) {
                    (Some(da), Some(db)) => {
                        if desc {
                            db.cmp(&da)
                        } else {
                            da.cmp(&db)
                        }
                    }
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                },
                AppSortBy::Source => {
                    let sa = crate::components::widgets::format_app_source_label(a.source);
                    let sb = crate::components::widgets::format_app_source_label(b.source);
                    let c = sa.cmp(sb);
                    if desc { c.reverse() } else { c }
                }
            };
            ord.then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.identifier.cmp(&b.identifier))
        });
        apps
    }

    /// Returns universal upgrade plan items matching manager/category filter and inline search query.
    pub fn filtered_upgrade_items(&self) -> Vec<&UpgradePlanItem> {
        let Some(plan) = &self.universal_upgrade_plan else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        plan.items
            .iter()
            .filter(|item| match &self.upgrade_manager_filter {
                UpgradeManagerFilter::All => true,
                UpgradeManagerFilter::Os => !is_dev_package_manager(&item.candidate.manager),
                UpgradeManagerFilter::Dev => is_dev_package_manager(&item.candidate.manager),
                UpgradeManagerFilter::Named(name) => {
                    item.candidate.manager.eq_ignore_ascii_case(name)
                }
            })
            .filter(|item| {
                needle.is_empty()
                    || item
                        .candidate
                        .manager
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || item.candidate.name.to_ascii_lowercase().contains(&needle)
                    || item
                        .candidate
                        .update_command
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect()
    }

    /// Returns filtered orphaned app data entries in `[8] Tools -> Orphans`, sorted by `orphan_sort_by`.
    pub fn filtered_orphaned_app_data(&self) -> Vec<&OrphanedAppEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut entries: Vec<&OrphanedAppEntry> = self
            .orphaned_app_data
            .iter()
            .filter(|e| self.orphan_confidence_filter.matches(e.confidence))
            .filter(|e| {
                needle.is_empty()
                    || e.app_guess.to_ascii_lowercase().contains(&needle)
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();
        let desc = self.orphan_sort_desc;
        entries.sort_by(|a, b| {
            let primary = match self.orphan_sort_by {
                OrphanSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                OrphanSortBy::Confidence => cmp_dir(
                    orphan_confidence_rank(a.confidence).cmp(&orphan_confidence_rank(b.confidence)),
                    desc,
                ),
                OrphanSortBy::Name => cmp_dir(
                    a.app_guess
                        .to_ascii_lowercase()
                        .cmp(&b.app_guess.to_ascii_lowercase()),
                    desc,
                ),
                OrphanSortBy::Kind => {
                    let ka = crate::components::widgets::format_remnant_kind_label(
                        a.kind,
                        self.language,
                    );
                    let kb = crate::components::widgets::format_remnant_kind_label(
                        b.kind,
                        self.language,
                    );
                    cmp_dir(ka.cmp(kb), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    orphan_confidence_rank(b.confidence).cmp(&orphan_confidence_rank(a.confidence))
                })
                .then_with(|| {
                    a.app_guess
                        .to_ascii_lowercase()
                        .cmp(&b.app_guess.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        entries
    }

    /// Returns filtered browser extensions in `[8] Tools -> Extensions`.
    pub fn filtered_browser_extensions(&self) -> Vec<&BrowserExtensionInfo> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.browser_extensions
            .iter()
            .filter(|ext| match self.extension_filter {
                ExtensionFilter::All => true,
                ExtensionFilter::RiskyOnly => !ext.risk_flags.is_empty(),
                ExtensionFilter::DisabledOnly => ext.enabled == Some(false),
            })
            .filter(|ext| {
                needle.is_empty()
                    || ext.name.to_ascii_lowercase().contains(&needle)
                    || ext.id.to_ascii_lowercase().contains(&needle)
                    || ext.browser.to_ascii_lowercase().contains(&needle)
                    || ext.profile.to_ascii_lowercase().contains(&needle)
                    || ext
                        .risk_flags
                        .iter()
                        .any(|r| r.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Returns filtered External Volume items in `[2] Cleaner -> External`, sorted by `external_sort_by`.
    pub fn filtered_external_volume_items(&self) -> Vec<&CleanItem> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut items: Vec<&CleanItem> = self
            .external_volume_items
            .iter()
            .filter(|i| {
                needle.is_empty()
                    || i.label.to_ascii_lowercase().contains(&needle)
                    || i.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();
        sort_clean_items_by_cleanup(&mut items, self.external_sort_by, self.external_sort_desc);
        items
    }

    /// Total number of supported coding agent definitions in the live catalog.
    pub fn supported_agent_catalog_total(&self) -> usize {
        let scan_items = self
            .scan_summary
            .as_ref()
            .map_or(&[][..], |s| s.items.as_slice());
        resolve_supported_coding_agents(
            self.agents.as_ref(),
            self.agent_storage.as_ref(),
            scan_items,
            self.secret_hygiene.as_ref(),
        )
        .total_supported
    }

    /// Returns resolved supported coding agent catalog entries filtered by `/` search query.
    pub fn filtered_agent_catalog(&self) -> Vec<ResolvedSupportedAgent> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let scan_items = self
            .scan_summary
            .as_ref()
            .map_or(&[][..], |s| s.items.as_slice());
        resolve_supported_coding_agents(
            self.agents.as_ref(),
            self.agent_storage.as_ref(),
            scan_items,
            self.secret_hygiene.as_ref(),
        )
        .agents
        .into_iter()
        .filter(|a| {
            needle.is_empty()
                || a.agent.display_name.to_ascii_lowercase().contains(&needle)
                || a.agent.id.to_ascii_lowercase().contains(&needle)
        })
        .collect()
    }

    /// Returns combined list of broken & bad-extension paths in `4: Disk -> Duplicates` inspector.
    pub fn broken_and_bad_ext_paths(&self) -> Vec<(PathBuf, u64, String)> {
        let Some(report) = &self.broken_files else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for b in &report.broken_files {
            out.push((
                b.path.clone(),
                b.size_bytes,
                format!("[BROKEN {}] {}", b.format, b.reason),
            ));
        }
        for e in &report.bad_extensions {
            out.push((
                e.path.clone(),
                e.size_bytes,
                format!(
                    "[BAD EXT .{} != .{}]",
                    e.current_extension, e.detected_extension
                ),
            ));
        }
        out
    }

    /// Builds [`CleanItem`] entries for all selected broken/bad-extension paths (or the focused row).
    pub fn selected_broken_clean_items(&self) -> Vec<CleanItem> {
        let entries = self.broken_and_bad_ext_paths();
        let selected: Vec<(PathBuf, u64, String)> = if !self.selected_broken_paths.is_empty() {
            entries
                .into_iter()
                .filter(|(p, _, _)| self.selected_broken_paths.contains(p))
                .collect()
        } else {
            entries
                .get(clamp_index(self.broken_selected, entries.len()))
                .cloned()
                .into_iter()
                .collect()
        };
        selected
            .into_iter()
            .map(|(path, size_bytes, desc)| {
                let mut item = clean_item_from_hygiene_path(&path, false);
                item.size_bytes = size_bytes;
                item.notes = Some(desc);
                item
            })
            .collect()
    }

    /// Active deletion mode for the current tab/subview (`DevCaches` defaults to `Permanent`,
    /// `GitHygiene` worktrees default to `Trash`, and `Cleaner`/`Disk`/`Tools` default to `Trash`).
    pub fn active_deletion_mode(&self) -> DeletionMode {
        match (self.active_tab, self.dev_subview) {
            (TabId::DevCaches, DevSubView::GitHygiene) => self.git_worktree_deletion_mode,
            (TabId::DevCaches, _) => self.dev_deletion_mode,
            _ => self.cleaner_deletion_mode,
        }
    }

    pub(super) fn active_deletion_mode_mut(&mut self) -> &mut DeletionMode {
        match (self.active_tab, self.dev_subview) {
            (TabId::DevCaches, DevSubView::GitHygiene) => &mut self.git_worktree_deletion_mode,
            (TabId::DevCaches, _) => &mut self.dev_deletion_mode,
            _ => &mut self.cleaner_deletion_mode,
        }
    }

    /// Returns a human-friendly localized badge label for a [`DeletionMode`].
    pub fn deletion_mode_label(&self, mode: DeletionMode) -> &'static str {
        match mode {
            DeletionMode::DryRun => {
                tr_pick(self.language, "Dry-Run (Simulate)", "Chạy thử (Không xóa)")
            }
            DeletionMode::Trash => tr_pick(self.language, "Trash (Safe)", "Thùng rác (An toàn)"),
            DeletionMode::Permanent => tr_pick(self.language, "Permanent Delete", "Xóa vĩnh viễn"),
            DeletionMode::Shred => {
                tr_pick(self.language, "Shred (Overwrite)", "Hủy dữ liệu (Ghi đè)")
            }
        }
    }

    /// Short compact pill tag for a [`DeletionMode`] in subview header strips.
    pub fn deletion_mode_short_label(&self, mode: DeletionMode) -> &'static str {
        match mode {
            DeletionMode::DryRun => tr_pick(self.language, "DryRun", "Thử"),
            DeletionMode::Trash => tr_pick(self.language, "Trash", "Thùng rác"),
            DeletionMode::Permanent => tr_pick(self.language, "Perm", "Vĩnh viễn"),
            DeletionMode::Shred => tr_pick(self.language, "Shred", "Hủy"),
        }
    }

    /// Opens an Uninstall Review modal with optional leftover pre-population and system-app warning.
    pub fn open_uninstall_review(&mut self, app: InstalledApp, matched: &[AppRemnant]) {
        let is_system_app = app.is_system_app();
        if is_system_app {
            self.uninstall_remnants_only = true;
        }
        let system_app_reason = app.system_app_reason().map(str::to_string);
        let official_warning =
            official_uninstaller_warning(&app.name, Some(app.identifier.as_str()))
                .map(str::to_string);
        let keep_data = self.uninstall_keep_data;
        let leftovers = matched
            .iter()
            .cloned()
            .map(|remnant| {
                let is_personal_data = is_personal_remnant_path(&remnant.path);
                let selected = !keep_data || !is_personal_data;
                UninstallLeftoverChoice {
                    remnant,
                    selected,
                    is_personal_data,
                }
            })
            .collect();
        self.uninstall_review = Some(UninstallReviewState {
            app: app.clone(),
            is_system_app,
            system_app_reason: system_app_reason.clone(),
            official_warning: official_warning.clone(),
            scanning: matched.is_empty(),
            selected_idx: 0,
            scroll_offset: 0,
            leftovers,
        });
        let mode_label = self.deletion_mode_short_label(self.cleaner_deletion_mode);
        let remnants_only = self.uninstall_remnants_only;
        let verb = if remnants_only {
            tr_pick(self.language, "Remove remnants for", "Dọn dữ liệu thừa cho")
        } else {
            tr_pick(self.language, "Uninstall", "Gỡ cài đặt")
        };
        let mut msg = format!("{verb} `{}` ({}) [{mode_label}]?", app.name, app.identifier);
        if let Some(reason) = system_app_reason {
            msg.push_str("\n\n⚠ ");
            msg.push_str(&reason);
        }
        if let Some(warning) = official_warning {
            msg.push_str("\n\n⚠ ");
            msg.push_str(&warning);
        }
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "modal.confirm_title").to_string(),
            message: msg,
            action: ConfirmAction::UninstallApp {
                identifier: app.identifier,
                remnants_only,
            },
        });
    }

    /// Returns live process bandwidth rows matching the active inline search query.
    pub fn filtered_bandwidth_processes(&self) -> Vec<&ProcessBandwidthEntry> {
        let Some(snap) = &self.process_bandwidth else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let port_filter = parse_port_filter_query(&needle);
        snap.processes
            .iter()
            .filter(|p| {
                if let Some(port) = port_filter {
                    return p.top_hosts.iter().any(|h| h.remote_port == Some(port))
                        || self.pid_matches_port_filter(p.pid, port);
                }
                needle.is_empty()
                    || p.process_name.to_ascii_lowercase().contains(&needle)
                    || p.pid.to_string().contains(&needle)
                    || p.top_hosts
                        .iter()
                        .any(|h| h.remote_host.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Returns discovered lost partition candidates matching the active inline search query.
    pub fn filtered_lost_partitions(&self) -> Vec<&LostPartitionCandidate> {
        let Some(report) = &self.lost_partitions else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .partitions
            .iter()
            .filter(|p| {
                needle.is_empty()
                    || p.filesystem.to_ascii_lowercase().contains(&needle)
                    || p.label
                        .as_deref()
                        .is_some_and(|l| l.to_ascii_lowercase().contains(&needle))
                    || p.index.to_string().contains(&needle)
            })
            .collect()
    }

    /// Returns the currently selected [`InstalledApp`] under the active search filter.
    pub fn selected_installed_app(&self) -> Option<&InstalledApp> {
        let apps = self.filtered_installed_apps();
        apps.get(clamp_index(self.tools_selected, apps.len()))
            .copied()
    }

    /// Partitions `app_remnants` into `(matched_for_app, other_remnants)` for `app`.
    pub fn correlate_app_remnants<'a>(
        &'a self,
        app: Option<&InstalledApp>,
    ) -> (Vec<&'a AppRemnant>, Vec<&'a AppRemnant>) {
        let Some(app) = app else {
            return (Vec::new(), self.app_remnants.iter().collect());
        };
        let mut matched = Vec::new();
        let mut others = Vec::new();
        for r in &self.app_remnants {
            if app_matches_remnant(app, r) {
                matched.push(r);
            } else {
                others.push(r);
            }
        }
        (matched, others)
    }

    pub fn filtered_startup_entries(&self) -> Vec<&StartupEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.startup_entries
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.name.to_ascii_lowercase().contains(&needle)
                    || e.id.to_ascii_lowercase().contains(&needle)
                    || e.command.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Computes the composite 0–100 [`SystemHealthScore`] whenever resource telemetry is available.
    pub fn system_health_score(&self) -> Option<SystemHealthScore> {
        let res = self.resources.as_ref()?;
        let anomalies = self
            .agents
            .as_ref()
            .map(|a| a.zombie_count + a.orphan_count + a.runaway_count)
            .unwrap_or(0);
        Some(compute_health_score_with_hardware(
            res,
            anomalies,
            self.hardware_health.as_ref(),
        ))
    }

    /// Returns optimization recommendations filtered by the active inline search query.
    pub fn filtered_optimizations(&self) -> Vec<&OptimizationRecommendation> {
        let Some(report) = &self.optimizations else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .recommendations
            .iter()
            .filter(|rec| {
                needle.is_empty()
                    || rec.title.to_ascii_lowercase().contains(&needle)
                    || rec.id.to_ascii_lowercase().contains(&needle)
                    || rec
                        .summary
                        .root_cause
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || rec
                        .summary
                        .why_it_matters
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || format_optimization_category_label(rec.category, self.language)
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect()
    }

    /// Returns the total optimization recommendations count before search filtering.
    pub fn optimizations_total_count(&self) -> usize {
        self.optimizations
            .as_ref()
            .map_or(0, |r| r.recommendations.len())
    }

    /// Returns the currently highlighted [`OptimizationRecommendation`] under the active filter.
    pub fn selected_optimization(&self) -> Option<&OptimizationRecommendation> {
        let recs = self.filtered_optimizations();
        recs.get(clamp_index(self.tools_selected, recs.len()))
            .copied()
    }

    pub fn pid_matches_port_filter(&self, pid: u32, port: u16) -> bool {
        let suffix = format!(":{port}");
        if self.process_network.iter().any(|s| {
            s.pid == pid
                && (s.local_ports.contains(&port)
                    || s.remote_endpoints.iter().any(|e| e.ends_with(&suffix)))
        }) {
            return true;
        }
        if let Some(bw) = &self.process_bandwidth {
            return bw
                .processes
                .iter()
                .any(|p| p.pid == pid && p.top_hosts.iter().any(|h| h.remote_port == Some(port)));
        }
        false
    }

    pub fn filtered_aggregated_apps(&self) -> Vec<&AggregatedAppGroup> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let port_filter = parse_port_filter_query(&needle);
        let mut groups: Vec<&AggregatedAppGroup> = self
            .aggregated_apps
            .iter()
            .filter(|g| self.monitor_include_bg_services || !g.is_background_service)
            .filter(|g| {
                if let Some(port) = port_filter {
                    return g
                        .pids
                        .iter()
                        .any(|&pid| self.pid_matches_port_filter(pid, port));
                }
                needle.is_empty()
                    || g.display_name.to_ascii_lowercase().contains(&needle)
                    || g.group_id.to_ascii_lowercase().contains(&needle)
                    || g.pids.iter().any(|p| p.to_string().contains(&needle))
            })
            .collect();
        match self.process_sort {
            ProcessSort::Cpu => groups.sort_by(|a, b| {
                b.total_cpu_percent
                    .total_cmp(&a.total_cpu_percent)
                    .then_with(|| a.group_id.cmp(&b.group_id))
            }),
            ProcessSort::Memory => groups.sort_by(|a, b| {
                b.total_memory_bytes
                    .cmp(&a.total_memory_bytes)
                    .then_with(|| a.group_id.cmp(&b.group_id))
            }),
            ProcessSort::Pid => {
                groups.sort_by_key(|g| g.pids.first().copied().unwrap_or(u32::MAX));
            }
        }
        groups
    }

    pub fn filtered_quarantine_entries(&self) -> Vec<&QuarantineEntryRecord> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.quarantine_entries
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.original_path.to_ascii_lowercase().contains(&needle)
                    || e.reason.to_ascii_lowercase().contains(&needle)
                    || e.rule_id.to_ascii_lowercase().contains(&needle)
                    || e.status.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_top_processes(&self) -> Vec<&TopProcessEntry> {
        let Some(res) = &self.resources else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let port_filter = parse_port_filter_query(&needle);
        let mut procs: Vec<&TopProcessEntry> = res
            .top_processes
            .iter()
            .filter(|p| {
                if let Some(port) = port_filter {
                    return self.pid_matches_port_filter(p.pid, port);
                }
                needle.is_empty()
                    || p.name.to_ascii_lowercase().contains(&needle)
                    || p.pid.to_string().contains(&needle)
            })
            .collect();
        match self.process_sort {
            ProcessSort::Cpu => procs.sort_by(|a, b| {
                b.cpu_percent
                    .total_cmp(&a.cpu_percent)
                    .then_with(|| a.pid.cmp(&b.pid))
            }),
            ProcessSort::Memory => procs.sort_by(|a, b| {
                b.mem_bytes
                    .cmp(&a.mem_bytes)
                    .then_with(|| a.pid.cmp(&b.pid))
            }),
            ProcessSort::Pid => procs.sort_by_key(|p| p.pid),
        }
        procs
    }

    pub fn top_processes_total_count(&self) -> usize {
        self.resources.as_ref().map_or(0, |r| r.top_processes.len())
    }

    /// Returns `true` when at least one detached daemon job is currently `Running`.
    pub fn has_running_daemon_jobs(&self) -> bool {
        self.daemon_background_jobs
            .iter()
            .any(|j| j.state == BackgroundJobState::Running)
    }

    /// Replaces `daemon_background_jobs` with the latest snapshot, returning `true` when the list
    /// changed and recording a 2.5s completion notice if the last running daemon job finished
    /// while no local operations remain active.
    pub fn apply_daemon_jobs_snapshot(&mut self, jobs: Vec<BackgroundJobInfo>) -> bool {
        if self.daemon_background_jobs == jobs {
            return false;
        }
        let prev_running: Vec<BackgroundJobInfo> = self
            .daemon_background_jobs
            .iter()
            .filter(|j| j.state == BackgroundJobState::Running)
            .cloned()
            .collect();
        self.daemon_background_jobs = jobs;
        if self.has_running_daemon_jobs() {
            self.last_completed_job = None;
        } else if !prev_running.is_empty() && !self.is_busy && self.active_tasks.is_empty() {
            let transitioned = prev_running
                .iter()
                .filter_map(|prev| {
                    self.daemon_background_jobs.iter().find(|cur| {
                        cur.job_id == prev.job_id && cur.state != BackgroundJobState::Running
                    })
                })
                .max_by_key(|cur| cur.finished_at.unwrap_or(cur.started_at));
            let notice_source = transitioned.cloned().or_else(|| {
                prev_running
                    .into_iter()
                    .find(|prev| {
                        !self
                            .daemon_background_jobs
                            .iter()
                            .any(|cur| cur.job_id == prev.job_id)
                    })
                    .map(|mut prev| {
                        prev.state = BackgroundJobState::Completed;
                        prev.finished_at = Some(Utc::now());
                        prev
                    })
            });
            if let Some(job) = notice_source {
                let label = if job.label.trim().is_empty() {
                    tr(self.language, "jobs.title").to_string()
                } else {
                    job.label
                };
                let end = job.finished_at.unwrap_or_else(Utc::now);
                let duration_secs = (end - job.started_at).num_seconds().max(0) as u64;
                self.last_completed_job = Some(CompletedTuiJobNotice {
                    label,
                    duration_secs,
                    cancelled: job.state == BackgroundJobState::Cancelled,
                    failed: job.state == BackgroundJobState::Failed,
                    expires_at: Instant::now() + Duration::from_millis(2500),
                });
            }
        }
        self.mark_dirty_and_clamp_selections();
        true
    }

    /// Returns `true` when `op` is currently running in-flight locally.
    pub fn is_busy_op_active(&self, op: BusyOp) -> bool {
        self.busy_ops.contains(&op) || self.active_tasks.iter().any(|t| t.op == op)
    }

    /// Returns `true` when a detached daemon job with matching `dedup_key` is `Running`.
    pub fn has_running_daemon_job_for_key(&self, key: &str) -> bool {
        self.daemon_background_jobs
            .iter()
            .any(|j| j.state == BackgroundJobState::Running && j.dedup_key.as_deref() == Some(key))
    }

    /// Returns `true` when the 1-row unified bottom progress bar should be allocated.
    pub fn has_visible_bottom_progress(&self) -> bool {
        !self.active_tasks.is_empty()
            || self.is_busy
            || self.has_running_daemon_jobs()
            || self
                .last_completed_job
                .as_ref()
                .is_some_and(|n| Instant::now() < n.expires_at)
    }

    /// Clears `last_completed_job` once its 2.5s expiry has elapsed.
    pub fn prune_expired_completed_job(&mut self, now: Instant) -> bool {
        if let Some(notice) = &self.last_completed_job
            && now >= notice.expires_at
        {
            self.last_completed_job = None;
            return true;
        }
        false
    }

    /// Total rows shown in the `[L]` / `F9` Jobs overlay (active local tasks + daemon jobs).
    pub fn overlay_jobs_count(&self) -> usize {
        self.active_tasks.len() + self.daemon_background_jobs.len()
    }

    /// Inserts or refreshes a structured [`ActiveTuiTask`] while preserving `started_at`.
    pub fn upsert_active_task(
        &mut self,
        op: BusyOp,
        kind: TaskKind,
        label: Option<String>,
        detail: Option<String>,
        progress_fraction: Option<f32>,
    ) {
        self.busy_ops.insert(op);
        self.is_busy = true;
        self.last_completed_job = None;
        let scanning_fallback = tr(self.language, "status.scanning");
        let resolved_label = label
            .as_deref()
            .filter(|l| !l.trim().is_empty() && *l != scanning_fallback)
            .map(ToString::to_string)
            .unwrap_or_else(|| op.display_title(self.language));

        if let Some(task) = self.active_tasks.iter_mut().find(|t| t.op == op) {
            task.kind = kind;
            if let Some(lbl) = label.filter(|l| !l.trim().is_empty() && l != scanning_fallback) {
                task.label = lbl;
            }
            if let Some(d) = detail {
                task.detail = d;
            }
            if progress_fraction.is_some() {
                task.progress_fraction = progress_fraction;
            }
        } else {
            self.next_task_order = self.next_task_order.saturating_add(1);
            self.active_tasks.push(ActiveTuiTask {
                op,
                kind,
                label: resolved_label,
                detail: detail.unwrap_or_default(),
                started_at: Instant::now(),
                progress_fraction,
                cancellable: op.is_cancellable_task(),
                started_order: self.next_task_order,
            });
        }
    }

    /// Updates live detail and optional determinate progress fraction for `op`.
    pub fn update_active_task_progress(
        &mut self,
        op: BusyOp,
        detail: String,
        progress_fraction: Option<f32>,
    ) {
        self.busy_ops.insert(op);
        self.is_busy = true;
        if self.busy_label.is_none() {
            self.busy_label = Some(op.display_title(self.language));
        }
        // Preserve the spawned TaskKind (e.g. ScanLostPartition sharing BusyOp::RecoveryScan)
        // so cancellation and tracker cleanup target the actual running task.
        let kind = self
            .active_tasks
            .iter()
            .find(|t| t.op == op)
            .map_or_else(|| op.default_task_kind(), |t| t.kind);
        self.upsert_active_task(op, kind, None, Some(detail), progress_fraction);
    }

    /// Removes active task(s) matching `kind` upon explicit cancellation.
    pub fn cancel_active_task_by_kind(&mut self, kind: TaskKind) {
        let mut removed: Option<ActiveTuiTask> = None;
        let mut idx = 0;
        while idx < self.active_tasks.len() {
            if self.active_tasks[idx].kind == kind {
                let task = self.active_tasks.remove(idx);
                self.busy_ops.remove(&task.op);
                if removed.is_none() {
                    removed = Some(task);
                }
            } else {
                idx += 1;
            }
        }
        if let Some(op) = kind.busy_op() {
            self.busy_ops.remove(&op);
        }
        if self.busy_ops.is_empty() && self.active_tasks.is_empty() {
            self.is_busy = false;
            self.busy_label = None;
            if let Some(task) = removed
                && !self.has_running_daemon_jobs()
            {
                self.last_completed_job = Some(CompletedTuiJobNotice {
                    label: task.label,
                    duration_secs: task.started_at.elapsed().as_secs(),
                    cancelled: true,
                    failed: false,
                    expires_at: Instant::now() + Duration::from_millis(2500),
                });
            }
        }
        self.mark_dirty_and_clamp_selections();
    }

    /// Finishes `op` with explicit cancellation/failure outcome, recording a 2.5s notice if it was the last visible job.
    pub fn finish_busy_with_outcome(&mut self, op: BusyOp, cancelled: bool, failed: bool) {
        self.busy_ops.remove(&op);
        let removed = if let Some(pos) = self.active_tasks.iter().position(|t| t.op == op) {
            Some(self.active_tasks.remove(pos))
        } else {
            None
        };
        if self.busy_ops.is_empty() && self.active_tasks.is_empty() {
            self.is_busy = false;
            self.busy_label = None;
            if let Some(task) = removed
                && !self.has_running_daemon_jobs()
            {
                let elapsed_ms = task.started_at.elapsed().as_millis();
                if !matches!(task.op, BusyOp::DaemonControl)
                    && (elapsed_ms >= 400 || task.op.is_mutation_priority() || cancelled || failed)
                {
                    self.last_completed_job = Some(CompletedTuiJobNotice {
                        label: task.label,
                        duration_secs: task.started_at.elapsed().as_secs(),
                        cancelled,
                        failed,
                        expires_at: Instant::now() + Duration::from_millis(2500),
                    });
                }
            }
        }
        self.mark_dirty_and_clamp_selections();
    }

    /// Computes the primary item for the single 1-row unified bottom progress bar using deterministic 4-tier priority.
    pub fn bottom_progress_snapshot(&self) -> Option<TuiBottomProgressView> {
        struct Candidate {
            priority: u8,
            has_progress: bool,
            started_order: u64,
            stable_key: String,
            source: TuiBottomJobSource,
            title: String,
            detail: String,
            progress_fraction: Option<f32>,
            elapsed_secs: u64,
            cancellable: bool,
        }

        let mut candidates: Vec<Candidate> =
            Vec::with_capacity(self.active_tasks.len() + self.daemon_background_jobs.len() + 1);

        for task in &self.active_tasks {
            let priority = if task.op.is_mutation_priority() {
                100
            } else if task.op.belongs_to_tab(self.active_tab) {
                70
            } else if !task.op.is_secondary_probe() {
                40
            } else {
                20
            };
            candidates.push(Candidate {
                priority,
                has_progress: task.progress_fraction.is_some(),
                started_order: task.started_order,
                stable_key: format!("local:{:?}", task.op),
                source: TuiBottomJobSource::LocalTuiOp(task.op, task.kind),
                title: task.label.clone(),
                detail: task.detail.clone(),
                progress_fraction: task.progress_fraction,
                elapsed_secs: task.started_at.elapsed().as_secs(),
                cancellable: task.cancellable,
            });
        }

        let now_utc = Utc::now();
        for job in &self.daemon_background_jobs {
            if job.state != BackgroundJobState::Running {
                continue;
            }
            let elapsed_secs = (now_utc - job.started_at).num_seconds().max(0) as u64;
            let started_order = job.started_at.timestamp_millis().max(0) as u64;
            let detail = format!(
                "{} {}",
                job.event_count,
                tr(self.language, "jobs.events_suffix")
            );
            candidates.push(Candidate {
                priority: 20,
                has_progress: false,
                started_order,
                stable_key: format!("daemon:{}", job.job_id),
                source: TuiBottomJobSource::DaemonJob(job.job_id.clone()),
                title: job.label.clone(),
                detail,
                progress_fraction: None,
                elapsed_secs,
                cancellable: true,
            });
        }

        if candidates.is_empty() && self.is_busy {
            let title = self
                .busy_label
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| tr(self.language, "status.scanning").to_string());
            candidates.push(Candidate {
                priority: 40,
                has_progress: false,
                started_order: 0,
                stable_key: "synthetic:busy".to_string(),
                source: TuiBottomJobSource::SyntheticBusy,
                title,
                detail: String::new(),
                progress_fraction: None,
                elapsed_secs: 0,
                cancellable: false,
            });
        }

        if !candidates.is_empty() {
            let active_count = candidates.len();
            candidates.sort_by(|a, b| {
                (
                    Reverse(a.priority),
                    Reverse(a.has_progress),
                    a.started_order,
                    &a.stable_key,
                )
                    .cmp(&(
                        Reverse(b.priority),
                        Reverse(b.has_progress),
                        b.started_order,
                        &b.stable_key,
                    ))
            });
            let best = candidates.into_iter().next()?;
            return Some(TuiBottomProgressView {
                source: best.source,
                priority: best.priority,
                title: best.title,
                detail: best.detail,
                progress_fraction: best.progress_fraction,
                elapsed_secs: best.elapsed_secs,
                cancellable: best.cancellable,
                active_count,
                completed_notice: None,
            });
        }

        if let Some(notice) = &self.last_completed_job
            && Instant::now() < notice.expires_at
        {
            let title = if notice.failed {
                tr_fmt(
                    self.language,
                    "progress.bar.failed_fmt",
                    &[("label", &notice.label)],
                )
            } else if notice.cancelled {
                tr_fmt(
                    self.language,
                    "progress.bar.cancelled_fmt",
                    &[("label", &notice.label)],
                )
            } else {
                let elapsed = format_elapsed_compact(notice.duration_secs);
                tr_fmt(
                    self.language,
                    "progress.bar.done_fmt",
                    &[("label", &notice.label), ("elapsed", &elapsed)],
                )
            };
            return Some(TuiBottomProgressView {
                source: TuiBottomJobSource::CompletedNotice,
                priority: 0,
                title,
                detail: String::new(),
                progress_fraction: Some(1.0),
                elapsed_secs: notice.duration_secs,
                cancellable: false,
                active_count: 0,
                completed_notice: Some(notice.clone()),
            });
        }

        None
    }

    pub(super) fn start_busy(&mut self, op: BusyOp, label: Option<String>) {
        self.busy_ops.insert(op);
        self.is_busy = true;
        self.upsert_active_task(op, op.default_task_kind(), label.clone(), None, None);
        if let Some(lbl) = label {
            self.busy_label = Some(lbl);
        } else if self.busy_label.is_none() {
            self.busy_label = Some(tr(self.language, "status.scanning").to_string());
        }
    }

    pub(super) fn finish_busy(&mut self, op: BusyOp) {
        self.finish_busy_with_outcome(op, false, false);
    }

    /// Removes `op` from local busy tracking without recording a completion flash notice,
    /// used when a spawn was skipped because an identical daemon job is already active.
    pub(super) fn clear_unspawned_busy_op(&mut self, op: BusyOp) {
        self.busy_ops.remove(&op);
        self.active_tasks.retain(|t| t.op != op);
        if self.busy_ops.is_empty() && self.active_tasks.is_empty() {
            self.is_busy = false;
            self.busy_label = None;
        }
        self.mark_dirty_and_clamp_selections();
    }

    pub(super) fn clear_busy(&mut self) {
        self.busy_ops.clear();
        self.active_tasks.clear();
        self.is_busy = false;
        self.busy_label = None;
    }

    pub(super) fn clear_non_update_busy(&mut self) {
        self.busy_ops
            .retain(|op| matches!(op, BusyOp::UpdateCheck | BusyOp::UpdateApply));
        self.active_tasks
            .retain(|t| matches!(t.op, BusyOp::UpdateCheck | BusyOp::UpdateApply));
        if self.busy_ops.is_empty() && self.active_tasks.is_empty() {
            self.is_busy = false;
            self.busy_label = None;
        }
    }

    /// Returns human-readable summaries of active in-app tasks or running daemon jobs that block
    /// a normal (non-forced) self-update.
    pub fn active_background_work_for_update(&self) -> Vec<String> {
        let mut items = Vec::new();
        let local_count = self
            .busy_ops
            .iter()
            .filter(|op| {
                !matches!(
                    op,
                    BusyOp::UpdateCheck | BusyOp::UpdateApply | BusyOp::DaemonControl
                )
            })
            .count();
        if local_count > 0 {
            items.push(format!(
                "{} ({local_count})",
                tr(self.language, "update.bg_local_tasks")
            ));
        }

        let running_jobs: Vec<&BackgroundJobInfo> = self
            .daemon_background_jobs
            .iter()
            .filter(|job| job.state == BackgroundJobState::Running)
            .collect();
        if !running_jobs.is_empty() {
            let preview: Vec<&str> = running_jobs
                .iter()
                .take(2)
                .map(|j| j.label.as_str())
                .collect();
            let suffix = if running_jobs.len() > 2 {
                format!(", +{}", running_jobs.len() - 2)
            } else {
                String::new()
            };
            items.push(format!(
                "{} ({}: {}{})",
                tr(self.language, "update.bg_daemon_jobs"),
                running_jobs.len(),
                preview.join(", "),
                suffix,
            ));
        } else {
            let daemon_active_jobs = match (&self.daemon_status_info, &self.runtime_info.mode) {
                (Some(info), _) if info.active_jobs > 0 => info.active_jobs,
                (_, BackendMode::Daemon { active_jobs, .. }) if *active_jobs > 0 => *active_jobs,
                _ => 0,
            };
            if daemon_active_jobs > 0 {
                items.push(format!(
                    "{} ({daemon_active_jobs})",
                    tr(self.language, "update.bg_daemon_jobs")
                ));
            }
        }
        items
    }

    /// Returns `true` when non-update background work or active daemon jobs are currently running.
    pub fn has_active_background_for_update(&self) -> bool {
        !self.active_background_work_for_update().is_empty()
    }

    /// Returns `true` when a modal overlay is currently open in the TUI.
    #[must_use]
    pub fn has_active_modal_for_update_popup(&self) -> bool {
        self.show_help
            || self.command_palette.is_some()
            || self.prompt_modal.is_some()
            || self.elevation_modal.is_some()
            || self.confirm_modal.is_some()
    }

    /// Returns `true` when `res` should open the TUI "New Version Available" modal.
    #[must_use]
    pub fn should_open_update_popup(&self, res: &UpdateCheckResult) -> bool {
        if !res.update_available
            || self.last_update_apply.is_some()
            || self.showing_update_view()
            || self.busy_ops.contains(&BusyOp::UpdateApply)
        {
            return false;
        }
        let latest_norm = broomie_core::strip_v_prefix(&res.latest_version);
        if latest_norm.is_empty() || self.config.is_update_version_skipped(latest_norm) {
            return false;
        }
        if self
            .dismissed_update_version
            .as_deref()
            .is_some_and(|d| broomie_core::strip_v_prefix(d).eq_ignore_ascii_case(latest_norm))
        {
            return false;
        }
        true
    }

    /// Builds the non-destructive "New Version Available" modal for `check`.
    pub fn build_update_available_modal(&self, check: &UpdateCheckResult) -> ConfirmModal {
        let cur = broomie_core::strip_v_prefix(&check.current_version);
        let lat = broomie_core::strip_v_prefix(&check.latest_version);
        let method_lbl = tr(
            self.language,
            self.update_install_target.method().i18n_key(),
        );
        let mut message = format!(
            "{}\n\nv{cur} → v{lat}\n{}: {method_lbl}",
            tr(self.language, "update.popup_subtitle"),
            tr(self.language, "update.method_label"),
        );
        if let Some((mgr, pkg, cmd)) = self.update_install_target.external_manager_info() {
            message.push_str(&format!(
                "\n\n{mgr} ({pkg}): {cmd}\n{}",
                tr(self.language, "update.external_pkg_hint")
            ));
        }
        if let Some(notes) = check
            .notes_excerpt
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
        {
            let excerpt: String = notes.lines().take(6).collect::<Vec<_>>().join("\n");
            message.push_str(&format!(
                "\n\n{}:\n{}",
                tr(self.language, "update.release_notes"),
                excerpt
            ));
        }
        ConfirmModal {
            title: format!("{} (v{lat})", tr(self.language, "update.popup_title")),
            message,
            action: ConfirmAction::UpdateAvailablePrompt,
        }
    }

    /// Opens the queued TUI update popup once no blocking overlay remains open.
    pub fn maybe_flush_pending_update_popup(&mut self) {
        if !self.update_modal_pending || self.has_active_modal_for_update_popup() {
            return;
        }
        self.update_modal_pending = false;
        if let Some(upd) = self.update_check.clone()
            && self.should_open_update_popup(&upd)
        {
            self.confirm_modal = Some(self.build_update_available_modal(&upd));
        }
    }

    /// Dismisses the TUI update announcement popup for the current session.
    pub fn remind_later_update_popup(&mut self) {
        if let Some(ver) = self
            .update_check
            .as_ref()
            .map(|u| broomie_core::strip_v_prefix(&u.latest_version).to_string())
            .filter(|v| !v.is_empty())
        {
            self.dismissed_update_version = Some(ver);
        }
        if matches!(
            self.confirm_modal.as_ref().map(|m| &m.action),
            Some(ConfirmAction::UpdateAvailablePrompt)
        ) {
            self.confirm_modal = None;
        }
        self.update_modal_pending = false;
    }

    /// Records the latest released version as permanently skipped in `config`.
    pub fn skip_current_update_version(&mut self) {
        if let Some(ver) = self
            .update_check
            .as_ref()
            .map(|u| broomie_core::strip_v_prefix(&u.latest_version).to_string())
            .filter(|v| !v.is_empty())
        {
            self.config.skipped_update_version = Some(ver);
        }
        if matches!(
            self.confirm_modal.as_ref().map(|m| &m.action),
            Some(ConfirmAction::UpdateAvailablePrompt)
        ) {
            self.confirm_modal = None;
        }
        self.update_modal_pending = false;
    }

    /// Resolves the planned release asset name for `upd` based on [`Self::update_install_target`].
    pub fn planned_update_asset_name(&self, upd: &UpdateCheckResult) -> Option<String> {
        if let Some(triple) = broomie_core::host_dist_target_triple(&self.profile)
            && let Ok(plan) = broomie_core::plan_update_install(
                upd,
                &self.update_install_target,
                triple,
                UpdatePackage::Cli,
            )
            && !plan.asset_name.is_empty()
        {
            return Some(plan.asset_name);
        }
        upd.asset_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    }

    /// Returns the currently focused [`RecoveryCandidate`] in `Recovery -> DeepScan`,
    /// resolving `row.candidate_id` via `recovery_candidate_index` when Virtual Tree mode
    /// is active (returning `None` on folder rows).
    pub fn selected_deep_scan_candidate(&self) -> Option<&RecoveryCandidate> {
        if self.recovery_view_tree_mode && !self.recovery_virtual_tree.is_empty() {
            let rows = self.recovery_virtual_tree_rows();
            let row = rows.get(clamp_index(self.recovery_candidate_selected, rows.len()))?;
            let candidate_id = row.candidate_id?;
            return self
                .recovery_candidate_index
                .get(&candidate_id)
                .and_then(|&idx| self.recovery_candidates.get(idx))
                .filter(|c| c.id == candidate_id)
                .or_else(|| {
                    self.recovery_candidates
                        .iter()
                        .find(|c| c.id == candidate_id)
                });
        }
        let filtered = self.filtered_recovery_candidates();
        filtered
            .get(clamp_index(
                self.recovery_candidate_selected,
                filtered.len(),
            ))
            .copied()
    }

    /// Clears all TUI recovery candidates and their `O(1)` lookup index.
    pub fn clear_recovery_candidates(&mut self) {
        self.recovery_candidates.clear();
        self.recovery_candidate_index.clear();
    }

    /// Replaces TUI recovery candidates and rebuilds the `O(1)` index in `O(N)`.
    pub fn set_recovery_candidates(&mut self, candidates: Vec<RecoveryCandidate>) {
        self.recovery_candidates = candidates;
        self.recovery_candidate_index.clear();
        self.recovery_candidate_index
            .reserve(self.recovery_candidates.len());
        for (idx, candidate) in self.recovery_candidates.iter().enumerate() {
            self.recovery_candidate_index.insert(candidate.id, idx);
        }
    }

    /// Inserts or updates a single recovery candidate in `O(1)` amortized time.
    pub fn upsert_recovery_candidate(&mut self, candidate: RecoveryCandidate) {
        if let Some(&idx) = self.recovery_candidate_index.get(&candidate.id)
            && let Some(slot) = self.recovery_candidates.get_mut(idx)
        {
            *slot = candidate;
            return;
        }
        let idx = self.recovery_candidates.len();
        self.recovery_candidate_index.insert(candidate.id, idx);
        self.recovery_candidates.push(candidate);
    }

    /// Marks selection state dirty so [`Self::clamp_selections`] refreshes indices before rendering.
    pub fn mark_selection_dirty(&mut self) {
        self.selection_dirty = true;
    }

    pub(super) fn mark_dirty_and_clamp_selections(&mut self) {
        self.selection_dirty = true;
        self.clamp_selections();
    }

    pub fn clamp_selections(&mut self) {
        if !self.selection_dirty {
            return;
        }
        self.selection_dirty = false;
        self.selection_clamp_runs = self.selection_clamp_runs.saturating_add(1);
        match self.cleaner_subview {
            CleanerSubView::Items => {
                let len = self.cleaner_items().len();
                self.cleaner_selected = clamp_index(self.cleaner_selected, len);
            }
            CleanerSubView::OsTraces => {
                let len = self.filtered_os_traces().len();
                self.os_trace_selected = clamp_index(self.os_trace_selected, len);
            }
            CleanerSubView::DomainPrivacy => {
                let len = self.filtered_browser_domains().len();
                self.domain_selected = clamp_index(self.domain_selected, len);
            }
            CleanerSubView::CloudStorage => {
                let len = self.cloud_clean_items().len();
                self.cloud_selected = clamp_index(self.cloud_selected, len);
            }
            CleanerSubView::External => {
                let len = self.filtered_external_volume_items().len();
                self.external_volume_selected = clamp_index(self.external_volume_selected, len);
            }
        }
        match self.dev_subview {
            DevSubView::Caches => {
                let dev_len = self.dev_items().len();
                self.dev_selected = clamp_index(self.dev_selected, dev_len);
            }
            DevSubView::AiModels => {
                let len = self.ai_model_rows().len();
                self.ai_model_selected = clamp_index(self.ai_model_selected, len);
            }
            DevSubView::AgentStorage => {
                let len = self.filtered_agent_storage_entries().len();
                self.agent_storage_selected = clamp_index(self.agent_storage_selected, len);
            }
            DevSubView::GitHygiene => {
                let len = self.git_hygiene_rows().len();
                self.git_hygiene_selected = clamp_index(self.git_hygiene_selected, len);
            }
            DevSubView::DevInfra => {
                let len = self.dev_infra_rows().len();
                self.dev_infra_selected = clamp_index(self.dev_infra_selected, len);
            }
        }
        let monitor_len = if self.monitor_app_groups_mode {
            self.filtered_aggregated_apps().len()
        } else {
            self.filtered_top_processes().len()
        };
        self.monitor_selected = clamp_index(self.monitor_selected, monitor_len);
        self.aggregated_apps_selected = clamp_index(
            self.aggregated_apps_selected,
            self.filtered_aggregated_apps().len(),
        );
        self.trigger_rule_selected =
            clamp_index(self.trigger_rule_selected, self.trigger_rules.len());
        self.app_sleep_selected = clamp_index(self.app_sleep_selected, self.app_sleep_states.len());
        let lock_len = self
            .file_lock_report
            .as_ref()
            .map_or(0, |r| r.holders.len());
        self.file_lock_selected = clamp_index(self.file_lock_selected, lock_len);
        self.network_anomaly_selected =
            clamp_index(self.network_anomaly_selected, self.network_anomalies.len());
        let tm_len = self
            .network_timeline
            .as_ref()
            .map_or(0, |r| r.buckets.len());
        self.network_timeline_scrub_idx = clamp_index(self.network_timeline_scrub_idx, tm_len);
        let bw_len = self.filtered_bandwidth_processes().len();
        self.bandwidth_selected = clamp_index(self.bandwidth_selected, bw_len);
        let agents_len = if self.agents_catalog_open {
            self.filtered_agent_catalog().len()
        } else {
            self.flattened_agents().len()
        };
        if self.agents_catalog_open {
            self.agents_catalog_selected = clamp_index(self.agents_catalog_selected, agents_len);
        } else {
            self.agent_selected = clamp_index(self.agent_selected, agents_len);
        }
        let usage_len = self
            .agent_usage
            .as_ref()
            .map_or(0, |r| r.by_harness.len().max(r.by_project.len()));
        self.agent_usage_selected = clamp_index(self.agent_usage_selected, usage_len);
        let mcp_len = self
            .mcp_security
            .as_ref()
            .map_or(0, |r| r.findings.len().max(r.servers.len()));
        self.mcp_sec_selected = clamp_index(self.mcp_sec_selected, mcp_len);
        let fw_len = self.mcp_firewall.as_ref().map_or(0, |r| r.alerts.len());
        self.firewall_selected = clamp_index(self.firewall_selected, fw_len);
        self.flight_selected = clamp_index(self.flight_selected, self.flight_sessions.len());
        self.proposal_selected = clamp_index(self.proposal_selected, self.signed_proposals.len());
        let spike_len = self.causal_forensics.as_ref().map_or(0, |g| g.spikes.len());
        self.causal_spike_selected = clamp_index(self.causal_spike_selected, spike_len);
        let disk_len = match self.disk_subview {
            DiskSubView::Tree => self.disk_tree_selectable_len(),
            DiskSubView::LargeOld => self.filtered_large_files().len(),
            DiskSubView::Duplicates => {
                if self.media_dupe_mode {
                    self.flattened_media_dupe_rows().len()
                } else {
                    self.flattened_dupe_rows().len()
                }
            }
            DiskSubView::Basket => self.collector_basket.len(),
            DiskSubView::Insights => self.hidden_space_insights.len(),
        };
        let broken_len = self.broken_and_bad_ext_paths().len();
        self.broken_selected = clamp_index(self.broken_selected, broken_len);
        if self.disk_subview == DiskSubView::Duplicates && self.media_dupe_mode {
            let pages = self.media_total_pages();
            self.media_page = self.media_page.min(pages.saturating_sub(1));
            let paged_len = self.flattened_media_dupe_rows().len();
            self.media_cursor = clamp_index(self.media_cursor, paged_len);
        } else if self.disk_subview == DiskSubView::Basket {
            self.disk_basket_selected = clamp_index(self.disk_basket_selected, disk_len);
        } else if self.disk_subview == DiskSubView::Insights {
            self.disk_insights_selected = clamp_index(self.disk_insights_selected, disk_len);
        } else {
            self.disk_selected = clamp_index(self.disk_selected, disk_len);
        }
        let hygiene_len = self.hygiene_display_len();
        self.hygiene_selected = clamp_index(self.hygiene_selected, hygiene_len);
        let radar_len = match self.radar_subview {
            RadarSubView::Writers => self.filtered_writers().len(),
            RadarSubView::Growth => self.filtered_growth().len(),
            RadarSubView::Audit => self.filtered_audit_logs().len(),
            RadarSubView::Sentinel => self.filtered_sentinel_events().len(),
        };
        self.radar_selected = clamp_index(self.radar_selected, radar_len);
        self.disk_snapshot_selected =
            clamp_index(self.disk_snapshot_selected, self.disk_snapshots.len());
        let settings_len = self.visible_settings_rows().len();
        let tools_len = match self.tools_subview {
            ToolsSubView::Apps => self.filtered_installed_apps().len(),
            ToolsSubView::Upgrades => self.filtered_upgrade_items().len(),
            ToolsSubView::Orphans => self.filtered_orphaned_app_data().len(),
            ToolsSubView::Extensions => self.filtered_browser_extensions().len(),
            ToolsSubView::Permissions => self.system_permissions.entries.len(),
            ToolsSubView::Startup => self.filtered_startup_entries().len(),
            ToolsSubView::Optimize => self.filtered_optimizations().len(),
            ToolsSubView::Persistence => self.filtered_persistence_entries().len(),
            ToolsSubView::Secrets => self.filtered_secret_findings().len(),
            ToolsSubView::Privacy => self.filtered_privacy_permissions().len(),
            ToolsSubView::Settings => settings_len,
            ToolsSubView::Update => 0,
        };
        match self.tools_subview {
            ToolsSubView::Persistence => {
                self.persistence_selected = clamp_index(self.persistence_selected, tools_len);
            }
            ToolsSubView::Secrets => {
                self.secret_selected = clamp_index(self.secret_selected, tools_len);
            }
            ToolsSubView::Privacy => {
                self.privacy_selected = clamp_index(self.privacy_selected, tools_len);
            }
            ToolsSubView::Orphans => {
                self.orphan_selected = clamp_index(self.orphan_selected, tools_len);
            }
            ToolsSubView::Extensions => {
                self.extension_selected = clamp_index(self.extension_selected, tools_len);
            }
            ToolsSubView::Permissions => {
                self.permissions_selected = clamp_index(self.permissions_selected, tools_len);
            }
            ToolsSubView::Settings => {
                self.settings_selected = clamp_index(self.settings_selected, settings_len);
            }
            _ => {
                self.tools_selected = clamp_index(self.tools_selected, tools_len);
            }
        }
        self.daemon_job_selected = clamp_index(self.daemon_job_selected, self.overlay_jobs_count());
        let logs_len = self.filtered_diagnostic_logs().len();
        self.logs_selected = clamp_index(self.logs_selected, logs_len);
        let trash_len = self.filtered_recovery_trash_items().len();
        self.recovery_trash_selected = clamp_index(self.recovery_trash_selected, trash_len);
        let snap_len = if self.recovery_snapshot_browsing.is_some() {
            let parent_row = usize::from(!self.recovery_snapshot_rel_path.as_os_str().is_empty());
            self.recovery_snapshot_entries.len() + parent_row
        } else {
            self.recovery_snapshots.len()
        };
        if self.recovery_snapshot_browsing.is_some() {
            self.recovery_snapshot_entry_selected =
                clamp_index(self.recovery_snapshot_entry_selected, snap_len);
        } else {
            self.recovery_snapshot_selected =
                clamp_index(self.recovery_snapshot_selected, snap_len);
        }
        self.recovery_drive_selected =
            clamp_index(self.recovery_drive_selected, self.recovery_drives.len());
        let cand_len = if self.recovery_view_tree_mode && !self.recovery_virtual_tree.is_empty() {
            self.recovery_virtual_tree_rows().len()
        } else {
            self.filtered_recovery_candidates().len()
        };
        self.recovery_candidate_selected = clamp_index(self.recovery_candidate_selected, cand_len);
        self.recovery_session_selected =
            clamp_index(self.recovery_session_selected, self.recovery_sessions.len());
        let part_len = self.filtered_lost_partitions().len();
        self.lost_partition_selected = clamp_index(self.lost_partition_selected, part_len);
        self.install_trace_selected =
            clamp_index(self.install_trace_selected, self.install_traces.len());
        let vault_len = self.filtered_vault_entries().len();
        self.vault_selected = clamp_index(self.vault_selected, vault_len);
        let quar_len = self.filtered_quarantine_entries().len();
        self.quarantine_selected = clamp_index(self.quarantine_selected, quar_len);
    }

    pub fn filtered_recovery_trash_items(&self) -> Vec<&TrashItem> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.recovery_trash_items
            .iter()
            .filter(|item| {
                needle.is_empty()
                    || item.name.to_ascii_lowercase().contains(&needle)
                    || item
                        .original_path
                        .as_ref()
                        .is_some_and(|p| p.to_string_lossy().to_ascii_lowercase().contains(&needle))
                    || item
                        .trash_path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect()
    }

    pub fn filtered_recovery_candidates(&self) -> Vec<&RecoveryCandidate> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let all_categories = self.recovery_categories == ScanCategories::all();
        self.recovery_candidates
            .iter()
            .filter(|cand| {
                all_categories
                    || self
                        .recovery_categories
                        .contains(media_category_from_label(&cand.kind))
            })
            .filter(|cand| {
                self.recovery_recoverability_filter
                    .matches(cand.recoverability)
            })
            .filter(|cand| {
                needle.is_empty()
                    || cand.kind.to_ascii_lowercase().contains(&needle)
                    || cand.extension.to_ascii_lowercase().contains(&needle)
                    || cand
                        .original_name
                        .as_ref()
                        .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
                    || cand
                        .virtual_path
                        .as_ref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Evaluates a [`DestinationCheck`] for Recovery candidate export:
    /// - `SameDrive` is hard-blocked (banner + error toast, no modal).
    /// - `Unknown` opens an explicit confirmation modal warning the user.
    /// - `Separate` opens the standard export confirmation modal.
    pub fn open_recovery_export_confirm(&mut self, check: DestinationCheck) {
        let Some(session_id) = self.recovery_scan_session_id.clone() else {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "recovery.scan.empty"),
            );
            return;
        };
        let candidate_ids: Vec<u64> = if !self.recovery_selected_candidate_ids.is_empty() {
            self.recovery_selected_candidate_ids
                .iter()
                .copied()
                .collect()
        } else {
            self.selected_deep_scan_candidate()
                .map(|c| vec![c.id])
                .unwrap_or_default()
        };
        if candidate_ids.is_empty() {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "status.nothing_selected"),
            );
            return;
        }
        let dest_dir = self.recovery_export_dest.clone();
        match check {
            DestinationCheck::SameDrive { reason } => {
                let msg = format!(
                    "{}\n{reason}",
                    tr(self.language, "recovery.warn.same_drive_blocked")
                );
                self.confirm_modal = None;
                self.set_banner(StatusLevel::Error, msg);
            }
            DestinationCheck::Unknown { reason } => {
                let title = tr(self.language, "recovery.warn.unknown_drive_title").to_string();
                let message = format!(
                    "{}\n\n{}\n-> {} ({} item(s))",
                    tr(self.language, "recovery.warn.unknown_drive_confirm"),
                    reason,
                    dest_dir.display(),
                    candidate_ids.len(),
                );
                self.confirm_modal = Some(ConfirmModal {
                    title,
                    message,
                    action: ConfirmAction::RecoveryExport {
                        session_id,
                        candidate_ids,
                        dest_dir,
                        allow_unknown_destination: true,
                    },
                });
            }
            DestinationCheck::Separate => {
                let title = tr(self.language, "recovery.confirm.export_title").to_string();
                let count = candidate_ids.len();
                let dest_display = dest_dir.display();
                let message = tr_pick(
                    self.language,
                    &format!("Export {count} recovered file(s) to:\n{dest_display}"),
                    &format!("Xuất {count} tệp đã khôi phục tới:\n{dest_display}"),
                )
                .to_string();
                self.confirm_modal = Some(ConfirmModal {
                    title,
                    message,
                    action: ConfirmAction::RecoveryExport {
                        session_id,
                        candidate_ids,
                        dest_dir,
                        allow_unknown_destination: false,
                    },
                });
            }
        }
    }

    /// Triggers destination safety check (or opens export modal if already checked for the same source/dest).
    pub fn request_recovery_export(&mut self) -> Vec<TuiEffect> {
        let Some(source_path) = self.recovery_scan_source_path.clone().or_else(|| {
            let drives = &self.recovery_drives;
            drives
                .get(clamp_index(self.recovery_drive_selected, drives.len()))
                .map(|d| d.device_path.clone())
        }) else {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "recovery.scan.empty"),
            );
            return Vec::new();
        };

        let dest_dir = self.recovery_export_dest.clone();
        if let Some((cached_src, cached_dst, cached_check)) = &self.recovery_dest_check
            && *cached_src == source_path
            && *cached_dst == dest_dir
        {
            let check = cached_check.clone();
            self.open_recovery_export_confirm(check);
            return Vec::new();
        }

        self.recovery_pending_export = true;
        vec![TuiEffect::DispatchCore(
            CoreCommand::CheckRecoveryDestination {
                source_path,
                dest_dir,
            },
        )]
    }

    /// Removes cleaned item IDs from `scan_summary`, `smart_care_report`, and `selected_item_ids`, recomputing totals.
    pub fn prune_cleaned_item_ids(&mut self, cleaned_ids: &[String]) {
        if cleaned_ids.is_empty() {
            return;
        }
        let cleaned: HashSet<&str> = cleaned_ids.iter().map(String::as_str).collect();
        self.selected_item_ids
            .retain(|id| !cleaned.contains(id.as_str()));
        if let Some(summary) = &mut self.scan_summary {
            summary
                .items
                .retain(|item| !cleaned.contains(item.id.as_str()));
            let valid_ids: HashSet<&str> = summary.items.iter().map(|i| i.id.as_str()).collect();
            self.selected_item_ids
                .retain(|id| valid_ids.contains(id.as_str()));
            let (total_bytes, selected_bytes) =
                compute_dedup_scan_totals(&summary.items, &self.selected_item_ids);
            summary.total_bytes = total_bytes;
            summary.selected_bytes = selected_bytes;
        }
        if let Some(report) = &mut self.smart_care_report {
            report
                .safe_clean_items
                .retain(|item| !cleaned.contains(item.id.as_str()));
            let all_safe_ids: HashSet<String> = report
                .safe_clean_items
                .iter()
                .map(|i| i.id.clone())
                .collect();
            let (dedup_safe_bytes, _) =
                compute_dedup_scan_totals(&report.safe_clean_items, &all_safe_ids);
            report.safe_reclaimable_bytes = dedup_safe_bytes;
        }
        self.mark_dirty_and_clamp_selections();
    }

    /// Returns recovery vault entries matching the active `/` search filter.
    pub fn filtered_vault_entries(&self) -> Vec<&VaultEntryRecord> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.vault_entries
            .iter()
            .filter(|entry| {
                needle.is_empty()
                    || entry.id.to_ascii_lowercase().contains(&needle)
                    || entry.original_path.to_ascii_lowercase().contains(&needle)
                    || entry.watched_root.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }
}

pub(super) fn find_relative_breadcrumb(
    node: &DiskTreeNode,
    target_path: &std::path::Path,
    trail: &mut Vec<String>,
) -> bool {
    if node.path == target_path {
        return true;
    }
    for child in &node.children {
        if child.is_dir {
            trail.push(child.name.clone());
            if find_relative_breadcrumb(child, target_path, trail) {
                return true;
            }
            trail.pop();
        }
    }
    false
}

/// Returns `true` if `node` or any of its descendants matches the lowercased filter `needle`.
pub(crate) fn agent_node_or_descendant_matches(node: &AgentNode, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let self_matches = node.name.to_ascii_lowercase().contains(needle)
        || node.harness_id.to_ascii_lowercase().contains(needle);
    self_matches
        || node
            .children
            .iter()
            .any(|child| agent_node_or_descendant_matches(child, needle))
}

pub(super) fn sync_agent_tree_open_state(
    tree_state: &mut TreeState<u32>,
    seen_paths: &mut HashSet<Vec<u32>>,
    roots: &[AgentNode],
) {
    fn collect_parent_paths(
        nodes: &[AgentNode],
        prefix: &[u32],
        live: &mut HashSet<Vec<u32>>,
        ordered: &mut Vec<Vec<u32>>,
    ) {
        for node in nodes {
            if !node.children.is_empty() {
                let mut path = prefix.to_vec();
                path.push(node.pid);
                if live.insert(path.clone()) {
                    ordered.push(path.clone());
                }
                collect_parent_paths(&node.children, &path, live, ordered);
            }
        }
    }

    let mut live_paths = HashSet::new();
    let mut ordered_paths = Vec::new();
    collect_parent_paths(roots, &[], &mut live_paths, &mut ordered_paths);
    seen_paths.retain(|p| live_paths.contains(p));
    for path in ordered_paths {
        if seen_paths.insert(path.clone()) {
            tree_state.open(path);
        }
    }
}

pub(super) fn app_matches_remnant(app: &InstalledApp, remnant: &AppRemnant) -> bool {
    let r_name = remnant.app_name.trim().to_ascii_lowercase();
    if r_name.is_empty() {
        return false;
    }
    let app_name = app.name.trim().to_ascii_lowercase();
    let app_id = app.identifier.trim().to_ascii_lowercase();
    if r_name == app_name || r_name == app_id {
        return true;
    }
    if r_name.len() >= 3 && (app_name.contains(&r_name) || app_id.contains(&r_name)) {
        return true;
    }
    if app_name.len() >= 3 && r_name.contains(&app_name) {
        return true;
    }
    if app_id.len() >= 3 && r_name.contains(&app_id) {
        return true;
    }
    if let Some(last_seg) = app_id.rsplit('.').next()
        && last_seg.len() >= 3
        && (r_name == last_seg || r_name.contains(last_seg) || last_seg.contains(&r_name))
    {
        return true;
    }
    false
}

pub(super) fn push_bounded(buf: &mut Vec<u64>, val: u64, cap: usize) {
    if buf.len() >= cap {
        buf.remove(0);
    }
    buf.push(val);
}

pub fn clamp_index(idx: usize, len: usize) -> usize {
    if len == 0 { 0 } else { idx.min(len - 1) }
}

pub(super) fn rect_contains(rect: Rect, col: u16, row: u16) -> bool {
    col >= rect.x
        && col < rect.x.saturating_add(rect.width)
        && row >= rect.y
        && row < rect.y.saturating_add(rect.height)
}

pub(super) fn compute_dedup_scan_totals(
    items: &[CleanItem],
    selected_ids: &HashSet<String>,
) -> (u64, u64) {
    let mut covered_ids: HashSet<&str> = HashSet::new();
    for full_id in [DOCKER_SYSTEM_PRUNE_ID, PODMAN_SYSTEM_PRUNE_ID] {
        if items.iter().any(|i| i.id == full_id) {
            for &id in conflicting_prune_item_ids(full_id) {
                covered_ids.insert(id);
            }
        }
    }
    let total_bytes = items
        .iter()
        .filter(|i| !covered_ids.contains(i.id.as_str()))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let selected_bytes = items
        .iter()
        .filter(|i| selected_ids.contains(&i.id) && !covered_ids.contains(i.id.as_str()))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    (total_bytes, selected_bytes)
}

pub(super) fn shift_index(cur: usize, delta: isize, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    if delta < 0 {
        cur.saturating_sub(delta.unsigned_abs())
    } else {
        (cur.saturating_add(delta as usize)).min(len - 1)
    }
}

pub(super) fn shift_wrap(cur: usize, delta: isize, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let m = len as isize;
    (((cur as isize + delta) % m) + m) as usize % len
}

/// Sanitizes a drive ID into a cross-platform filename stem for `.img` outputs.
pub fn sanitize_drive_image_stem(drive_id: &str) -> String {
    let mut out = String::with_capacity(drive_id.len());
    let mut prev_underscore = false;
    for ch in drive_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            if ch == '_' {
                if !prev_underscore && !out.is_empty() {
                    out.push('_');
                    prev_underscore = true;
                }
            } else {
                out.push(ch);
                prev_underscore = false;
            }
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "drive".to_string()
    } else {
        out
    }
}

/// Returns the default initial [`PathBuf`] used when scanning disk spaces.
pub fn default_disk_root(paths: &StandardPaths) -> PathBuf {
    paths.home.clone()
}

/// Maps a recovery candidate `kind` string into its [`MediaCategory`].
pub fn media_category_from_label(kind: &str) -> MediaCategory {
    let lower = kind.to_ascii_lowercase();
    if lower.contains("image") || lower.contains("photo") || lower.contains("raw") {
        MediaCategory::Image
    } else if lower.contains("video") || lower.contains("movie") {
        MediaCategory::Video
    } else if lower.contains("audio") || lower.contains("sound") || lower.contains("music") {
        MediaCategory::Audio
    } else if lower.contains("archive") || lower.contains("zip") || lower.contains("compressed") {
        MediaCategory::Archive
    } else if lower.contains("database") || lower.contains("sqlite") {
        MediaCategory::Database
    } else if lower.contains("doc") || lower.contains("pdf") || lower.contains("text") {
        MediaCategory::Document
    } else {
        MediaCategory::Other
    }
}

/// Returns `true` when a package manager belongs to a developer / language toolchain ecosystem.
pub fn is_dev_package_manager(manager: &str) -> bool {
    matches!(
        manager.to_ascii_lowercase().as_str(),
        "cargo"
            | "rustup"
            | "uv"
            | "pip"
            | "pipx"
            | "npm"
            | "pnpm"
            | "yarn"
            | "bun"
            | "go"
            | "deno"
            | "mise"
            | "gem"
            | "composer"
    )
}

/// Heuristic indicating whether a remnant path holds personal documents or user settings rather
/// than disposable cache/binary artifacts.
pub fn is_personal_remnant_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains("documents")
        || lower.contains("desktop")
        || lower.contains("downloads")
        || lower.contains("/.config/")
        || lower.contains("\\appdata\\roaming\\")
        || lower.contains("/preferences/")
}

/// Drains post-completion follow-up [`CoreCommand`]s triggered by mutations (such as refreshing
/// Space Lens after a Collector Basket clean while preserving breadcrumbs, or reloading Installed
/// Apps + Remnants + Orphans after a live uninstall/remnant/orphan clean).
pub fn take_post_event_commands(state: &mut AppState) -> Vec<CoreCommand> {
    let mut cmds = Vec::new();
    if std::mem::take(&mut state.basket_refresh_needed) {
        let root = state
            .disk_scanned_root
            .clone()
            .unwrap_or_else(|| state.paths.home.clone());
        let scan_label = tr(state.language, "status.scanning").to_string();
        state.start_busy(BusyOp::DiskTree, Some(scan_label));
        cmds.push(CoreCommand::ScanDisk {
            root,
            max_depth: Some(3),
        });
        cmds.push(CoreCommand::ListHiddenSpaceInsights);
    }
    if std::mem::take(&mut state.apps_reload_needed) {
        let label = tr(state.language, "status.scanning").to_string();
        state.start_busy(BusyOp::ToolsInstalledApps, Some(label.clone()));
        state.start_busy(BusyOp::ToolsApps, Some(label));
        cmds.push(CoreCommand::ListInstalledApps);
        cmds.push(CoreCommand::FindAppRemnants { app_filter: None });
        cmds.push(CoreCommand::ScanOrphanedAppData);
    }
    if std::mem::take(&mut state.trash_reload_needed) {
        let label = tr(state.language, "status.scanning").to_string();
        state.start_busy(BusyOp::RecoveryTrash, Some(label));
        cmds.push(CoreCommand::ScanTrashAndAuditUndo);
        cmds.push(CoreCommand::SampleResources);
        cmds.push(CoreCommand::GetSpaceReclaimedAnalytics { days: 30 });
    }
    if let Some(item_ids) = state.pending_quick_undo_restore_ids.take()
        && !item_ids.is_empty()
    {
        cmds.push(CoreCommand::RestoreTrashItems {
            item_ids,
            dest_dir: None,
            conflict_policy: ConflictPolicy::Rename,
            dry_run: false,
        });
    }
    if let Some(retry_cmd) = state.locksmith_retry_command.take() {
        cmds.push(retry_cmd);
    }
    cmds
}

pub(super) fn take_post_event_dev_sweep_refresh(state: &mut AppState) -> Option<u64> {
    state.dev_sweep_refresh_needed.take()
}

impl AppState {
    pub(crate) fn effective_dev_sweep_stale_days(&self) -> u64 {
        self.hygiene_profiles_list()
            .into_iter()
            .find(|p| p.is_dev_cache_sweep())
            .map(|p| p.effective_stale_days(self.config.idle_days))
            .unwrap_or(broomie_core::DEFAULT_DEV_CACHE_SWEEP_STALE_DAYS)
    }

    pub(crate) fn refresh_dev_sweep_steps_effect(&self) -> TuiEffect {
        TuiEffect::InspectDevCacheSweepSteps {
            stale_days: self.effective_dev_sweep_stale_days(),
        }
    }
}

/// Parses `:443` or `port:443` filter queries into a TCP/UDP port number.
pub fn parse_port_filter_query(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    let num_str = trimmed
        .strip_prefix(':')
        .or_else(|| trimmed.strip_prefix("port:"))?;
    let port = num_str.trim().parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

#[inline]
fn cmp_dir(ord: std::cmp::Ordering, desc: bool) -> std::cmp::Ordering {
    if desc { ord.reverse() } else { ord }
}

/// Returns the deterministic category rank for [`CleanerCategory`] sorting in Standard Cleanup.
pub fn cleaner_category_rank(cat: CleanerCategory) -> u8 {
    match cat {
        CleanerCategory::System => 0,
        CleanerCategory::Browser => 1,
        CleanerCategory::App => 2,
        CleanerCategory::Privacy => 3,
        CleanerCategory::Remnant => 4,
        CleanerCategory::DevGlobal => 5,
        CleanerCategory::DevProject => 6,
        CleanerCategory::AiAgent => 7,
        CleanerCategory::Duplicate => 8,
        CleanerCategory::Disk => 9,
    }
}

/// Classifies a cloud storage [`CleanItem`] into its cloud sync provider display name.
pub fn classify_cloud_provider(item: &CleanItem) -> &'static str {
    let hay = format!("{} {}", item.label, item.path.display()).to_ascii_lowercase();
    if hay.contains("icloud") || hay.contains("clouddocs") {
        "iCloud Drive"
    } else if hay.contains("onedrive") {
        "OneDrive"
    } else if hay.contains("dropbox") {
        "Dropbox"
    } else if hay.contains("google drive") || hay.contains("googledrive") || hay.contains("drivefs")
    {
        "Google Drive"
    } else {
        "Cloud"
    }
}

fn orphan_confidence_rank(conf: RemnantConfidence) -> u8 {
    match conf {
        RemnantConfidence::Low => 0,
        RemnantConfidence::Medium => 1,
        RemnantConfidence::High => 2,
        RemnantConfidence::Definite => 3,
    }
}

fn agent_storage_kind_rank(kind: AgentStorageKind) -> u8 {
    match kind {
        AgentStorageKind::CursorStateDb => 0,
        AgentStorageKind::ClaudeTranscripts => 1,
        AgentStorageKind::ClaudeFileHistory => 2,
        AgentStorageKind::ClineCheckpoints => 3,
        AgentStorageKind::RooCheckpoints => 4,
        AgentStorageKind::CodexLogs => 5,
        AgentStorageKind::AiderCache => 6,
        AgentStorageKind::Other => 7,
    }
}

fn os_trace_kind_label(
    kind: broomie_core::cleaners::privacy::OsTraceKind,
    lang: Language,
) -> &'static str {
    use broomie_core::cleaners::privacy::OsTraceKind;
    match kind {
        OsTraceKind::RecentFilesXbel => tr_pick(lang, "Recent Files (XBEL)", "Tệp gần đây (XBEL)"),
        OsTraceKind::MacOsRecentItems => tr_pick(lang, "macOS Recent Items", "Mục gần đây macOS"),
        OsTraceKind::WindowsJumpLists => {
            tr_pick(lang, "Windows Jump Lists", "Danh sách Jump Windows")
        }
        OsTraceKind::WindowsRecentDocs => {
            tr_pick(lang, "Windows Recent Docs", "Tài liệu gần đây Windows")
        }
        OsTraceKind::ShellHistoryAuditNote => tr_pick(lang, "Shell History", "Lịch sử Shell"),
    }
}

fn cmp_ascii_ci(a: &str, b: &str) -> std::cmp::Ordering {
    a.bytes()
        .map(|c| c.to_ascii_lowercase())
        .cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

fn cmp_clean_items(
    a: &CleanItem,
    b: &CleanItem,
    sort_by: CleanupSortBy,
    desc: bool,
) -> std::cmp::Ordering {
    let primary = match sort_by {
        CleanupSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
        CleanupSortBy::Name => cmp_dir(cmp_ascii_ci(&a.label, &b.label), desc),
        CleanupSortBy::Risk => cmp_dir(a.risk.cmp(&b.risk), desc),
        CleanupSortBy::Category => cmp_dir(
            cleaner_category_rank(a.category).cmp(&cleaner_category_rank(b.category)),
            desc,
        ),
    };
    primary
        .then_with(|| b.size_bytes.cmp(&a.size_bytes))
        .then_with(|| cmp_ascii_ci(&a.label, &b.label))
        .then_with(|| a.id.cmp(&b.id))
}

pub(crate) fn sort_clean_items_by_cleanup(
    items: &mut [&CleanItem],
    sort_by: CleanupSortBy,
    desc: bool,
) {
    let cmp_fn = |a: &&CleanItem, b: &&CleanItem| cmp_clean_items(a, b, sort_by, desc);
    if !items.is_sorted_by(|a, b| cmp_fn(a, b) != std::cmp::Ordering::Greater) {
        items.sort_unstable_by(cmp_fn);
    }
}

impl AppState {
    /// Localized short label for an [`ElevationPreference`] variant.
    #[must_use]
    pub fn elevation_preference_label(&self, pref: ElevationPreference) -> &'static str {
        match pref {
            ElevationPreference::Auto => tr(self.language, "elevation.pref.auto"),
            ElevationPreference::InAppPassword => tr(self.language, "elevation.pref.in_app"),
            ElevationPreference::NativePrompt => tr(self.language, "elevation.pref.native"),
        }
    }

    /// Localized description for an [`ElevationPreference`] variant.
    #[must_use]
    pub fn elevation_preference_description(&self, pref: ElevationPreference) -> &'static str {
        match pref {
            ElevationPreference::Auto => tr(self.language, "elevation.pref.auto_desc"),
            ElevationPreference::InAppPassword => tr(self.language, "elevation.pref.in_app_desc"),
            ElevationPreference::NativePrompt => tr(self.language, "elevation.pref.native_desc"),
        }
    }

    /// Platform-specific native authentication hint shown in Settings and Permissions.
    #[must_use]
    pub fn elevation_platform_hint(&self) -> &'static str {
        match &self.profile.os {
            OsKind::Windows { .. } => tr(self.language, "elevation.hint.windows"),
            OsKind::MacOs { .. } => {
                if self.touchid_status.as_ref().is_some_and(|t| t.enabled) {
                    tr(self.language, "elevation.hint.macos_touchid")
                } else {
                    tr(self.language, "elevation.hint.macos")
                }
            }
            OsKind::Linux(_) => {
                if self
                    .profile
                    .elevation_tools
                    .contains(&ElevationTool::Pkexec)
                {
                    tr(self.language, "elevation.hint.linux_polkit")
                } else {
                    tr(self.language, "elevation.hint.linux_sudo_only")
                }
            }
        }
    }

    /// Returns `true` when confirming `action` will require privilege elevation.
    #[must_use]
    pub fn confirm_modal_requires_elevation(&self, action: &ConfirmAction) -> bool {
        if self.profile.privilege != PrivilegeLevel::User {
            return false;
        }
        match action {
            ConfirmAction::CleanSelected => {
                self.active_deletion_mode() != DeletionMode::DryRun
                    && self
                        .selected_items_for_active_clean_tab()
                        .iter()
                        .any(|i| i.requires_elevation.is_some())
            }
            ConfirmAction::CleanExplicitItems { items, mode } => {
                *mode != DeletionMode::DryRun
                    && items.iter().any(|i| i.requires_elevation.is_some())
            }
            ConfirmAction::ApplyOptimization(rec) => matches!(
                rec.action,
                OptimizationAction::Command {
                    requires_elevation: Some(_),
                    ..
                }
            ),
            ConfirmAction::SetTouchId { dry_run: false, .. } => {
                matches!(self.profile.os, OsKind::MacOs { .. })
            }
            ConfirmAction::SlimUniversalApps {
                paths,
                dry_run: false,
            } => paths.iter().any(|p| {
                self.slim_candidates
                    .iter()
                    .find(|c| &c.bundle_path == p)
                    .is_none_or(|cand| {
                        build_slim_execution_plan(cand, &self.profile, false).requires_elevation
                    })
            }),
            _ => false,
        }
    }

    /// Returns the subtle ConfirmModal status badge describing how elevation will authenticate.
    #[must_use]
    pub fn confirm_modal_elevation_badge(&self) -> Option<(StatusLevel, &'static str)> {
        let modal = self.confirm_modal.as_ref()?;
        if !self.confirm_modal_requires_elevation(&modal.action) {
            return None;
        }
        if self.config.elevation_preference == ElevationPreference::NativePrompt
            || !self.profile.supports_password_elevation()
        {
            return Some((
                StatusLevel::Info,
                tr(self.language, "elevation.badge.native_ready"),
            ));
        }
        if self.passwordless_elevation_active {
            return Some((
                StatusLevel::Success,
                tr(self.language, "elevation.badge.sudo_active"),
            ));
        }
        if self.session_elevation_password.is_some() {
            return Some((
                StatusLevel::Success,
                tr(self.language, "elevation.badge.session_cached"),
            ));
        }
        Some((
            StatusLevel::Warning,
            tr(self.language, "elevation.badge.password_prompt"),
        ))
    }

    /// Schedules a non-blocking live `sudo -n` probe when password elevation is possible.
    pub fn start_passwordless_probe_if_needed(&mut self) -> Option<TuiEffect> {
        if !self.profile.supports_password_elevation() {
            self.passwordless_elevation_active = false;
            return None;
        }
        self.passwordless_probe_gen = self.passwordless_probe_gen.saturating_add(1);
        Some(TuiEffect::ProbePasswordlessElevation {
            probe_gen: self.passwordless_probe_gen,
        })
    }

    /// Applies an async `has_passwordless_elevation()` result if its generation is current.
    pub fn apply_passwordless_probe_result(&mut self, probe_gen: u64, active: bool) {
        if probe_gen == self.passwordless_probe_gen {
            self.passwordless_elevation_active = active;
        }
    }

    /// Opens a [`ConfirmModal`] and kicks off a non-blocking `sudo -n` probe if elevated.
    pub(crate) fn open_confirm_modal(
        &mut self,
        title: String,
        message: String,
        action: ConfirmAction,
    ) -> Vec<TuiEffect> {
        let needs_elev = self.confirm_modal_requires_elevation(&action);
        let elev_mode = match &action {
            ConfirmAction::CleanSelected => self.active_deletion_mode(),
            ConfirmAction::CleanExplicitItems { mode, .. } => *mode,
            _ => DeletionMode::Permanent,
        };
        self.pending_confirm_elevated_permanent = needs_elev && elev_mode == DeletionMode::Trash;
        let needs_probe = needs_elev && self.config.elevation_preference.allows_passwordless_sudo();
        self.confirm_modal = Some(ConfirmModal {
            title,
            message,
            action,
        });
        if needs_probe {
            self.start_passwordless_probe_if_needed()
                .into_iter()
                .collect()
        } else {
            Vec::new()
        }
    }

    /// Resolves what to do right after confirming an elevated operation according to `elevation_preference`.
    pub(crate) fn resolve_elevated_confirm(&mut self, mut modal: ElevationModal) -> Vec<TuiEffect> {
        if self.config.elevation_preference == ElevationPreference::NativePrompt
            || !self.profile.supports_password_elevation()
        {
            return self.build_native_elevation_effects(&mut modal);
        }
        vec![TuiEffect::ResolveElevationAfterConfirm(Box::new(modal))]
    }

    /// Completes an async post-confirm `has_passwordless_elevation()` check.
    pub fn apply_elevation_confirm_resolution(
        &mut self,
        mut modal: ElevationModal,
        passwordless_active: bool,
    ) -> Vec<TuiEffect> {
        self.passwordless_elevation_active = passwordless_active;
        if passwordless_active && self.config.elevation_preference.allows_passwordless_sudo() {
            modal.password.zeroize();
            modal.submitting = false;
            modal.error_message = None;
            self.clear_pending_elevation_auth();
            let eff = self.dispatch_elevation_modal_with_credential(
                &modal,
                ElevationCredential::Password(ElevationPassword::new(String::new())),
            );
            self.pending_passwordless_fallback = Some(modal);
            return vec![eff];
        }
        if modal.password_supported
            && let Some(cached) = self.session_elevation_password.as_ref().cloned()
        {
            modal.password.zeroize();
            modal.submitting = false;
            modal.error_message = None;
            self.clear_pending_elevation_password_only();
            self.clear_pending_passwordless_fallback();
            let eff = self.dispatch_elevation_modal_with_credential(
                &modal,
                ElevationCredential::Password(cached),
            );
            self.pending_cached_elevation_fallback = Some(modal);
            return vec![eff];
        }
        if !modal.password_supported {
            return self.build_native_elevation_effects(&mut modal);
        }
        self.elevation_modal = Some(modal);
        Vec::new()
    }

    pub(crate) fn dispatch_elevation_modal_with_credential(
        &mut self,
        modal: &ElevationModal,
        credential: ElevationCredential,
    ) -> TuiEffect {
        let (busy_op, label, cmd) = match &modal.target {
            ElevationTarget::CleanBatch => (
                BusyOp::Clean,
                Some(tr(self.language, "status.cleaning").to_string()),
                CoreCommand::CleanItemsElevated {
                    items: modal.items.clone(),
                    mode: modal.mode,
                    allow_active: false,
                    credential,
                    allow_permanent_for_elevated: modal.allow_permanent_for_elevated,
                },
            ),
            ElevationTarget::Optimize(recommendation) => (
                BusyOp::ApplyOptimization,
                Some(tr(self.language, "status.optimizing").to_string()),
                CoreCommand::ApplyOptimization {
                    recommendation: Box::clone(recommendation),
                    dry_run: false,
                    credential,
                },
            ),
            ElevationTarget::TouchId { enabled } => (
                BusyOp::TouchId,
                None,
                CoreCommand::SetTouchId {
                    enabled: *enabled,
                    dry_run: false,
                    credential,
                },
            ),
            ElevationTarget::Slim { paths } => (
                BusyOp::UniversalApps,
                None,
                CoreCommand::SlimUniversalApps {
                    paths: paths.clone(),
                    dry_run: false,
                    credential,
                },
            ),
        };
        self.start_busy(busy_op, label);
        TuiEffect::DispatchCore(cmd)
    }

    pub(crate) fn build_native_elevation_effects(
        &mut self,
        modal: &mut ElevationModal,
    ) -> Vec<TuiEffect> {
        let prefer_macos_tty_touchid = matches!(self.profile.os, OsKind::MacOs { .. })
            && self.config.elevation_preference == ElevationPreference::NativePrompt
            && self.touchid_status.as_ref().is_some_and(|t| t.enabled)
            && self.profile.supports_password_elevation();

        if prefer_macos_tty_touchid {
            if let Some(tty_plan) = modal.plan.to_tty_sudo_plan() {
                modal.plan = tty_plan.clone();
                modal.item.requires_elevation = Some(tty_plan);
            }
            for item in &mut modal.items {
                if let Some(plan) = item
                    .requires_elevation
                    .as_ref()
                    .and_then(|p| p.to_tty_sudo_plan())
                {
                    item.requires_elevation = Some(plan);
                }
            }
            for (item, plan) in &mut modal.elevated_items {
                if let Some(tty_plan) = plan.to_tty_sudo_plan() {
                    *plan = tty_plan.clone();
                    item.requires_elevation = Some(tty_plan);
                }
            }
        }

        modal.password.zeroize();
        modal.error_message = None;
        self.clear_pending_passwordless_fallback();

        if let ElevationTarget::CleanBatch = &modal.target {
            let single_tty = modal.items.len() == 1
                && modal.elevated_items.len() == 1
                && modal.plan.requires_tty;
            if single_tty {
                return vec![TuiEffect::RunElevated {
                    item: Box::new(modal.item.clone()),
                    plan: Box::new(modal.plan.clone()),
                }];
            }
        }

        let requires_tty = modal.plan.requires_tty
            || (matches!(modal.target, ElevationTarget::CleanBatch)
                && modal.elevated_items.iter().any(|(_, p)| p.requires_tty));
        let eff =
            self.dispatch_elevation_modal_with_credential(modal, ElevationCredential::NativePrompt);
        if requires_tty && let TuiEffect::DispatchCore(cmd) = eff {
            return vec![TuiEffect::RunElevatedCore(cmd)];
        }
        vec![eff]
    }

    pub(crate) fn clear_pending_passwordless_fallback(&mut self) {
        if let Some(mut fallback) = self.pending_passwordless_fallback.take() {
            fallback.password.zeroize();
        }
    }

    /// Returns `true` when an administrator password is cached in memory for this session.
    #[must_use]
    pub fn has_cached_session_elevation_password(&self) -> bool {
        self.session_elevation_password.is_some()
    }

    pub(crate) fn clear_pending_elevation_password_only(&mut self) {
        if let Some(mut pending) = self.pending_elevation_password.take() {
            pending.zeroize();
        }
    }

    pub(crate) fn clear_pending_cached_elevation_fallback(&mut self) {
        if let Some(mut fallback) = self.pending_cached_elevation_fallback.take() {
            fallback.password.zeroize();
        }
    }

    pub(crate) fn clear_pending_elevation_auth(&mut self) {
        self.clear_pending_elevation_password_only();
        self.clear_pending_cached_elevation_fallback();
    }

    /// Zeroizes and clears the in-memory cached session elevation password and any pending auth state.
    pub fn clear_session_elevation_password(&mut self) {
        if let Some(mut cached) = self.session_elevation_password.take() {
            cached.zeroize();
        }
        self.clear_pending_elevation_auth();
    }

    pub(crate) fn promote_pending_elevation_password(&mut self) {
        if let Some(pwd) = self.pending_elevation_password.take() {
            if let Some(mut prev) = self.session_elevation_password.take() {
                prev.zeroize();
            }
            if !pwd.is_empty() {
                self.session_elevation_password = Some(pwd);
            }
        }
    }

    /// Falls back cleanly to [`ElevationModal`] when an auto-skipped `sudo -n` attempt fails auth.
    pub(crate) fn try_open_passwordless_fallback(&mut self, msg: &str) -> bool {
        let Some(mut fallback) = self.pending_passwordless_fallback.take() else {
            return false;
        };
        self.passwordless_elevation_active = false;
        fallback.submitting = false;
        fallback.password.zeroize();
        fallback.attempts = fallback.attempts.saturating_add(1);
        fallback.error_message = Some(format!(
            "{} ({msg})",
            tr(self.language, "elevation.fallback.sudo_expired")
        ));
        fallback.entering_password = fallback.password_supported;
        self.elevation_modal = Some(fallback);
        true
    }

    /// Falls back cleanly to [`ElevationModal`] when a cached session password fails auth.
    pub(crate) fn try_open_cached_elevation_fallback(&mut self, msg: &str) -> bool {
        let Some(mut fallback) = self.pending_cached_elevation_fallback.take() else {
            return false;
        };
        if let Some(mut cached) = self.session_elevation_password.take() {
            cached.zeroize();
        }
        self.clear_pending_elevation_password_only();
        fallback.submitting = false;
        fallback.password.zeroize();
        fallback.attempts = fallback.attempts.saturating_add(1);
        fallback.error_message = Some(format!(
            "{} ({msg})",
            tr(self.language, "elevation.fallback.cached_failed")
        ));
        fallback.entering_password = fallback.password_supported;
        self.elevation_modal = Some(fallback);
        true
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.clear_session_elevation_password();
        self.clear_pending_passwordless_fallback();
        if let Some(modal) = &mut self.elevation_modal {
            modal.password.zeroize();
        }
    }
}

fn merge_disk_subtree_recursive(node: &mut DiskTreeNode, subtree: &DiskTreeNode) -> bool {
    if node.path == subtree.path {
        node.size_bytes = subtree.size_bytes;
        node.apparent_bytes = subtree.apparent_bytes;
        node.file_count = subtree.file_count;
        node.dir_count = subtree.dir_count;
        node.modified_at = subtree.modified_at;
        node.children = subtree.children.clone();
        return true;
    }
    let mut merged = false;
    for child in &mut node.children {
        if child.is_dir
            && (child.path == subtree.path || subtree.path.starts_with(&child.path))
            && merge_disk_subtree_recursive(child, subtree)
        {
            merged = true;
            break;
        }
    }
    if !merged {
        for child in &mut node.children {
            if child.is_dir && merge_disk_subtree_recursive(child, subtree) {
                merged = true;
                break;
            }
        }
    }
    if merged {
        recompute_disk_dir_totals(node);
    }
    merged
}

fn recompute_disk_dir_totals(node: &mut DiskTreeNode) {
    if !node.is_dir || node.children.is_empty() {
        return;
    }
    let mut sz = 0u64;
    let mut app = 0u64;
    let mut fc = 0u64;
    let mut dc = 0u64;
    for child in &node.children {
        sz = sz.saturating_add(child.size_bytes);
        app = app.saturating_add(child.apparent_bytes);
        fc = fc.saturating_add(child.file_count);
        dc = dc
            .saturating_add(child.dir_count)
            .saturating_add(u64::from(child.is_dir));
    }
    node.size_bytes = sz;
    node.apparent_bytes = app;
    node.file_count = fc;
    node.dir_count = dc;
    node.children.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn clone_disk_node_apparent_basis(node: &DiskTreeNode, remaining_depth: usize) -> DiskTreeNode {
    let mut children = if remaining_depth == 0 {
        Vec::new()
    } else {
        node.children
            .iter()
            .map(|c| clone_disk_node_apparent_basis(c, remaining_depth - 1))
            .collect::<Vec<_>>()
    };
    children.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
    DiskTreeNode {
        name: node.name.clone(),
        path: node.path.clone(),
        size_bytes: node.apparent_bytes,
        apparent_bytes: node.apparent_bytes,
        is_dir: node.is_dir,
        file_count: node.file_count,
        dir_count: node.dir_count,
        modified_at: node.modified_at,
        children,
    }
}
