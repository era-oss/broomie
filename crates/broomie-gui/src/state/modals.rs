use std::path::PathBuf;

use broomie_core::analyzer::{BasketItem, DedupeAction, UpgradePlan};
use broomie_core::cleaners::CleanItem;
use broomie_core::monitor::ReapAction;
use broomie_core::platform::ElevationPlan;
use broomie_core::recovery::ConflictPolicy;
use broomie_core::{DeletionMode, HiddenSpaceInsightAction, OptimizationRecommendation};
use serde::{Deserialize, Serialize};

use super::GuiSection;

/// Severity level for a floating GUI toast notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuiToastLevel {
    Info,
    Success,
    Warn,
    Error,
}

/// Floating toast notification rendered in the GUI overlay stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuiToast {
    pub id: u64,
    pub level: GuiToastLevel,
    pub source: String,
    pub message: String,
    pub detail: Option<String>,
    pub repeat_count: u32,
    pub created_at_ms: u64,
    pub ttl_ms: u64,
}

/// Target action guarded by the unified confirmation modal.
#[derive(Debug, Clone)]
pub enum GuiConfirmAction {
    CleanItems {
        section: GuiSection,
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanMediaDuplicates {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanExactDuplicates {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanHygiene {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanBrokenFiles {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanOrphans {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanExternalVolume {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    SmartCareApply {
        items: Vec<CleanItem>,
        dry_run: bool,
    },
    ReapAgents {
        action: ReapAction,
        dry_run: bool,
    },
    UninstallApp {
        app_identifier: String,
        remnants_only: bool,
        mode: DeletionMode,
        keep_data: bool,
    },
    ApplyOptimization {
        recommendation: Box<OptimizationRecommendation>,
        dry_run: bool,
    },
    RunHygieneProfile {
        profile_name: String,
        dry_run: bool,
    },
    SlimUniversalApps {
        paths: Vec<PathBuf>,
        dry_run: bool,
    },
    RestoreTrashItems {
        item_ids: Vec<String>,
        dest_dir: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
    },
    RestoreSnapshotItems {
        snapshot_id: String,
        rel_paths: Vec<PathBuf>,
        dest_dir: PathBuf,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
    },
    ExportRecoveryCandidates {
        session_id: String,
        candidate_ids: Vec<u64>,
        dest_dir: PathBuf,
        conflict_policy: ConflictPolicy,
        allow_unknown_destination: bool,
        dry_run: bool,
    },
    DeleteRecoverySession {
        session_id: String,
    },
    DedupeZeroLoss {
        groups: Vec<(PathBuf, Vec<PathBuf>)>,
        action: DedupeAction,
        dry_run: bool,
    },
    DeleteDiskSnapshot {
        id: String,
    },
    EnableAllowFailingDriveOverride,
    ScrubFileMetadata {
        paths: Vec<PathBuf>,
        dry_run: bool,
    },
    FixSshKeyPermissions {
        path: PathBuf,
        dry_run: bool,
    },
    CleanCollectorBasket {
        items: Vec<BasketItem>,
        mode: DeletionMode,
    },
    ApplyUniversalUpgrade {
        plan: Box<UpgradePlan>,
        dry_run: bool,
    },
    DeleteInstallTrace {
        id: String,
    },
    RestoreVaultEntry {
        entry_id: String,
        dest_override: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
    },
    PruneVaultExpired,
    InstallCommunityRulePack {
        filename: String,
        raw_toml: String,
        dry_run: bool,
    },
    ApplyUpdate,
    StopDaemon,
    RunHiddenSpaceInsightCleanup {
        insight_id: String,
        label: String,
        path: PathBuf,
        size_bytes: u64,
        action: HiddenSpaceInsightAction,
        command_display: String,
        impact_summary: String,
    },
}

/// Unified confirmation dialog state for destructive, elevated, or system-mutating actions.
#[derive(Debug, Clone)]
pub struct GuiConfirmModal {
    pub title: String,
    pub message: String,
    pub is_danger: bool,
    pub requires_checkbox: bool,
    pub danger_acknowledged: bool,
    pub item_count: usize,
    pub total_bytes: u64,
    pub mode: Option<DeletionMode>,
    pub action: GuiConfirmAction,
}

/// Target operation awaiting administrator elevation.
#[derive(Debug, Clone)]
pub enum ElevationTarget {
    CleanBatch {
        items: Vec<CleanItem>,
        elevated_items: Vec<(CleanItem, ElevationPlan)>,
        mode: DeletionMode,
    },
    Optimize(Box<OptimizationRecommendation>),
    TouchId {
        enabled: bool,
        dry_run: bool,
    },
    Slim {
        paths: Vec<PathBuf>,
        dry_run: bool,
    },
}

/// State for the per-action administrator elevation prompt modal.
///
/// Plaintext passwords are never stored in this struct or anywhere in [`super::GuiState`].
#[derive(Debug, Clone)]
pub struct GuiElevationPrompt {
    pub target: ElevationTarget,
    pub items: Vec<CleanItem>,
    pub elevated_items: Vec<(CleanItem, ElevationPlan)>,
    pub optimization: Option<OptimizationRecommendation>,
    pub mode: Option<DeletionMode>,
    pub password_supported: bool,
    pub error: Option<String>,
    pub attempts: u8,
    pub submitting: bool,
}

/// Decision returned by [`super::GuiState::begin_clean_section`].
#[derive(Debug, Clone)]
pub enum GuiCleanAction {
    NothingSelected,
    Ready(Vec<CleanItem>),
    NeedsElevation,
}

/// Decision returned by [`super::GuiState::request_apply_optimization`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuiOptimizeAction {
    NotFound,
    AdvisoryOnly,
    NeedsConfirmation,
}

/// Outcome returned by [`super::GuiState::confirm_pending_optimization`].
#[derive(Debug, Clone)]
pub enum GuiOptimizeConfirmOutcome {
    NonePending,
    NeedsElevation,
    Ready(Box<OptimizationRecommendation>),
}

/// Command executed from the `Ctrl+P` Command Palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandPaletteAction {
    Navigate(GuiSection),
    CycleTheme,
    ToggleLanguage,
    RefreshCurrentSection,
    SmartCareScan,
    TakeJunkSnapshot,
    OpenJobsDrawer,
    CheckForUpdates,
    ExportCleanReport,
    SampleProcessBandwidth,
    SampleDeepSensors,
    ProfileBootTime,
}

/// Display entry in the Command Palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPaletteEntry {
    pub id: String,
    pub label: String,
    pub category: String,
    pub shortcut: Option<String>,
    pub action: CommandPaletteAction,
}

/// State for the `Ctrl+P` Command Palette overlay.
#[derive(Debug, Clone, Default)]
pub struct CommandPaletteState {
    pub open: bool,
    pub query: String,
    pub active_index: usize,
}
