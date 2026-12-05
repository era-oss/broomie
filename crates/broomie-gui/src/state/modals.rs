use std::path::PathBuf;

use broomie_core::analyzer::{AppRemnant, BasketItem, DedupeAction, InstalledApp, UpgradePlan};
use broomie_core::cleaners::CleanItem;
use broomie_core::monitor::ReapAction;
use broomie_core::platform::{ElevationPlan, OsKind, PlatformProfile, PrivilegeLevel};
use broomie_core::recovery::ConflictPolicy;
use broomie_core::{
    DeletionMode, HiddenSpaceInsightAction, Language, OptimizationAction,
    OptimizationRecommendation, SlimCandidate, UpdateCheckResult, UpdateMethod,
    build_slim_execution_plan, build_touchid_elevation_plan, render_sudo_local_with_tid,
};
use broomie_i18n::tr;
use serde::{Deserialize, Serialize};

use super::{GuiSection, format_bytes, format_deletion_mode};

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
    /// Optional audit session ID enabling 1-click Undo directly on live Trash clean Success toasts.
    #[serde(default)]
    pub undo_session_id: Option<String>,
}

/// Target action guarded by the unified confirmation modal.
#[derive(Debug, Clone)]
pub enum GuiConfirmAction {
    CleanItems {
        section: GuiSection,
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanGitWorktrees {
        items: Vec<CleanItem>,
        dirty_names: Vec<String>,
        unmerged_names: Vec<String>,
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
    SetTouchId {
        enabled: bool,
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
    EmptyTrash,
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
    ApplyUpdate {
        force: bool,
    },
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

impl GuiConfirmAction {
    /// Returns `true` when executing this confirmed action requires administrator elevation.
    pub fn requires_elevation(
        &self,
        profile: &PlatformProfile,
        slim_candidates: &[SlimCandidate],
    ) -> bool {
        if profile.privilege != PrivilegeLevel::User {
            return false;
        }
        match self {
            Self::CleanItems { items, mode, .. }
            | Self::CleanGitWorktrees { items, mode, .. }
            | Self::CleanMediaDuplicates { items, mode }
            | Self::CleanExactDuplicates { items, mode }
            | Self::CleanHygiene { items, mode }
            | Self::CleanBrokenFiles { items, mode }
            | Self::CleanOrphans { items, mode }
            | Self::CleanExternalVolume { items, mode } => {
                *mode != DeletionMode::DryRun
                    && items.iter().any(|item| item.requires_elevation.is_some())
            }
            Self::ApplyOptimization {
                recommendation,
                dry_run: false,
            } => matches!(
                recommendation.action,
                OptimizationAction::Command {
                    requires_elevation: Some(_),
                    ..
                }
            ),
            Self::SetTouchId { dry_run: false, .. } => {
                matches!(profile.os, OsKind::MacOs { .. })
            }
            Self::SlimUniversalApps {
                paths,
                dry_run: false,
            } => paths.iter().any(|p| {
                slim_candidates
                    .iter()
                    .find(|c| &c.bundle_path == p)
                    .is_none_or(|cand| {
                        build_slim_execution_plan(cand, profile, false).requires_elevation
                    })
            }),
            _ => false,
        }
    }
}

/// A single discovered leftover/remnant item inside the Uninstall Review modal.
#[derive(Debug, Clone)]
pub struct UninstallLeftoverChoice {
    pub remnant: AppRemnant,
    pub selected: bool,
    pub is_personal_data: bool,
}

/// Interactive review state for the Uninstall Confirmation modal (system-app warning + leftover review).
#[derive(Debug, Clone)]
pub struct UninstallReviewState {
    pub app: InstalledApp,
    pub is_system_app: bool,
    pub system_app_reason: Option<String>,
    pub official_warning: Option<String>,
    pub scanning: bool,
    pub scan_error: Option<String>,
    pub leftovers: Vec<UninstallLeftoverChoice>,
}

impl UninstallReviewState {
    /// Returns the paths of all leftover items currently checked by the user.
    pub fn selected_paths(&self) -> Vec<PathBuf> {
        self.leftovers
            .iter()
            .filter(|item| item.selected)
            .map(|item| item.remnant.path.clone())
            .collect()
    }

    /// Returns `(selected_count, selected_bytes)` across all checked leftover items.
    pub fn selected_leftover_totals(&self) -> (usize, u64) {
        self.leftovers
            .iter()
            .filter(|item| item.selected)
            .fold((0usize, 0u64), |(cnt, bytes), item| {
                (cnt + 1, bytes.saturating_add(item.remnant.size_bytes))
            })
    }
}

/// Builds the self-update confirmation dialog showing the `current -> latest` version
/// transition, install method, and release asset. Any release changelog in `upd.notes_excerpt`
/// is rendered separately as formatted Markdown inside `mount_confirm_modal`.
pub fn build_apply_update_confirm_modal(
    lang: Language,
    upd: &UpdateCheckResult,
    method: UpdateMethod,
) -> GuiConfirmModal {
    build_apply_update_confirm_modal_with_background(lang, upd, method, &[], false)
}

/// Builds the self-update confirmation dialog while surfacing any active background tasks/jobs
/// and optional `force` override styling.
pub fn build_apply_update_confirm_modal_with_background(
    lang: Language,
    upd: &UpdateCheckResult,
    method: UpdateMethod,
    _bg_items: &[String],
    force: bool,
) -> GuiConfirmModal {
    let mut message = format!(
        "{} v{} -> v{}\n{}: {}",
        tr(lang, "update.confirm_transition"),
        upd.current_version,
        upd.latest_version,
        tr(lang, "update.method_label"),
        tr(lang, method.i18n_key()),
    );
    if method != UpdateMethod::Homebrew
        && let Some(asset) = upd.asset_name.as_deref().filter(|a| !a.is_empty())
        && method == UpdateMethod::BinarySwap
    {
        message.push_str(&format!("\n{}: {asset}", tr(lang, "update.asset_label")));
    }
    message.push_str("\n\n");
    message.push_str(tr(lang, "update.confirm_steps"));
    GuiConfirmModal {
        title: tr(
            lang,
            if force {
                "update.force_confirm_title"
            } else {
                "update.apply_confirm_title"
            },
        )
        .to_string(),
        message,
        is_danger: force,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::ApplyUpdate { force },
    }
}

/// Builds a Force Update confirmation dialog after a non-forced update hits `DaemonBusy`.
pub fn build_daemon_busy_force_update_modal(
    lang: Language,
    upd: Option<&UpdateCheckResult>,
    method: UpdateMethod,
    bg_items: &[String],
    error_msg: &str,
) -> GuiConfirmModal {
    if let Some(upd) = upd {
        let mut modal =
            build_apply_update_confirm_modal_with_background(lang, upd, method, bg_items, true);
        modal.message = format!(
            "{}\n\n{}",
            tr(lang, "update.daemon_busy_redirect"),
            modal.message
        );
        modal
    } else {
        GuiConfirmModal {
            title: tr(lang, "update.force_confirm_title").to_string(),
            message: format!("{}\n\n{error_msg}", tr(lang, "update.daemon_busy_redirect"),),
            is_danger: true,
            requires_checkbox: false,
            danger_acknowledged: false,
            item_count: 1,
            total_bytes: 0,
            mode: None,
            action: GuiConfirmAction::ApplyUpdate { force: true },
        }
    }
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
/// Plaintext passwords are never stored in this struct.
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

impl GuiElevationPrompt {
    /// Returns `true` when executing `NativePrompt` for this target requires an attached TTY
    /// (for example headless Linux with `sudo` only and no `pkexec` GUI helper).
    pub fn native_prompt_requires_tty(&self, profile: &PlatformProfile) -> bool {
        match &self.target {
            ElevationTarget::CleanBatch { elevated_items, .. } => {
                elevated_items.iter().any(|(_, plan)| plan.requires_tty)
            }
            ElevationTarget::Optimize(rec) => match &rec.action {
                OptimizationAction::Command {
                    requires_elevation: Some(plan),
                    ..
                } => plan.requires_tty,
                _ => false,
            },
            ElevationTarget::TouchId { enabled, .. } => {
                let content = render_sudo_local_with_tid(None, *enabled);
                build_touchid_elevation_plan(profile, *enabled, &content)
                    .is_some_and(|p| p.requires_tty)
            }
            ElevationTarget::Slim { .. } => {
                ElevationPlan::for_command(profile, "lipo", &["-thin", "arm64"], "Slim")
                    .is_some_and(|p| p.requires_tty)
            }
        }
    }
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

/// Command executed from the `⌘K` / `Ctrl+P` Command Palette.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandPaletteAction {
    Navigate(GuiSection),
    SwitchTheme(broomie_core::ThemeKind),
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
    OpenShortcuts,
    OpenOnboarding,
    ToggleDryRunMode,
    CleanSafeItems,
    EmptyTrash,
    ToggleDevCacheSweepSchedule,
    RunDevCacheSweepNow,
    DryRunDevCacheSweep,
    ClearSessionElevationPassword,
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

/// Builds a confirmation dialog for cleaning a list of selected or safe items.
pub fn build_clean_items_confirm_modal(
    lang: Language,
    items: Vec<CleanItem>,
    mode: DeletionMode,
    action: GuiConfirmAction,
) -> GuiConfirmModal {
    let total_bytes: u64 = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let is_dev_caches_permanent = matches!(
        &action,
        GuiConfirmAction::CleanItems {
            section: GuiSection::DevCaches,
            ..
        }
    ) && mode == DeletionMode::Permanent;
    let is_danger =
        !is_dev_caches_permanent && matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
    let (title, message) = if is_dev_caches_permanent {
        (
            tr(lang, "delete_mode.dev_permanent_title").to_string(),
            match lang {
                Language::En => format!(
                    "Delete {} regenerable developer cache item(s) permanently to reclaim {} immediately?",
                    items.len(),
                    format_bytes(total_bytes)
                ),
                Language::Vi => format!(
                    "Xóa vĩnh viễn {} mục cache developer có thể tái tạo để giải phóng ngay {}?",
                    items.len(),
                    format_bytes(total_bytes)
                ),
            },
        )
    } else {
        (
            tr(lang, "gui.modal.confirm_clean_title").to_string(),
            match lang {
                Language::En => format!(
                    "Execute {} on {} selected item(s) ({})?",
                    format_deletion_mode(mode),
                    items.len(),
                    format_bytes(total_bytes)
                ),
                Language::Vi => format!(
                    "Thực thi {} trên {} mục đã chọn ({})?",
                    format_deletion_mode(mode),
                    items.len(),
                    format_bytes(total_bytes)
                ),
            },
        )
    };
    GuiConfirmModal {
        title,
        message,
        is_danger,
        requires_checkbox: is_danger,
        danger_acknowledged: false,
        item_count: items.len(),
        total_bytes,
        mode: Some(mode),
        action,
    }
}

/// Builds a confirmation modal for executing a scheduled Auto-Hygiene profile live.
pub fn build_run_hygiene_confirm_modal(
    lang: Language,
    profile_name: String,
    permanent_delete: bool,
) -> GuiConfirmModal {
    if permanent_delete {
        GuiConfirmModal {
            title: format!(
                "{} • {}",
                tr(lang, "hygiene.profile_dev_cache_sweep"),
                tr(lang, "hygiene.permanent_delete_badge")
            ),
            message: tr(lang, "hygiene.confirm_live_permanent").to_string(),
            is_danger: false,
            requires_checkbox: false,
            danger_acknowledged: false,
            item_count: 1,
            total_bytes: 0,
            mode: Some(DeletionMode::Permanent),
            action: GuiConfirmAction::RunHygieneProfile {
                profile_name,
                dry_run: false,
            },
        }
    } else {
        GuiConfirmModal {
            title: tr(lang, "gui.modal.confirm_clean_title").to_string(),
            message: tr(lang, "hygiene.confirm_live_trash").to_string(),
            is_danger: false,
            requires_checkbox: false,
            danger_acknowledged: false,
            item_count: 1,
            total_bytes: 0,
            mode: Some(DeletionMode::Trash),
            action: GuiConfirmAction::RunHygieneProfile {
                profile_name,
                dry_run: false,
            },
        }
    }
}

/// Builds the mandatory Danger confirmation modal for emptying the OS Trash.
pub fn build_empty_trash_confirm_modal(
    lang: Language,
    item_count: usize,
    total_bytes: u64,
) -> GuiConfirmModal {
    let message = if item_count > 0 {
        tr(lang, "recovery.trash.empty_confirm_msg")
            .replace("{count}", &item_count.to_string())
            .replace("{size}", &format_bytes(total_bytes))
    } else {
        match lang {
            Language::En => {
                "Permanently delete all items currently in the operating system Trash?".to_string()
            }
            Language::Vi => {
                "Xóa vĩnh viễn toàn bộ các mục hiện có trong Thùng rác hệ thống?".to_string()
            }
        }
    };
    GuiConfirmModal {
        title: tr(lang, "recovery.trash.empty_confirm_title").to_string(),
        message,
        is_danger: true,
        requires_checkbox: true,
        danger_acknowledged: false,
        item_count,
        total_bytes,
        mode: None,
        action: GuiConfirmAction::EmptyTrash,
    }
}

/// Builds the Smart Care confirmation dialog for applying safe cleanup fixes.
pub fn build_smart_care_confirm_modal(
    lang: Language,
    items: Vec<CleanItem>,
    total_bytes: u64,
    dry_run: bool,
) -> GuiConfirmModal {
    let mode = if dry_run {
        DeletionMode::DryRun
    } else {
        DeletionMode::Trash
    };
    let message = match lang {
        Language::En => format!(
            "Move {} safe item(s) ({}) to Trash?",
            items.len(),
            format_bytes(total_bytes)
        ),
        Language::Vi => format!(
            "Chuyển {} mục an toàn ({}) vào Thùng rác?",
            items.len(),
            format_bytes(total_bytes)
        ),
    };
    GuiConfirmModal {
        title: tr(lang, "modal.confirm_smart_care_title").to_string(),
        message,
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: items.len(),
        total_bytes,
        mode: Some(mode),
        action: GuiConfirmAction::SmartCareApply { items, dry_run },
    }
}

/// Builds a confirmation modal before toggling Touch ID (`pam_tid.so`) for `sudo`.
pub fn build_touchid_confirm_modal(lang: Language, enabled: bool) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "elevation.confirm.touchid_title").to_string(),
        message: tr(
            lang,
            if enabled {
                "elevation.confirm.touchid_enable"
            } else {
                "elevation.confirm.touchid_disable"
            },
        )
        .to_string(),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::SetTouchId {
            enabled,
            dry_run: false,
        },
    }
}
