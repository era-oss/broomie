use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use broomie_core::cleaners::{CleanItem, CleanMethod, ProjectActivityStatus};
use broomie_core::events::BackendMode;
use broomie_core::platform::{
    ElevationPlan, PlatformProfile, PrivilegeLevel, StandardPaths, SysProcessBackend,
    is_cloud_placeholder,
};
use broomie_core::{
    BackgroundJobInfo, BreadcrumbKind, BroomieError, CleanupPlan, CoreBackend, CoreCommand,
    CoreEvent, DEFAULT_UPDATE_REPO, DaemonControl, DaemonStatusInfo, DaemonUpdatePrepOutcome,
    RealCoreBackend, SafetyError, SafetyGuard, ScriptFormat, UpdatePackage,
    clean_items_to_script_actions, emit_script, ensure_daemon_pid_stopped,
    force_stop_running_daemon, global_diagnostics, record_breadcrumb, resolve_daemon_endpoint,
    verify_cleanup_plan,
};
use crossterm::cursor::{Hide, Show};
use crossterm::event::{DisableMouseCapture, EnableMouseCapture, Event as CrosstermEvent};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use crate::action::{Action, map_key_event, map_mouse_event};
use crate::components::widgets::LayoutTier;
use crate::components::{mini_hud, modals, toasts};
use crate::error::TuiError;
use crate::i18n::{tr, tr_fmt, tr_pick};
use crate::views;

use super::clipboard::{ClipboardResult, PersistentClipboard};
use super::state::{
    AppState, BusyOp, FocusPane, LogsJobsOverlayTab, StatusLevel, TabId, TuiEffect,
};

static PANIC_HOOK_ONCE: Once = Once::new();
pub(super) static GUARD_PANIC_ACTIVE: AtomicBool = AtomicBool::new(false);
static GUARD_OWNER_THREAD: Mutex<Option<std::thread::ThreadId>> = Mutex::new(None);

/// Pure render entry point for `broomie-tui` — directly testable via `ratatui::backend::TestBackend`.
pub fn render_app(frame: &mut Frame<'_>, state: &mut AppState) {
    state.clamp_selections();
    let full = frame.area();
    let palette = state.palette();
    let tier = LayoutTier::from_width(full.width);
    state.last_layout_tier = tier;
    state.last_terminal_width = full.width;
    if state.focus_pane == FocusPane::Inspector && !state.active_view_has_inspector() {
        state.focus_pane = FocusPane::Master;
        state.inspector_scroll = 0;
    }
    state.inspector_max_scroll = None;
    if !state.show_help {
        state.help_max_scroll = None;
    }

    // Paint base background
    frame.render_widget(
        ratatui::widgets::Block::default().style(palette.base_style()),
        full,
    );

    state.tab_bar_areas.clear();
    state.list_body_area = Rect::default();
    state.inspector_area = Rect::default();
    state.hygiene_body_area = Rect::default();
    state.hygiene_row_map.clear();
    state.subview_bar_areas.clear();
    state.radar_subview_bar_areas.clear();
    state.logs_jobs_tab_areas.clear();
    state.logs_action_areas.clear();
    state.view_action_areas.clear();
    state.dashboard_action_areas.clear();
    state.disk_breadcrumb_areas.clear();
    state.bottom_progress_area = Rect::default();

    let show_bottom_progress = state.has_visible_bottom_progress();

    if tier.is_rail() {
        if show_bottom_progress {
            let vertical = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Min(4),
                    Constraint::Length(1),
                    Constraint::Length(2),
                ])
                .split(full);
            let main_cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Length(22), Constraint::Min(20)])
                .split(vertical[0]);

            mini_hud::render_left_rail(frame, main_cols[0], state);
            state.content_area = main_cols[1];
            render_active_tab(frame, main_cols[1], state);
            mini_hud::render_bottom_progress_bar(frame, vertical[1], state);
            mini_hud::render_footer(frame, vertical[2], state);
        } else {
            let vertical = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(4), Constraint::Length(2)])
                .split(full);
            let main_cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Length(22), Constraint::Min(20)])
                .split(vertical[0]);

            mini_hud::render_left_rail(frame, main_cols[0], state);
            state.content_area = main_cols[1];
            render_active_tab(frame, main_cols[1], state);
            mini_hud::render_footer(frame, vertical[1], state);
        }
    } else if show_bottom_progress {
        let vertical = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Min(4),
                Constraint::Length(1),
                Constraint::Length(2),
            ])
            .split(full);

        mini_hud::render_top_header(frame, vertical[0], state);
        state.content_area = vertical[1];
        render_active_tab(frame, vertical[1], state);
        mini_hud::render_bottom_progress_bar(frame, vertical[2], state);
        mini_hud::render_footer(frame, vertical[3], state);
    } else {
        let vertical = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Min(4),
                Constraint::Length(2),
            ])
            .split(full);

        mini_hud::render_top_header(frame, vertical[0], state);
        state.content_area = vertical[1];
        render_active_tab(frame, vertical[1], state);
        mini_hud::render_footer(frame, vertical[2], state);
    }

    modals::render_active_overlays(frame, full, state);

    let modal_open = state.show_help
        || state.command_palette.is_some()
        || state.prompt_modal.is_some()
        || state.running_apps_modal.is_some()
        || state.elevation_modal.is_some()
        || state.confirm_modal.is_some();
    if !modal_open {
        toasts::render_toasts(frame, full, state);
    } else {
        state.toast_areas.clear();
    }
}

fn render_active_tab(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    match state.active_tab {
        TabId::Dashboard => views::dashboard::render(frame, area, state),
        TabId::Cleaner => views::cleaner::render(frame, area, state),
        TabId::DevCaches => views::dev_caches::render(frame, area, state),
        TabId::Disk | TabId::Dupes => views::disk::render(frame, area, state),
        TabId::Recovery => views::recovery::render(frame, area, state),
        TabId::Monitor => views::monitor::render(frame, area, state),
        TabId::Agents => views::agents::render(frame, area, state),
        TabId::AppsUpgrades | TabId::SystemSettings => views::tools::render(frame, area, state),
    }
}

/// Terminal raw-mode / alternate-screen / mouse-capture operations abstracted for unit testing.
pub trait TerminalOps {
    fn enter(&mut self) -> Result<(), TuiError>;
    fn leave(&mut self) -> Result<(), TuiError>;
}

/// Real `crossterm` terminal operations for interactive TTY execution.
#[derive(Debug, Default)]
pub struct CrosstermTerminalOps;

impl TerminalOps for CrosstermTerminalOps {
    fn enter(&mut self) -> Result<(), TuiError> {
        enable_raw_mode()?;
        let mut stdout = std::io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen, EnableMouseCapture, Hide)
            .and_then(|()| stdout.flush())
        {
            if let Err(disable_err) = disable_raw_mode() {
                tracing::debug!(%disable_err, "failed to disable raw mode after enter failure");
            }
            return Err(err.into());
        }
        Ok(())
    }

    fn leave(&mut self) -> Result<(), TuiError> {
        restore_crossterm_terminal();
        Ok(())
    }
}

fn restore_crossterm_terminal() {
    if let Err(err) = disable_raw_mode() {
        tracing::debug!(%err, "failed to disable raw mode during terminal restore");
    }
    let mut stdout = std::io::stdout();
    if let Err(err) = execute!(stdout, Show, DisableMouseCapture, LeaveAlternateScreen) {
        tracing::debug!(%err, "failed to leave alternate screen during terminal restore");
    }
    if let Err(err) = stdout.flush() {
        tracing::debug!(%err, "failed to flush stdout during terminal restore");
    }
}

fn set_panic_guard_owner(thread_id: Option<std::thread::ThreadId>) {
    let mut owner = GUARD_OWNER_THREAD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *owner = thread_id;
}

pub(super) fn claim_panic_restore_for_thread(panicking_thread: std::thread::ThreadId) -> bool {
    if !GUARD_PANIC_ACTIVE.load(Ordering::SeqCst) {
        return false;
    }
    let owner_matches = {
        let owner = GUARD_OWNER_THREAD
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *owner == Some(panicking_thread)
    };
    if !owner_matches {
        return false;
    }
    if GUARD_PANIC_ACTIVE.swap(false, Ordering::SeqCst) {
        set_panic_guard_owner(None);
        true
    } else {
        false
    }
}

fn ensure_panic_hook_installed() {
    PANIC_HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if claim_panic_restore_for_thread(std::thread::current().id()) {
                restore_crossterm_terminal();
            }
            prev(info);
        }));
    });
}

/// RAII guard ensuring raw mode, alternate screen, mouse capture, and cursor visibility
/// are cleanly restored on normal drop, error, panic, and elevation suspend/resume.
pub struct TerminalGuard<O: TerminalOps = CrosstermTerminalOps> {
    ops: O,
    active: bool,
    install_global_panic_flag: bool,
}

impl TerminalGuard<CrosstermTerminalOps> {
    /// Enters raw mode, alternate screen, and mouse capture on stdout, installing a panic-restore hook.
    pub fn enter() -> Result<Self, TuiError> {
        Self::enter_with(CrosstermTerminalOps, true)
    }
}

impl<O: TerminalOps> TerminalGuard<O> {
    /// Enters terminal mode using the supplied [`TerminalOps`] implementation.
    pub fn enter_with(mut ops: O, install_panic_hook: bool) -> Result<Self, TuiError> {
        if install_panic_hook {
            ensure_panic_hook_installed();
        }
        ops.enter()?;
        if install_panic_hook {
            set_panic_guard_owner(Some(std::thread::current().id()));
            GUARD_PANIC_ACTIVE.store(true, Ordering::SeqCst);
        }
        Ok(Self {
            ops,
            active: true,
            install_global_panic_flag: install_panic_hook,
        })
    }

    /// Returns `true` if raw/alternate-screen mode is currently active.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Returns a shared reference to the underlying [`TerminalOps`].
    pub fn ops(&self) -> &O {
        &self.ops
    }

    /// Leaves raw/alternate-screen mode temporarily (e.g. before running `sudo`).
    pub fn suspend(&mut self) -> Result<(), TuiError> {
        if self.active {
            self.ops.leave()?;
            self.active = false;
            if self.install_global_panic_flag {
                GUARD_PANIC_ACTIVE.store(false, Ordering::SeqCst);
                set_panic_guard_owner(None);
            }
        }
        Ok(())
    }

    /// Re-enters raw/alternate-screen mode after an external command finishes.
    pub fn resume(&mut self) -> Result<(), TuiError> {
        if !self.active {
            self.ops.enter()?;
            self.active = true;
            if self.install_global_panic_flag {
                set_panic_guard_owner(Some(std::thread::current().id()));
                GUARD_PANIC_ACTIVE.store(true, Ordering::SeqCst);
            }
        }
        Ok(())
    }

    /// Restores terminal state cleanly (idempotent).
    pub fn restore(&mut self) {
        if self.active {
            if let Err(err) = self.ops.leave() {
                tracing::debug!(%err, "terminal restore failed");
            }
            self.active = false;
            if self.install_global_panic_flag {
                GUARD_PANIC_ACTIVE.store(false, Ordering::SeqCst);
                set_panic_guard_owner(None);
            }
        }
    }
}

impl<O: TerminalOps> Drop for TerminalGuard<O> {
    fn drop(&mut self) {
        self.restore();
    }
}

struct ElevationRunResult {
    succeeded: bool,
    summary_msg: String,
}

async fn suspend_for_elevation_outcome_with_async_runner<O, F, Fut>(
    guard: &mut TerminalGuard<O>,
    backend: &Arc<dyn CoreBackend>,
    item: &CleanItem,
    plan: &ElevationPlan,
    runner: F,
) -> Result<ElevationRunResult, TuiError>
where
    O: TerminalOps,
    F: FnOnce(ElevationPlan) -> Fut,
    Fut: std::future::Future<Output = Result<bool, String>>,
{
    guard.suspend()?;
    let run_res = runner(plan.clone()).await;
    let resume_res = guard.resume();

    let (succeeded, outcome, err_opt, summary_msg) = match run_res {
        Ok(true) => (
            true,
            "Deleted".to_string(),
            None,
            format!("Elevated command succeeded: {}", plan.display_command()),
        ),
        Ok(false) => {
            let msg = format!(
                "Elevated command exited non-zero: {}",
                plan.display_command()
            );
            (false, "Failed".to_string(), Some(msg.clone()), msg)
        }
        Err(err) => {
            let msg = format!("Failed to launch elevated command: {err}");
            (false, "Failed".to_string(), Some(msg.clone()), msg)
        }
    };

    let (tx, _rx) = mpsc::channel(4);
    let cancel = CancellationToken::new();
    let audit_res = backend
        .execute(
            CoreCommand::RecordElevatedAudit {
                item: Box::new(item.clone()),
                outcome,
                error: err_opt,
            },
            tx,
            cancel,
        )
        .await;

    resume_res?;
    audit_res?;
    Ok(ElevationRunResult {
        succeeded,
        summary_msg,
    })
}

async fn run_interactive_elevated_command(plan: ElevationPlan) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || {
        println!(
            "\n[broomie] Running elevated command: {}\n",
            plan.display_command()
        );
        std::process::Command::new(&plan.command)
            .args(&plan.args)
            .status()
            .map(|st| st.success())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("elevated command task failed: {e}"))?
}

/// Suspends the TUI cleanly, executes an elevated command via `runner`, records the outcome
/// with [`CoreCommand::RecordElevatedAudit`], and restores the TUI raw/alternate screen.
pub async fn suspend_for_elevation_with_runner<O, F>(
    guard: &mut TerminalGuard<O>,
    backend: &Arc<dyn CoreBackend>,
    item: &CleanItem,
    plan: &ElevationPlan,
    runner: F,
) -> Result<String, TuiError>
where
    O: TerminalOps,
    F: FnOnce(&ElevationPlan) -> Result<bool, String>,
{
    suspend_for_elevation_outcome_with_async_runner(guard, backend, item, plan, |p| async move {
        runner(&p)
    })
    .await
    .map(|r| r.summary_msg)
}

/// Suspends the TUI cleanly to run `plan` interactively (`sudo`, `pkexec`, `osascript`, etc.),
/// logs the audit entry, and resumes the TUI.
pub async fn suspend_for_elevation(
    guard: &mut TerminalGuard<CrosstermTerminalOps>,
    backend: &Arc<dyn CoreBackend>,
    item: &CleanItem,
    plan: &ElevationPlan,
) -> Result<String, TuiError> {
    suspend_for_elevation_outcome_with_async_runner(
        guard,
        backend,
        item,
        plan,
        run_interactive_elevated_command,
    )
    .await
    .map(|r| r.summary_msg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskKind {
    DetectPlatform,
    Resources,
    HardwareHealth,
    ProcessNetwork,
    CleanerScan,
    ExternalVolumeScan,
    SmartCareScan,
    Clean,
    SmartCareApply,
    HygieneProfile,
    ElevatedAudit,
    Reap,
    DiskTree,
    HiddenSpaceInsights,
    HiddenSpaceInsightCleanup,
    DiskLargeOld,
    DiskDuplicates,
    MediaDuplicates,
    BrokenFiles,
    HygieneScan,
    AgentsScan,
    Snapshot,
    JunkReport,
    RadarTimer,
    RadarTimerStatus,
    HygieneTimerStatus,
    HygieneTimerSet,
    AuditLogs,
    DiagnosticLogs,
    ToolsApps,
    ToolsInstalledApps,
    ToolsOrphans,
    ToolsOutdated,
    ToolsStartup,
    SentinelStatus,
    SentinelEvents,
    SentinelAcknowledge,
    SentinelService,
    AutoStartStatus,
    AutoStartSet,
    TouchIdStatus,
    TouchIdSet,
    UniversalAppsScan,
    UniversalAppsSlim,
    Uninstall,
    StartupToggle,
    ScanOptimizations,
    ApplyOptimization,
    UpdateCheck,
    UpdateApply,
    SaveConfig,
    RecoveryTrash,
    RecoveryEmptyTrash,
    RecoverySnapshots,
    RecoverySnapshotBrowse,
    RecoveryDrives,
    RecoverySourceInspect,
    RecoverySourceHex,
    RecoveryDestCheck,
    RecoveryPreview,
    RecoveryScan,
    RecoveryExport,
    RecoveryImage,
    RecoverySessions,
    RecoverySessionLoad,
    RecoverySessionDelete,
    CloudStorage,
    ZeroLossDedupe,
    SaveDiskSnapshot,
    ListDiskSnapshots,
    DiffDiskSnapshots,
    DeleteDiskSnapshot,
    ExportDiskSnapshotNcdu,
    AppFactoryReset,
    ForcedUninstall,
    SentinelLeftovers,
    BrowserDomainStorage,
    BrowserExtensions,
    PredictiveSmart,
    GenerateCleanupPlan,
    ScanAiModels,
    ScanAgentStorage,
    ScanGitHygiene,
    OptimizeGitRepos,
    ScanDevInfra,
    AuditPersistence,
    LookupVirusTotalHash,
    InspectFileMetadata,
    ScrubFileMetadata,
    ScanOsTraces,
    AuditSecretHygiene,
    FixSshKeyPermissions,
    AuditPrivacyPermissions,
    ProbeVolumeSanitization,
    InspectVolumeSpaceBreakdown,
    InspectCollectorBasketRisks,
    CleanCollectorBasket,
    PlanUniversalUpgrade,
    ApplyUniversalUpgrade,
    ExportMachineBundle,
    DiffMachineBundles,
    CreateDdrescueImage,
    SearchLostPartitions,
    ScanLostPartition,
    SampleProcessBandwidth,
    SampleDeepSensors,
    ProfileBootTime,
    CaptureInstallBaseline,
    DiffAndSaveInstallTrace,
    ListInstallTraces,
    DeleteInstallTrace,
    ProtectFileInVault,
    ListVaultEntries,
    RestoreVaultEntry,
    PruneVaultExpired,
    RepairMp4WithReference,
    GetSpaceReclaimedAnalytics,
    EvaluateSmartCareContext,
    ImportCleanerMlXml,
    InstallCommunityRulePack,
    InspectPackageDiskOwnership,
    InspectActiveCleanBlockers,
    QuitBlockingProcesses,
    RunCustomDiskHook,
    LoadMediaThumbnail,
    CompactWslVhdx,
    ExportDiskSnapshotNcdu2,
    InspectBtrfsCompsize,
    ScanAgentUsage,
    AuditMcpSecurity,
    PinMcpBaseline,
    MigrateMcpSecret,
    SampleMcpFirewall,
    ListAgentFlightSessions,
    CaptureAgentFlightCheckpoint,
    RewindAgentFlightSession,
    DeduplicateWorktreeReflinks,
    ProposeSignedCleanupPlan,
    VerifySignedCleanupProposal,
    ApplySignedCleanupProposal,
    BuildCausalForensicsGraph,
    GetHelperStatus,
    InstallHelperService,
    UninstallHelperService,
    // v0.13.0 task kinds
    InspectFileLocks,
    SampleAggregatedApps,
    ListTriggerRules,
    UpsertTriggerRule,
    DeleteTriggerRule,
    EvaluateTriggersNow,
    SleepApp,
    WakeApp,
    ListAppSleepStates,
    RunProBalancePass,
    SampleNetworkTimeline,
    SampleNetworkAnomalies,
    ExportNetworkPcap,
    InspectNetworkPcap,
    ImportWinapp2Ini,
    ExplainEntity,
    PickWindowTarget,
    RunBatchSilentUninstall,
    ScanFilenameSanitize,
    ApplyFilenameSanitize,
    ScanCorruptedVideosAndElf,
    WipeFreeSpace,
    ScanPupThreats,
    QuarantineFile,
    ListQuarantineEntries,
    RestoreQuarantinedFile,
    PurgeQuarantinedFile,
    VerifyMachineBundle,
    InstallDatasetPack,
    ListDatasetStatuses,
    // v0.14.0 tasks
    UnlockEncryptedVolume,
    CloseUnlockedVolume,
    GenerateDdrescueDomainMapfile,
    ApplyDdrescueFillMode,
    AnalyzeDdrescueBadSectorImpact,
    RepairMp4Streaming,
    BuildRecoveryMacbTimeline,
    SearchUnallocatedKeywords,
    DiffSnapperSnapshots,
    RollbackSnapperSnapshot,
    ReloadExternalCarvingRules,
    ProbeSmartStoryAndBenchmark,
    ExportRmaDiagnosticBundle,
    PlanEmergencyEvacuation,
    ExecuteEmergencyEvacuation,
    StitchCameraVideoAcr,
    ScanVirtualRaid,
    ScanRemoteDiskSsh,
    PlanRemoteUpgrade,
    ApplyRemoteUpgrade,
    RunEcmpTraceroute,
    RenderPrometheusMetrics,
    ProbeSystemPermissions,
}

impl TaskKind {
    pub(super) fn from_command(cmd: &CoreCommand) -> Self {
        match cmd {
            CoreCommand::DetectPlatform => Self::DetectPlatform,
            CoreCommand::FindAppRemnants { .. } | CoreCommand::ScanAppLeftovers { .. } => {
                Self::ToolsApps
            }
            CoreCommand::ListInstalledApps => Self::ToolsInstalledApps,
            CoreCommand::ScanOrphanedAppData => Self::ToolsOrphans,
            CoreCommand::ScanOutdatedPackages => Self::ToolsOutdated,
            CoreCommand::SampleResources => Self::Resources,
            CoreCommand::SampleHardwareHealth => Self::HardwareHealth,
            CoreCommand::SampleProcessNetwork { .. } => Self::ProcessNetwork,
            CoreCommand::ScanCleaners { .. } => Self::CleanerScan,
            CoreCommand::ScanExternalVolume { .. } => Self::ExternalVolumeScan,
            CoreCommand::RunSmartCareScan => Self::SmartCareScan,
            CoreCommand::CleanItems { .. } | CoreCommand::CleanItemsElevated { .. } => Self::Clean,
            CoreCommand::ApplySmartCareSafe { .. } => Self::SmartCareApply,
            CoreCommand::RunHygieneProfile { .. } => Self::HygieneProfile,
            CoreCommand::RecordElevatedAudit { .. } => Self::ElevatedAudit,
            CoreCommand::ReapAgents { .. } => Self::Reap,
            CoreCommand::ScanDisk { .. } => Self::DiskTree,
            CoreCommand::ListHiddenSpaceInsights => Self::HiddenSpaceInsights,
            CoreCommand::RunHiddenSpaceInsightCleanup { .. } => Self::HiddenSpaceInsightCleanup,
            CoreCommand::FindLargeOld { .. } => Self::DiskLargeOld,
            CoreCommand::FindDuplicates { .. } => Self::DiskDuplicates,
            CoreCommand::FindMediaDuplicates { .. } => Self::MediaDuplicates,
            CoreCommand::ScanBrokenFiles { .. } => Self::BrokenFiles,
            CoreCommand::ScanHygiene { .. } => Self::HygieneScan,
            CoreCommand::ListSentinelEvents { .. } => Self::SentinelEvents,
            CoreCommand::AcknowledgeSentinelEvent { .. } => Self::SentinelAcknowledge,
            CoreCommand::SentinelStatus => Self::SentinelStatus,
            CoreCommand::InstallSentinelService | CoreCommand::UninstallSentinelService => {
                Self::SentinelService
            }
            CoreCommand::ScanAgents => Self::AgentsScan,
            CoreCommand::TakeJunkSnapshot => Self::Snapshot,
            CoreCommand::GenerateJunkReport { .. } => Self::JunkReport,
            CoreCommand::InstallRadarTimer { .. } | CoreCommand::UninstallRadarTimer => {
                Self::RadarTimer
            }
            CoreCommand::RadarTimerStatus => Self::RadarTimerStatus,
            CoreCommand::HygieneTimerStatus { .. } => Self::HygieneTimerStatus,
            CoreCommand::InstallHygieneTimer { .. }
            | CoreCommand::UninstallHygieneTimer { .. }
            | CoreCommand::SetHygieneSchedule { .. } => Self::HygieneTimerSet,
            CoreCommand::CheckUpdate { .. } => Self::UpdateCheck,
            CoreCommand::ApplyUpdate { .. } => Self::UpdateApply,
            CoreCommand::GetTouchIdStatus => Self::TouchIdStatus,
            CoreCommand::SetTouchId { .. } => Self::TouchIdSet,
            CoreCommand::ScanUniversalApps { .. } => Self::UniversalAppsScan,
            CoreCommand::SlimUniversalApps { .. } => Self::UniversalAppsSlim,
            CoreCommand::ListAuditLogs { .. } => Self::AuditLogs,
            CoreCommand::ListDiagnosticLogs { .. } | CoreCommand::ClearDiagnosticLogs { .. } => {
                Self::DiagnosticLogs
            }
            CoreCommand::ListStartup => Self::ToolsStartup,
            CoreCommand::UninstallApp { .. } => Self::Uninstall,
            CoreCommand::SetStartupEnabled { .. } => Self::StartupToggle,
            CoreCommand::GetAutoStartStatus => Self::AutoStartStatus,
            CoreCommand::SetAutoStart { .. } => Self::AutoStartSet,
            CoreCommand::ScanOptimizations => Self::ScanOptimizations,
            CoreCommand::ApplyOptimization { .. } => Self::ApplyOptimization,
            CoreCommand::SaveConfig(_) => Self::SaveConfig,
            CoreCommand::ScanTrashAndAuditUndo => Self::RecoveryTrash,
            CoreCommand::EmptyTrash { .. } => Self::RecoveryEmptyTrash,
            CoreCommand::RestoreTrashItems { .. }
            | CoreCommand::RestoreSnapshotItems { .. }
            | CoreCommand::ExportRecoveryCandidates { .. } => Self::RecoveryExport,
            CoreCommand::ListSnapshots => Self::RecoverySnapshots,
            CoreCommand::BrowseSnapshotDir { .. } => Self::RecoverySnapshotBrowse,
            CoreCommand::ListRecoveryDrives => Self::RecoveryDrives,
            CoreCommand::InspectRecoverySource { .. } => Self::RecoverySourceInspect,
            CoreCommand::ReadRecoverySourceHex { .. } => Self::RecoverySourceHex,
            CoreCommand::CheckRecoveryDestination { .. } => Self::RecoveryDestCheck,
            CoreCommand::PreviewRecoveryCandidate { .. } => Self::RecoveryPreview,
            CoreCommand::StartRecoveryScan { .. } => Self::RecoveryScan,
            CoreCommand::CreateDiskImage { .. } => Self::RecoveryImage,
            CoreCommand::ListRecoverySessions { .. } => Self::RecoverySessions,
            CoreCommand::LoadRecoverySession { .. } => Self::RecoverySessionLoad,
            CoreCommand::DeleteRecoverySession { .. } => Self::RecoverySessionDelete,
            CoreCommand::ScanCloudStorage => Self::CloudStorage,
            CoreCommand::DeduplicateGroupZeroLoss { .. } => Self::ZeroLossDedupe,
            CoreCommand::SaveDiskSnapshot { .. } => Self::SaveDiskSnapshot,
            CoreCommand::ListDiskSnapshots { .. } => Self::ListDiskSnapshots,
            CoreCommand::DiffDiskSnapshots { .. } => Self::DiffDiskSnapshots,
            CoreCommand::DeleteDiskSnapshot { .. } => Self::DeleteDiskSnapshot,
            CoreCommand::ExportDiskSnapshotNcdu { .. } => Self::ExportDiskSnapshotNcdu,
            CoreCommand::ScanAppFactoryReset { .. } => Self::AppFactoryReset,
            CoreCommand::ScanForcedUninstall { .. } => Self::ForcedUninstall,
            CoreCommand::BuildSentinelLeftoverItems { .. } => Self::SentinelLeftovers,
            CoreCommand::InspectBrowserDomainStorage => Self::BrowserDomainStorage,
            CoreCommand::ListBrowserExtensions => Self::BrowserExtensions,
            CoreCommand::SamplePredictiveSmart => Self::PredictiveSmart,
            CoreCommand::GenerateCleanupPlan { .. } => Self::GenerateCleanupPlan,
            CoreCommand::ScanAiModels => Self::ScanAiModels,
            CoreCommand::ScanAgentStorage => Self::ScanAgentStorage,
            CoreCommand::ScanGitHygiene { .. } => Self::ScanGitHygiene,
            CoreCommand::OptimizeGitRepos { .. } => Self::OptimizeGitRepos,
            CoreCommand::ScanDevInfra => Self::ScanDevInfra,
            CoreCommand::AuditPersistence { .. } => Self::AuditPersistence,
            CoreCommand::LookupVirusTotalHash { .. } => Self::LookupVirusTotalHash,
            CoreCommand::InspectFileMetadata { .. } => Self::InspectFileMetadata,
            CoreCommand::ScrubFileMetadata { .. } => Self::ScrubFileMetadata,
            CoreCommand::ScanOsTraces => Self::ScanOsTraces,
            CoreCommand::AuditSecretHygiene { .. } => Self::AuditSecretHygiene,
            CoreCommand::FixSshKeyPermissions { .. } => Self::FixSshKeyPermissions,
            CoreCommand::AuditPrivacyPermissions => Self::AuditPrivacyPermissions,
            CoreCommand::ProbeVolumeSanitization { .. } => Self::ProbeVolumeSanitization,
            CoreCommand::InspectVolumeSpaceBreakdown { .. } => Self::InspectVolumeSpaceBreakdown,
            CoreCommand::InspectCollectorBasketRisks { .. } => Self::InspectCollectorBasketRisks,
            CoreCommand::CleanCollectorBasket { .. } => Self::CleanCollectorBasket,
            CoreCommand::PlanUniversalUpgrade { .. } => Self::PlanUniversalUpgrade,
            CoreCommand::ApplyUniversalUpgrade { .. } => Self::ApplyUniversalUpgrade,
            CoreCommand::ExportMachineBundle { .. } => Self::ExportMachineBundle,
            CoreCommand::DiffMachineBundles { .. } => Self::DiffMachineBundles,
            CoreCommand::CreateDdrescueImage { .. } => Self::CreateDdrescueImage,
            CoreCommand::SearchLostPartitions { .. } => Self::SearchLostPartitions,
            CoreCommand::ScanLostPartition { .. } => Self::ScanLostPartition,
            CoreCommand::SampleProcessBandwidth { .. } => Self::SampleProcessBandwidth,
            CoreCommand::SampleDeepSensors => Self::SampleDeepSensors,
            CoreCommand::ProfileBootTime => Self::ProfileBootTime,
            CoreCommand::CaptureInstallBaseline { .. } => Self::CaptureInstallBaseline,
            CoreCommand::DiffAndSaveInstallTrace { .. } => Self::DiffAndSaveInstallTrace,
            CoreCommand::ListInstallTraces { .. } => Self::ListInstallTraces,
            CoreCommand::DeleteInstallTrace { .. } => Self::DeleteInstallTrace,
            CoreCommand::ProtectFileInVault { .. } => Self::ProtectFileInVault,
            CoreCommand::ListVaultEntries { .. } => Self::ListVaultEntries,
            CoreCommand::RestoreVaultEntry { .. } => Self::RestoreVaultEntry,
            CoreCommand::PruneVaultExpired => Self::PruneVaultExpired,
            CoreCommand::RepairMp4WithReference { .. } => Self::RepairMp4WithReference,
            CoreCommand::GetSpaceReclaimedAnalytics { .. } => Self::GetSpaceReclaimedAnalytics,
            CoreCommand::EvaluateSmartCareContext { .. } => Self::EvaluateSmartCareContext,
            CoreCommand::ImportCleanerMlXml { .. } => Self::ImportCleanerMlXml,
            CoreCommand::InstallCommunityRulePack { .. } => Self::InstallCommunityRulePack,
            CoreCommand::InspectPackageDiskOwnership { .. } => Self::InspectPackageDiskOwnership,
            CoreCommand::InspectActiveCleanBlockers { .. } => Self::InspectActiveCleanBlockers,
            CoreCommand::QuitBlockingProcesses { .. } => Self::QuitBlockingProcesses,
            CoreCommand::RunCustomDiskHook { .. } => Self::RunCustomDiskHook,
            CoreCommand::LoadMediaThumbnail { .. } => Self::LoadMediaThumbnail,
            CoreCommand::CompactWslVhdx { .. } => Self::CompactWslVhdx,
            CoreCommand::ExportDiskSnapshotNcdu2 { .. } => Self::ExportDiskSnapshotNcdu2,
            CoreCommand::InspectBtrfsCompsize { .. } => Self::InspectBtrfsCompsize,
            CoreCommand::ScanAgentUsage { .. } => Self::ScanAgentUsage,
            CoreCommand::AuditMcpSecurity { .. } => Self::AuditMcpSecurity,
            CoreCommand::AuditSecretHygieneAdvanced { .. } => Self::AuditSecretHygiene,
            CoreCommand::PinMcpBaseline { .. } => Self::PinMcpBaseline,
            CoreCommand::MigrateMcpSecretToKeychain { .. } => Self::MigrateMcpSecret,
            CoreCommand::SampleMcpFirewall => Self::SampleMcpFirewall,
            CoreCommand::ListAgentFlightSessions { .. } => Self::ListAgentFlightSessions,
            CoreCommand::CaptureAgentFlightCheckpoint { .. } => Self::CaptureAgentFlightCheckpoint,
            CoreCommand::RewindAgentFlightSession { .. } => Self::RewindAgentFlightSession,
            CoreCommand::DeduplicateWorktreeReflinks { .. } => Self::DeduplicateWorktreeReflinks,
            CoreCommand::ProposeSignedCleanupPlan { .. } => Self::ProposeSignedCleanupPlan,
            CoreCommand::VerifySignedCleanupProposal { .. } => Self::VerifySignedCleanupProposal,
            CoreCommand::ApplySignedCleanupProposal { .. } => Self::ApplySignedCleanupProposal,
            CoreCommand::BuildCausalForensicsGraph { .. } => Self::BuildCausalForensicsGraph,
            CoreCommand::GetHelperStatus => Self::GetHelperStatus,
            CoreCommand::InstallHelperService { .. } => Self::InstallHelperService,
            CoreCommand::UninstallHelperService { .. } => Self::UninstallHelperService,
            CoreCommand::InspectFileLocks { .. } => Self::InspectFileLocks,
            CoreCommand::SampleAggregatedApps { .. } => Self::SampleAggregatedApps,
            CoreCommand::ListTriggerRules => Self::ListTriggerRules,
            CoreCommand::UpsertTriggerRule { .. } => Self::UpsertTriggerRule,
            CoreCommand::DeleteTriggerRule { .. } => Self::DeleteTriggerRule,
            CoreCommand::EvaluateTriggersNow => Self::EvaluateTriggersNow,
            CoreCommand::SleepApp { .. } => Self::SleepApp,
            CoreCommand::WakeApp { .. } => Self::WakeApp,
            CoreCommand::ListAppSleepStates => Self::ListAppSleepStates,
            CoreCommand::RunProBalancePass { .. } => Self::RunProBalancePass,
            CoreCommand::SampleNetworkTimeline { .. } => Self::SampleNetworkTimeline,
            CoreCommand::SampleNetworkAnomalies => Self::SampleNetworkAnomalies,
            CoreCommand::ExportNetworkPcap { .. } => Self::ExportNetworkPcap,
            CoreCommand::InspectNetworkPcap { .. } => Self::InspectNetworkPcap,
            CoreCommand::ImportWinapp2Ini { .. } => Self::ImportWinapp2Ini,
            CoreCommand::ExplainEntity { .. } => Self::ExplainEntity,
            CoreCommand::PickWindowTarget => Self::PickWindowTarget,
            CoreCommand::RunBatchSilentUninstall { .. } => Self::RunBatchSilentUninstall,
            CoreCommand::ScanFilenameSanitize { .. } => Self::ScanFilenameSanitize,
            CoreCommand::ApplyFilenameSanitize { .. } => Self::ApplyFilenameSanitize,
            CoreCommand::ScanCorruptedVideosAndElf { .. } => Self::ScanCorruptedVideosAndElf,
            CoreCommand::WipeFreeSpace { .. } => Self::WipeFreeSpace,
            CoreCommand::ScanPupThreats { .. } => Self::ScanPupThreats,
            CoreCommand::QuarantineFile { .. } => Self::QuarantineFile,
            CoreCommand::ListQuarantineEntries { .. } => Self::ListQuarantineEntries,
            CoreCommand::RestoreQuarantinedFile { .. } => Self::RestoreQuarantinedFile,
            CoreCommand::PurgeQuarantinedFile { .. } => Self::PurgeQuarantinedFile,
            CoreCommand::VerifyMachineBundle { .. } => Self::VerifyMachineBundle,
            CoreCommand::InstallDatasetPack { .. } => Self::InstallDatasetPack,
            CoreCommand::ListDatasetStatuses => Self::ListDatasetStatuses,
            CoreCommand::UnlockEncryptedVolume { .. } => Self::UnlockEncryptedVolume,
            CoreCommand::CloseUnlockedVolume { .. } => Self::CloseUnlockedVolume,
            CoreCommand::GenerateDdrescueDomainMapfile { .. } => {
                Self::GenerateDdrescueDomainMapfile
            }
            CoreCommand::ApplyDdrescueFillMode { .. } => Self::ApplyDdrescueFillMode,
            CoreCommand::AnalyzeDdrescueBadSectorImpact { .. } => {
                Self::AnalyzeDdrescueBadSectorImpact
            }
            CoreCommand::RepairMp4Streaming { .. } => Self::RepairMp4Streaming,
            CoreCommand::BuildRecoveryMacbTimeline { .. } => Self::BuildRecoveryMacbTimeline,
            CoreCommand::SearchUnallocatedKeywords { .. } => Self::SearchUnallocatedKeywords,
            CoreCommand::DiffSnapperSnapshots { .. } => Self::DiffSnapperSnapshots,
            CoreCommand::RollbackSnapperSnapshot { .. } => Self::RollbackSnapperSnapshot,
            CoreCommand::ReloadExternalCarvingRules { .. } => Self::ReloadExternalCarvingRules,
            CoreCommand::ProbeSmartStoryAndBenchmark { .. } => Self::ProbeSmartStoryAndBenchmark,
            CoreCommand::ExportRmaDiagnosticBundle { .. } => Self::ExportRmaDiagnosticBundle,
            CoreCommand::PlanEmergencyEvacuation { .. } => Self::PlanEmergencyEvacuation,
            CoreCommand::ExecuteEmergencyEvacuation { .. } => Self::ExecuteEmergencyEvacuation,
            CoreCommand::StitchCameraVideoAcr { .. } => Self::StitchCameraVideoAcr,
            CoreCommand::ScanVirtualRaid { .. } => Self::ScanVirtualRaid,
            CoreCommand::ScanRemoteDiskSsh { .. } => Self::ScanRemoteDiskSsh,
            CoreCommand::PlanRemoteUpgrade { .. } => Self::PlanRemoteUpgrade,
            CoreCommand::ApplyRemoteUpgrade { .. } => Self::ApplyRemoteUpgrade,
            CoreCommand::RunEcmpTraceroute { .. } => Self::RunEcmpTraceroute,
            CoreCommand::RenderPrometheusMetrics => Self::RenderPrometheusMetrics,
            CoreCommand::ProbeSystemPermissions => Self::ProbeSystemPermissions,
        }
    }

    fn is_cancellable_scan(self) -> bool {
        matches!(
            self,
            Self::HardwareHealth
                | Self::ProcessNetwork
                | Self::CleanerScan
                | Self::ExternalVolumeScan
                | Self::SmartCareScan
                | Self::DiskTree
                | Self::HiddenSpaceInsights
                | Self::DiskLargeOld
                | Self::DiskDuplicates
                | Self::MediaDuplicates
                | Self::BrokenFiles
                | Self::HygieneScan
                | Self::AgentsScan
                | Self::JunkReport
                | Self::RadarTimerStatus
                | Self::HygieneTimerStatus
                | Self::AuditLogs
                | Self::DiagnosticLogs
                | Self::ToolsApps
                | Self::ToolsInstalledApps
                | Self::ToolsOrphans
                | Self::ToolsOutdated
                | Self::ToolsStartup
                | Self::SentinelStatus
                | Self::SentinelEvents
                | Self::AutoStartStatus
                | Self::TouchIdStatus
                | Self::UniversalAppsScan
                | Self::ScanOptimizations
                | Self::UpdateCheck
                | Self::RecoveryTrash
                | Self::RecoverySnapshots
                | Self::RecoverySnapshotBrowse
                | Self::RecoveryDrives
                | Self::RecoverySourceInspect
                | Self::RecoverySourceHex
                | Self::RecoveryDestCheck
                | Self::RecoveryPreview
                | Self::RecoveryScan
                | Self::RecoverySessions
                | Self::RecoverySessionLoad
                | Self::CloudStorage
                | Self::ListDiskSnapshots
                | Self::DiffDiskSnapshots
                | Self::AppFactoryReset
                | Self::ForcedUninstall
                | Self::SentinelLeftovers
                | Self::BrowserDomainStorage
                | Self::BrowserExtensions
                | Self::PredictiveSmart
                | Self::GenerateCleanupPlan
                | Self::ScanAiModels
                | Self::ScanAgentStorage
                | Self::ScanGitHygiene
                | Self::ScanDevInfra
                | Self::AuditPersistence
                | Self::LookupVirusTotalHash
                | Self::InspectFileMetadata
                | Self::ScanOsTraces
                | Self::AuditSecretHygiene
                | Self::AuditPrivacyPermissions
                | Self::ProbeVolumeSanitization
                | Self::InspectVolumeSpaceBreakdown
                | Self::InspectCollectorBasketRisks
                | Self::PlanUniversalUpgrade
                | Self::ExportMachineBundle
                | Self::DiffMachineBundles
                | Self::SearchLostPartitions
                | Self::ScanLostPartition
                | Self::SampleProcessBandwidth
                | Self::SampleDeepSensors
                | Self::ProfileBootTime
                | Self::CaptureInstallBaseline
                | Self::ListInstallTraces
                | Self::ListVaultEntries
                | Self::GetSpaceReclaimedAnalytics
                | Self::EvaluateSmartCareContext
                | Self::InspectPackageDiskOwnership
                | Self::InspectActiveCleanBlockers
                | Self::LoadMediaThumbnail
                | Self::InspectBtrfsCompsize
                | Self::ScanAgentUsage
                | Self::AuditMcpSecurity
                | Self::SampleMcpFirewall
                | Self::ListAgentFlightSessions
                | Self::VerifySignedCleanupProposal
                | Self::BuildCausalForensicsGraph
                | Self::GetHelperStatus
                | Self::InspectFileLocks
                | Self::SampleAggregatedApps
                | Self::ListTriggerRules
                | Self::EvaluateTriggersNow
                | Self::ListAppSleepStates
                | Self::SampleNetworkTimeline
                | Self::SampleNetworkAnomalies
                | Self::InspectNetworkPcap
                | Self::ExplainEntity
                | Self::PickWindowTarget
                | Self::ScanFilenameSanitize
                | Self::ScanCorruptedVideosAndElf
                | Self::ScanPupThreats
                | Self::ListQuarantineEntries
                | Self::VerifyMachineBundle
                | Self::ListDatasetStatuses
                | Self::GenerateDdrescueDomainMapfile
                | Self::AnalyzeDdrescueBadSectorImpact
                | Self::BuildRecoveryMacbTimeline
                | Self::SearchUnallocatedKeywords
                | Self::DiffSnapperSnapshots
                | Self::ReloadExternalCarvingRules
                | Self::ProbeSmartStoryAndBenchmark
                | Self::PlanEmergencyEvacuation
                | Self::ScanVirtualRaid
                | Self::ScanRemoteDiskSsh
                | Self::PlanRemoteUpgrade
                | Self::RunEcmpTraceroute
                | Self::RenderPrometheusMetrics
                | Self::ProbeSystemPermissions
        )
    }

    pub fn busy_op(self) -> Option<BusyOp> {
        match self {
            Self::CleanerScan => Some(BusyOp::CleanerScan),
            Self::ExternalVolumeScan => Some(BusyOp::ExternalVolumeScan),
            Self::SmartCareScan => Some(BusyOp::SmartCareScan),
            Self::Clean => Some(BusyOp::Clean),
            Self::SmartCareApply => Some(BusyOp::SmartCareApply),
            Self::HygieneProfile => Some(BusyOp::HygieneProfile),
            Self::Reap => Some(BusyOp::Reap),
            Self::DiskTree => Some(BusyOp::DiskTree),
            Self::DiskLargeOld => Some(BusyOp::DiskLargeOld),
            Self::DiskDuplicates => Some(BusyOp::DiskDuplicates),
            Self::MediaDuplicates => Some(BusyOp::DiskMediaDuplicates),
            Self::BrokenFiles => Some(BusyOp::DiskBrokenFiles),
            Self::HygieneScan => Some(BusyOp::DiskDuplicates),
            Self::AgentsScan => Some(BusyOp::AgentsScan),
            Self::Snapshot => Some(BusyOp::Snapshot),
            Self::JunkReport => Some(BusyOp::JunkReport),
            Self::RadarTimer | Self::RadarTimerStatus => Some(BusyOp::RadarTimer),
            Self::HygieneTimerStatus | Self::HygieneTimerSet => Some(BusyOp::HygieneTimer),
            Self::TouchIdStatus | Self::TouchIdSet => Some(BusyOp::TouchId),
            Self::UniversalAppsScan | Self::UniversalAppsSlim => Some(BusyOp::UniversalApps),
            Self::AuditLogs => Some(BusyOp::AuditLogs),
            Self::DiagnosticLogs => Some(BusyOp::DiagnosticLogs),
            Self::ToolsApps => Some(BusyOp::ToolsApps),
            Self::ToolsInstalledApps => Some(BusyOp::ToolsInstalledApps),
            Self::ToolsOrphans => Some(BusyOp::ToolsOrphans),
            Self::ToolsOutdated => Some(BusyOp::ToolsOutdated),
            Self::ToolsStartup => Some(BusyOp::ToolsStartup),
            Self::SentinelStatus => Some(BusyOp::SentinelStatus),
            Self::SentinelService => Some(BusyOp::SentinelService),
            Self::SentinelEvents => Some(BusyOp::SentinelEvents),
            Self::AutoStartStatus => Some(BusyOp::AutoStartStatus),
            Self::AutoStartSet => Some(BusyOp::AutoStartSet),
            Self::Uninstall => Some(BusyOp::Uninstall),
            Self::ScanOptimizations => Some(BusyOp::Optimizations),
            Self::ApplyOptimization => Some(BusyOp::ApplyOptimization),
            Self::UpdateCheck => Some(BusyOp::UpdateCheck),
            Self::UpdateApply => Some(BusyOp::UpdateApply),
            Self::RecoveryTrash => Some(BusyOp::RecoveryTrash),
            Self::RecoveryEmptyTrash => Some(BusyOp::RecoveryEmptyTrash),
            Self::RecoverySnapshots => Some(BusyOp::RecoverySnapshots),
            Self::RecoverySnapshotBrowse => Some(BusyOp::RecoverySnapshotBrowse),
            Self::RecoveryDrives => Some(BusyOp::RecoveryDrives),
            Self::RecoverySourceInspect => Some(BusyOp::RecoverySourceInspect),
            Self::RecoveryScan => Some(BusyOp::RecoveryScan),
            Self::RecoveryExport => Some(BusyOp::RecoveryExport),
            Self::RecoveryImage => Some(BusyOp::RecoveryImage),
            Self::RecoverySessions => Some(BusyOp::RecoverySessions),
            Self::RecoverySessionLoad => Some(BusyOp::RecoverySessionLoad),
            Self::RecoverySessionDelete => Some(BusyOp::RecoverySessionDelete),
            Self::ZeroLossDedupe => Some(BusyOp::ZeroLossDedupe),
            Self::SaveDiskSnapshot => Some(BusyOp::DiskSnapshotSave),
            Self::DiffDiskSnapshots => Some(BusyOp::DiskSnapshotDiff),
            Self::DeleteDiskSnapshot => Some(BusyOp::DiskSnapshotDelete),
            Self::ExportDiskSnapshotNcdu => Some(BusyOp::DiskSnapshotExport),
            Self::AppFactoryReset => Some(BusyOp::AppFactoryReset),
            Self::ForcedUninstall => Some(BusyOp::ForcedUninstall),
            Self::SentinelLeftovers => Some(BusyOp::SentinelLeftovers),
            Self::GenerateCleanupPlan => Some(BusyOp::CleanupPlan),
            Self::ScanAiModels => Some(BusyOp::AiModels),
            Self::ScanAgentStorage => Some(BusyOp::AgentStorage),
            Self::ScanGitHygiene | Self::OptimizeGitRepos => Some(BusyOp::GitHygiene),
            Self::ScanDevInfra => Some(BusyOp::DevInfra),
            Self::AuditPersistence => Some(BusyOp::PersistenceAudit),
            Self::LookupVirusTotalHash => Some(BusyOp::VirusTotalLookup),
            Self::InspectFileMetadata => Some(BusyOp::FileMetadataInspect),
            Self::ScrubFileMetadata => Some(BusyOp::FileMetadataScrub),
            Self::ScanOsTraces => Some(BusyOp::OsTraces),
            Self::AuditSecretHygiene => Some(BusyOp::SecretHygiene),
            Self::FixSshKeyPermissions => Some(BusyOp::FixSshPermissions),
            Self::AuditPrivacyPermissions => Some(BusyOp::PrivacyPermissions),
            Self::InspectVolumeSpaceBreakdown => Some(BusyOp::VolumeSpaceBreakdown),
            Self::InspectCollectorBasketRisks => None,
            Self::CleanCollectorBasket => Some(BusyOp::Clean),
            Self::PlanUniversalUpgrade => Some(BusyOp::UniversalUpgradePlan),
            Self::ApplyUniversalUpgrade => Some(BusyOp::UniversalUpgradeApply),
            Self::ExportMachineBundle => Some(BusyOp::MachineBundleExport),
            Self::DiffMachineBundles => Some(BusyOp::MachineBundleDiff),
            Self::CreateDdrescueImage => Some(BusyOp::RecoveryDdrescue),
            Self::SearchLostPartitions => Some(BusyOp::RecoveryLostPartitions),
            Self::ScanLostPartition => Some(BusyOp::RecoveryScan),
            Self::CaptureInstallBaseline => Some(BusyOp::InstallBaseline),
            Self::DiffAndSaveInstallTrace => Some(BusyOp::InstallDiff),
            Self::ListInstallTraces => Some(BusyOp::InstallTraces),
            Self::DeleteInstallTrace => Some(BusyOp::InstallTraceDelete),
            Self::ProtectFileInVault => Some(BusyOp::VaultProtect),
            Self::ListVaultEntries => Some(BusyOp::VaultList),
            Self::RestoreVaultEntry => Some(BusyOp::VaultRestore),
            Self::PruneVaultExpired => Some(BusyOp::VaultPrune),
            Self::RepairMp4WithReference => Some(BusyOp::Mp4Repair),
            Self::GetSpaceReclaimedAnalytics => Some(BusyOp::SpaceReclaimedAnalytics),
            Self::EvaluateSmartCareContext => Some(BusyOp::SmartCareContext),
            Self::ImportCleanerMlXml => Some(BusyOp::CleanerMlImport),
            Self::InstallCommunityRulePack => Some(BusyOp::CommunityRuleInstall),
            Self::InspectPackageDiskOwnership => Some(BusyOp::PackageOwnership),
            Self::ExportDiskSnapshotNcdu2 => Some(BusyOp::DiskSnapshotExport),
            Self::ScanAgentUsage => Some(BusyOp::AgentUsage),
            Self::AuditMcpSecurity => Some(BusyOp::McpSecurity),
            Self::PinMcpBaseline => Some(BusyOp::McpPinBaseline),
            Self::MigrateMcpSecret => Some(BusyOp::McpSecretMigrate),
            Self::SampleMcpFirewall => Some(BusyOp::McpFirewall),
            Self::ListAgentFlightSessions => Some(BusyOp::FlightSessions),
            Self::CaptureAgentFlightCheckpoint => Some(BusyOp::FlightCheckpoint),
            Self::RewindAgentFlightSession => Some(BusyOp::FlightRewind),
            Self::DeduplicateWorktreeReflinks => Some(BusyOp::WorktreeReflink),
            Self::ProposeSignedCleanupPlan => Some(BusyOp::ProposalPropose),
            Self::VerifySignedCleanupProposal => Some(BusyOp::ProposalVerify),
            Self::ApplySignedCleanupProposal => Some(BusyOp::ProposalApply),
            Self::BuildCausalForensicsGraph => Some(BusyOp::CausalForensics),
            Self::GetHelperStatus => Some(BusyOp::HelperStatus),
            Self::InstallHelperService | Self::UninstallHelperService => {
                Some(BusyOp::HelperInstall)
            }
            Self::InspectFileLocks => Some(BusyOp::FileLocks),
            Self::SampleAggregatedApps => Some(BusyOp::AggregatedApps),
            Self::ListTriggerRules | Self::UpsertTriggerRule | Self::DeleteTriggerRule => {
                Some(BusyOp::TriggerRules)
            }
            Self::EvaluateTriggersNow => Some(BusyOp::TriggersEvaluate),
            Self::SleepApp | Self::WakeApp | Self::ListAppSleepStates => Some(BusyOp::AppSleep),
            Self::RunProBalancePass => Some(BusyOp::ProBalance),
            Self::SampleNetworkTimeline => Some(BusyOp::NetworkTimeline),
            Self::SampleNetworkAnomalies => Some(BusyOp::NetworkAnomalies),
            Self::ExportNetworkPcap | Self::InspectNetworkPcap => Some(BusyOp::NetworkPcap),
            Self::ImportWinapp2Ini => Some(BusyOp::Winapp2Import),
            Self::ExplainEntity => Some(BusyOp::ExplainEntity),
            Self::PickWindowTarget => Some(BusyOp::PickWindowTarget),
            Self::RunBatchSilentUninstall => Some(BusyOp::BatchUninstall),
            Self::ScanFilenameSanitize | Self::ApplyFilenameSanitize => {
                Some(BusyOp::FilenameSanitize)
            }
            Self::ScanCorruptedVideosAndElf => Some(BusyOp::MediaElfHygiene),
            Self::WipeFreeSpace => Some(BusyOp::WipeFreeSpace),
            Self::ScanPupThreats => Some(BusyOp::PupScan),
            Self::QuarantineFile
            | Self::ListQuarantineEntries
            | Self::RestoreQuarantinedFile
            | Self::PurgeQuarantinedFile => Some(BusyOp::Quarantine),
            Self::VerifyMachineBundle => Some(BusyOp::BundleVerify),
            Self::InstallDatasetPack | Self::ListDatasetStatuses => Some(BusyOp::DatasetStatus),
            Self::InspectActiveCleanBlockers
            | Self::QuitBlockingProcesses
            | Self::RunCustomDiskHook
            | Self::LoadMediaThumbnail
            | Self::CompactWslVhdx
            | Self::InspectBtrfsCompsize => None,
            Self::DetectPlatform
            | Self::Resources
            | Self::HardwareHealth
            | Self::ProcessNetwork
            | Self::SampleProcessBandwidth
            | Self::SampleDeepSensors
            | Self::ProfileBootTime
            | Self::HiddenSpaceInsights
            | Self::HiddenSpaceInsightCleanup
            | Self::CloudStorage
            | Self::ListDiskSnapshots
            | Self::BrowserDomainStorage
            | Self::BrowserExtensions
            | Self::PredictiveSmart
            | Self::ProbeVolumeSanitization
            | Self::ElevatedAudit
            | Self::SentinelAcknowledge
            | Self::StartupToggle
            | Self::SaveConfig
            | Self::RecoverySourceHex
            | Self::RecoveryDestCheck
            | Self::RecoveryPreview => None,
            Self::UnlockEncryptedVolume => Some(BusyOp::RecoveryUnlockVolume),
            Self::CloseUnlockedVolume => None,
            Self::GenerateDdrescueDomainMapfile => Some(BusyOp::RecoveryDdrescueDomainMap),
            Self::ApplyDdrescueFillMode => Some(BusyOp::RecoveryDdrescueFill),
            Self::AnalyzeDdrescueBadSectorImpact => Some(BusyOp::RecoveryBadSectorImpact),
            Self::RepairMp4Streaming => Some(BusyOp::Mp4Repair),
            Self::BuildRecoveryMacbTimeline => Some(BusyOp::RecoveryMacbTimeline),
            Self::SearchUnallocatedKeywords => Some(BusyOp::RecoveryKeywordSearch),
            Self::DiffSnapperSnapshots => Some(BusyOp::RecoverySnapperDiff),
            Self::RollbackSnapperSnapshot => Some(BusyOp::RecoverySnapperRollback),
            Self::ReloadExternalCarvingRules => Some(BusyOp::RecoveryCarvingRules),
            Self::ProbeSmartStoryAndBenchmark => Some(BusyOp::SmartStoryBenchmark),
            Self::ExportRmaDiagnosticBundle => Some(BusyOp::RmaDiagnosticExport),
            Self::PlanEmergencyEvacuation => Some(BusyOp::EmergencyEvacuationPlan),
            Self::ExecuteEmergencyEvacuation => Some(BusyOp::EmergencyEvacuationRun),
            Self::StitchCameraVideoAcr => Some(BusyOp::AcrVideoStitch),
            Self::ScanVirtualRaid => Some(BusyOp::VirtualRaidScan),
            Self::ScanRemoteDiskSsh => Some(BusyOp::RemoteDiskSsh),
            Self::PlanRemoteUpgrade => Some(BusyOp::RemoteUpgradePlan),
            Self::ApplyRemoteUpgrade => Some(BusyOp::RemoteUpgradeApply),
            Self::RunEcmpTraceroute => Some(BusyOp::EcmpTraceroute),
            Self::RenderPrometheusMetrics => Some(BusyOp::PrometheusMetrics),
            Self::ProbeSystemPermissions => None,
        }
    }
}

pub(super) enum TaggedCoreMsg {
    Event {
        kind: TaskKind,
        generation: u64,
        event: Box<CoreEvent>,
    },
    Done {
        kind: TaskKind,
        generation: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SpawnOutcome {
    Spawned,
    AlreadyRunning,
}

pub(super) struct TaskTracker {
    root_cancel: CancellationToken,
    slots: HashMap<TaskKind, (u64, CancellationToken)>,
    contexts: HashMap<(TaskKind, u64), (&'static str, &'static str)>,
    in_flight: HashSet<(TaskKind, u64)>,
    active_dedup_keys: HashMap<&'static str, (TaskKind, u64)>,
    resource_in_flight: bool,
}

impl TaskTracker {
    pub(super) fn new(root_cancel: CancellationToken) -> Self {
        Self {
            root_cancel,
            slots: HashMap::new(),
            contexts: HashMap::new(),
            in_flight: HashSet::new(),
            active_dedup_keys: HashMap::new(),
            resource_in_flight: false,
        }
    }

    pub(super) fn is_kind_in_flight(&self, kind: TaskKind) -> bool {
        self.in_flight.iter().any(|(k, _)| *k == kind)
    }

    pub(super) fn is_dedup_key_in_flight(&self, key: &str) -> bool {
        self.active_dedup_keys.contains_key(key)
    }

    pub(super) fn cancel_kind(&mut self, kind: TaskKind) -> bool {
        let was_in_flight = self.is_kind_in_flight(kind);
        if let Some((_, tok)) = self.slots.get(&kind) {
            tok.cancel();
        }
        self.in_flight.retain(|(k, _)| *k != kind);
        self.contexts.retain(|(k, _), _| *k != kind);
        self.active_dedup_keys.retain(|_, (k, _)| *k != kind);
        if kind == TaskKind::Resources {
            self.resource_in_flight = false;
        }
        was_in_flight
    }

    pub(super) fn spawn(
        &mut self,
        backend: Arc<dyn CoreBackend>,
        cmd: CoreCommand,
        tagged_tx: mpsc::Sender<TaggedCoreMsg>,
    ) -> SpawnOutcome {
        let kind = TaskKind::from_command(&cmd);
        if kind == TaskKind::Resources && self.resource_in_flight {
            return SpawnOutcome::AlreadyRunning;
        }
        let dedup_key = broomie_core::scan_dedup_key(&cmd);
        let is_dedup_scan = dedup_key.is_some() || kind.is_cancellable_scan();
        if is_dedup_scan && self.is_kind_in_flight(kind) {
            return SpawnOutcome::AlreadyRunning;
        }
        if let Some(key) = dedup_key
            && self.is_dedup_key_in_flight(key)
        {
            return SpawnOutcome::AlreadyRunning;
        }
        let (cmd_module, cmd_feature) = cmd.feature_context();
        if kind != TaskKind::Resources {
            record_breadcrumb(BreadcrumbKind::Cmd, cmd_feature);
        }
        let next_gen = self.slots.get(&kind).map_or(1, |(g, _)| g + 1);
        let child_cancel = self.root_cancel.child_token();
        self.slots.insert(kind, (next_gen, child_cancel.clone()));
        self.contexts
            .insert((kind, next_gen), (cmd_module, cmd_feature));
        self.in_flight.insert((kind, next_gen));
        if let Some(key) = dedup_key {
            self.active_dedup_keys.insert(key, (kind, next_gen));
        }
        if kind == TaskKind::Resources {
            self.resource_in_flight = true;
        }

        let (local_tx, mut local_rx) = mpsc::channel::<CoreEvent>(64);
        let fwd_tx = tagged_tx.clone();
        let fwd_cancel = child_cancel.clone();
        let fwd_handle = tokio::spawn(async move {
            while let Some(evt) = local_rx.recv().await {
                if fwd_cancel.is_cancelled() && kind.is_cancellable_scan() {
                    break;
                }
                if fwd_tx
                    .send(TaggedCoreMsg::Event {
                        kind,
                        generation: next_gen,
                        event: Box::new(evt),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let exec_cancel = child_cancel.clone();
        let exec_tx = tagged_tx.clone();
        let exec_handle = tokio::spawn(async move {
            let (cmd_module, cmd_feature) = cmd.feature_context();
            let res = backend.execute(cmd, local_tx, exec_cancel.clone()).await;
            if let Err(join_err) = fwd_handle.await {
                tracing::debug!(%join_err, "event forwarder task ended unexpectedly");
            }
            if let Err(err) = res
                && !(matches!(
                    err,
                    BroomieError::Cancelled | BroomieError::ElevationAuthFailed(_)
                ) || exec_cancel.is_cancelled())
                && let Err(send_err) = exec_tx
                    .send(TaggedCoreMsg::Event {
                        kind,
                        generation: next_gen,
                        event: Box::new(CoreEvent::Error(format!(
                            "[{cmd_module} / {cmd_feature}] {err}"
                        ))),
                    })
                    .await
            {
                tracing::debug!(%send_err, "tagged event channel closed");
            }
        });

        tokio::spawn(async move {
            if let Err(join_err) = exec_handle.await {
                tracing::error!(
                    %join_err,
                    ?kind,
                    module = cmd_module,
                    feature = cmd_feature,
                    "core backend task terminated abnormally"
                );
                if !child_cancel.is_cancelled()
                    && let Err(send_err) = tagged_tx
                        .send(TaggedCoreMsg::Event {
                            kind,
                            generation: next_gen,
                            event: Box::new(CoreEvent::Error(format!(
                                "[{cmd_module} / {cmd_feature}] Background task failed unexpectedly: {join_err}"
                            ))),
                        })
                        .await
                {
                    tracing::debug!(%send_err, "tagged event channel closed");
                }
            }
            if let Err(send_err) = tagged_tx
                .send(TaggedCoreMsg::Done {
                    kind,
                    generation: next_gen,
                })
                .await
            {
                tracing::debug!(%send_err, "tagged done channel closed");
            }
        });
        SpawnOutcome::Spawned
    }

    fn context(&self, kind: TaskKind, generation: u64) -> (&'static str, &'static str) {
        self.contexts
            .get(&(kind, generation))
            .copied()
            .unwrap_or(("core", "Unknown"))
    }

    fn is_current(&self, kind: TaskKind, generation: u64) -> bool {
        if let Some((cur, tok)) = self.slots.get(&kind) {
            if *cur == generation && tok.is_cancelled() {
                return false;
            }
            if !kind.is_cancellable_scan() {
                return true;
            }
            return *cur == generation;
        }
        !kind.is_cancellable_scan()
    }

    pub(super) fn cancel_all_except_update_apply(&mut self) {
        for (kind, (_gen, tok)) in &self.slots {
            if *kind != TaskKind::UpdateApply {
                tok.cancel();
            }
        }
        self.in_flight.retain(|(k, _)| *k == TaskKind::UpdateApply);
        self.contexts
            .retain(|(k, _), _| *k == TaskKind::UpdateApply);
        self.active_dedup_keys
            .retain(|_, (k, _)| *k == TaskKind::UpdateApply);
        self.resource_in_flight = false;
    }

    fn mark_done(&mut self, kind: TaskKind, generation: u64) {
        self.in_flight.remove(&(kind, generation));
        self.contexts.remove(&(kind, generation));
        self.active_dedup_keys
            .retain(|_, &mut (k, g)| !(k == kind && g == generation));
        if kind == TaskKind::Resources
            && self
                .slots
                .get(&kind)
                .is_some_and(|(cur, _)| *cur == generation)
        {
            self.resource_in_flight = false;
        }
    }

    fn has_in_flight_busy_op(&self, op: BusyOp) -> bool {
        self.in_flight.iter().any(|(k, _)| k.busy_op() == Some(op))
    }

    fn has_other_in_flight_busy_op(&self, kind: TaskKind, generation: u64, op: BusyOp) -> bool {
        self.in_flight
            .iter()
            .any(|&(k, g)| !(k == kind && g == generation) && k.busy_op() == Some(op))
    }

    pub(super) fn active_busy_count(&self) -> usize {
        self.in_flight
            .iter()
            .filter(|(k, _)| k.busy_op().is_some())
            .count()
    }
}

impl Drop for TaskTracker {
    fn drop(&mut self) {
        self.active_dedup_keys.clear();
        self.in_flight.clear();
        self.contexts.clear();
    }
}

struct InputReaderHandle {
    stop_flag: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl InputReaderHandle {
    fn spawn(input_tx: mpsc::Sender<CrosstermEvent>) -> Result<Self, TuiError> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let flag = stop_flag.clone();
        let handle = std::thread::Builder::new()
            .name("broomie-tui-input".to_string())
            .spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    match crossterm::event::poll(Duration::from_millis(50)) {
                        Ok(true) => match crossterm::event::read() {
                            Ok(evt) => {
                                let mut pending = Some(evt);
                                while let Some(ev) = pending.take() {
                                    if flag.load(Ordering::Relaxed) {
                                        return;
                                    }
                                    match input_tx.try_send(ev) {
                                        Ok(()) => break,
                                        Err(mpsc::error::TrySendError::Full(ev)) => {
                                            pending = Some(ev);
                                            std::thread::sleep(Duration::from_millis(10));
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => return,
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::debug!(%err, "crossterm event read error");
                                break;
                            }
                        },
                        Ok(false) => {}
                        Err(err) => {
                            tracing::debug!(%err, "crossterm poll error");
                            break;
                        }
                    }
                }
            })?;
        Ok(Self {
            stop_flag,
            handle: Some(handle),
        })
    }

    fn stop_and_join(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take()
            && let Err(err) = handle.join()
        {
            tracing::debug!(?err, "tui input reader thread panicked");
        }
    }

    async fn stop_and_join_async(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            match tokio::task::spawn_blocking(move || handle.join()).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => tracing::debug!(?err, "tui input reader thread panicked"),
                Err(join_err) => {
                    tracing::debug!(%join_err, "spawn_blocking join for input reader failed");
                }
            }
        }
    }
}

impl Drop for InputReaderHandle {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

#[cfg(unix)]
async fn wait_for_sigterm(sig: &mut tokio::signal::unix::Signal) {
    let _ = sig.recv().await;
}

#[cfg(not(unix))]
async fn wait_for_sigterm(_: &mut ()) {
    std::future::pending::<()>().await;
}

fn clear_task_pending_flags(state: &mut AppState, kind: TaskKind) {
    state.clear_pending_flags_for_task(kind);
}

pub(super) fn apply_tagged_core_msg(
    msg: TaggedCoreMsg,
    tracker: &mut TaskTracker,
    state: &mut AppState,
) -> bool {
    match msg {
        TaggedCoreMsg::Event {
            kind,
            generation,
            event,
        } => {
            if !tracker.is_current(kind, generation) {
                return false;
            }
            match *event {
                CoreEvent::SentinelEventAcknowledged { .. }
                | CoreEvent::HygieneTimerUpdated { .. }
                | CoreEvent::ExternalVolumeScanned { .. }
                | CoreEvent::TouchIdStatusReady(_)
                | CoreEvent::TouchIdUpdated { .. }
                | CoreEvent::SlimCandidatesReady(_)
                | CoreEvent::SlimApplied(_) => {}
                CoreEvent::Error(msg) => {
                    let finish_op = kind
                        .busy_op()
                        .filter(|&op| !tracker.has_other_in_flight_busy_op(kind, generation, op));
                    let (cmd_module, cmd_feature) = tracker.context(kind, generation);
                    let kind_label = format!("{kind:?}");
                    state.apply_scoped_core_error(
                        Some(kind),
                        finish_op,
                        Some((cmd_module, cmd_feature, &kind_label)),
                        msg,
                    );
                }
                CoreEvent::UpdateCheckReady(mut res) => {
                    let local_ver = env!("CARGO_PKG_VERSION");
                    let reported = res.current_version.trim().trim_start_matches(['v', 'V']);
                    if reported != local_ver {
                        res.current_version = local_ver.to_string();
                        res.update_available =
                            broomie_core::is_newer_version(local_ver, &res.latest_version);
                    }
                    state.apply_event(CoreEvent::UpdateCheckReady(res));
                }
                other => state.apply_event(other),
            }
            true
        }
        TaggedCoreMsg::Done { kind, generation } => {
            let was_busy = state.is_busy;
            let was_submitting = state.elevation_modal.as_ref().is_some_and(|m| m.submitting);
            let was_visible_progress = state.has_visible_bottom_progress();
            tracker.mark_done(kind, generation);
            if tracker.is_current(kind, generation) {
                if let Some(op) = kind.busy_op()
                    && !tracker.has_in_flight_busy_op(op)
                {
                    state.finish_busy(op);
                }
                clear_task_pending_flags(state, kind);
                if kind == TaskKind::InspectCollectorBasketRisks
                    && let Some(review) = &mut state.basket_risk_review
                    && review.scanning
                {
                    review.scanning = false;
                    if review.error.is_none() {
                        review.error = Some("Basket risk inspection did not complete".to_string());
                    }
                }
                if matches!(
                    kind,
                    TaskKind::Clean
                        | TaskKind::ApplyOptimization
                        | TaskKind::TouchIdSet
                        | TaskKind::UniversalAppsSlim
                ) && let Some(modal) = &mut state.elevation_modal
                    && modal.submitting
                {
                    modal.submitting = false;
                }
            }
            if tracker.active_busy_count() == 0 && state.is_busy {
                state.clear_busy();
            }
            let is_submitting = state.elevation_modal.as_ref().is_some_and(|m| m.submitting);
            was_busy != state.is_busy
                || was_submitting != is_submitting
                || was_visible_progress != state.has_visible_bottom_progress()
        }
    }
}

pub(super) const FAST_UI_TICK: Duration = Duration::from_millis(150);
pub(super) const IDLE_UI_TICK: Duration = Duration::from_millis(750);
const DAEMON_JOBS_POLL_INTERVAL: Duration = Duration::from_secs(2);

pub(super) struct DaemonJobsPollResult {
    pub(super) status_info: Option<DaemonStatusInfo>,
    pub(super) jobs: Option<Vec<BackgroundJobInfo>>,
}

/// Returns `true` when the background daemon jobs snapshot should be polled periodically:
/// either at least one detached daemon job is currently `Running`, or the Jobs overlay tab is open.
pub(super) fn should_poll_daemon_jobs(state: &AppState) -> bool {
    state.has_running_daemon_jobs()
        || (state.show_logs_jobs_overlay && state.logs_jobs_tab == LogsJobsOverlayTab::Jobs)
}

pub(super) async fn poll_daemon_jobs_once(dc: &dyn DaemonControl) -> DaemonJobsPollResult {
    let (status_res, jobs_res) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(2), dc.daemon_status()),
        tokio::time::timeout(Duration::from_secs(2), dc.list_background_jobs()),
    );
    DaemonJobsPollResult {
        status_info: status_res.ok().and_then(Result::ok),
        jobs: jobs_res.ok().and_then(Result::ok),
    }
}

pub(super) fn apply_daemon_jobs_poll_result(
    state: &mut AppState,
    result: DaemonJobsPollResult,
) -> bool {
    let mut changed = false;
    if let Some(info) = result.status_info
        && state.daemon_status_info.as_ref() != Some(&info)
    {
        state.daemon_status_info = Some(info);
        changed = true;
    }
    if let Some(jobs) = result.jobs
        && state.apply_daemon_jobs_snapshot(jobs)
    {
        changed = true;
    }
    changed
}

fn spawn_daemon_jobs_poll_unconditional(
    backend: &Arc<dyn CoreBackend>,
    daemon_jobs_in_flight: &mut bool,
    poll_tx: &mpsc::Sender<DaemonJobsPollResult>,
) -> bool {
    if *daemon_jobs_in_flight {
        return false;
    }
    let Some(dc) = backend.daemon_control() else {
        return false;
    };
    *daemon_jobs_in_flight = true;
    let tx = poll_tx.clone();
    tokio::spawn(async move {
        let res = poll_daemon_jobs_once(dc.as_ref()).await;
        drop(tx.send(res).await);
    });
    true
}

pub(super) fn maybe_spawn_daemon_jobs_poll(
    backend: &Arc<dyn CoreBackend>,
    state: &AppState,
    daemon_jobs_in_flight: &mut bool,
    poll_tx: &mpsc::Sender<DaemonJobsPollResult>,
) -> bool {
    if !should_poll_daemon_jobs(state) {
        return false;
    }
    spawn_daemon_jobs_poll_unconditional(backend, daemon_jobs_in_flight, poll_tx)
}

pub(super) fn dispatch_core_command_in_tui(
    tracker: &mut TaskTracker,
    state: &mut AppState,
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
    core_tx: &mpsc::Sender<TaggedCoreMsg>,
) -> SpawnOutcome {
    let kind = TaskKind::from_command(&cmd);
    if let Some(key) = broomie_core::scan_dedup_key(&cmd)
        && state.has_running_daemon_job_for_key(key)
    {
        if let Some(op) = kind.busy_op()
            && !tracker.has_in_flight_busy_op(op)
        {
            state.clear_unspawned_busy_op(op);
        }
        return SpawnOutcome::AlreadyRunning;
    }
    let outcome = tracker.spawn(backend.clone(), cmd, core_tx.clone());
    if outcome == SpawnOutcome::Spawned {
        if let Some(op) = kind.busy_op() {
            state.upsert_active_task(op, kind, None, None, None);
        }
    } else if let Some(op) = kind.busy_op()
        && !tracker.has_in_flight_busy_op(op)
    {
        state.clear_unspawned_busy_op(op);
    }
    outcome
}

enum AsyncElevationProbeMsg {
    PasswordlessProbe {
        probe_gen: u64,
        active: bool,
    },
    ConfirmElevationResolved {
        modal: Box<crate::app::ElevationModal>,
        passwordless_active: bool,
    },
    PermissionsProbed(crate::app::SystemPermissionsSnapshot),
    PermissionsGranted(crate::app::SystemPermissionsSnapshot),
    SigningStabilized(Result<broomie_core::macos_signing::StabilizeSigningReport, String>),
}

enum DaemonJobsRefreshError {
    TimedOut,
    Failed(String),
}

enum AsyncUiMsg {
    CleanerMlFileRead {
        path: PathBuf,
        result: Result<String, String>,
    },
    RulePackFileRead {
        path: PathBuf,
        dry_run: bool,
        result: Result<String, String>,
    },
    MarkdownReportWritten {
        path: PathBuf,
        result: Result<(), String>,
    },
    CleanupPlanWritten {
        path: PathBuf,
        result: Result<(), String>,
    },
    CleanupPlanVerified {
        result: Result<(CleanupPlan, Result<(), String>), String>,
    },
    CleanupScriptEmitted {
        path: PathBuf,
        result: Result<Option<usize>, String>,
    },
    Winapp2FileRead {
        path: PathBuf,
        expected_sha256: Option<String>,
        dry_run: bool,
        result: Result<String, String>,
    },
    DevSweepStepsInspected(Vec<broomie_core::DevCacheSweepStepInfo>),
    DaemonJobsRefreshed {
        status: Option<DaemonStatusInfo>,
        jobs: Result<Vec<BackgroundJobInfo>, DaemonJobsRefreshError>,
    },
    DaemonJobCancelled {
        job_id: String,
        result: Result<(bool, Option<Vec<BackgroundJobInfo>>), String>,
    },
    DaemonShutdownFinished(DaemonShutdownOutcome),
    ForceUpdateBackendPrepared {
        repo: String,
        target_package: UpdatePackage,
        local_backend: Option<Arc<dyn CoreBackend>>,
    },
    DaemonBackendDetached {
        local_backend: Option<Arc<dyn CoreBackend>>,
    },
}

/// Returns the UI tick interval for [`run_tui`]: fast (`150ms`) while busy, detached daemon
/// jobs, or toast/completion animations are active, and relaxed (`750ms`) when completely idle.
pub fn tui_ui_tick_interval(state: &AppState) -> Duration {
    if state.is_busy
        || !state.active_tasks.is_empty()
        || state.has_running_daemon_jobs()
        || !state.toasts.is_empty()
        || state.active_undo_banner.is_some()
        || state.last_completed_job.is_some()
    {
        FAST_UI_TICK
    } else {
        IDLE_UI_TICK
    }
}

/// Runs the interactive 9-tab Ratatui TUI until the user exits (`q` / `Ctrl+C`).
pub async fn run_tui(
    mut backend: Arc<dyn CoreBackend>,
    initial_tab: Option<TabId>,
) -> Result<(), TuiError> {
    let mut guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(std::io::stdout()))?;
    terminal.clear()?;

    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(not(unix))]
    let mut sigterm = ();
    #[cfg(not(unix))]
    let mut sigint = ();

    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        initial_tab,
    )
    .with_runtime_info(backend.runtime_info())
    .with_read_only(backend.is_read_only());
    record_breadcrumb(BreadcrumbKind::Lifecycle, "tui.startup");

    let (core_tx, mut core_rx) = mpsc::channel::<TaggedCoreMsg>(128);
    let (input_tx, mut input_rx) = mpsc::channel::<CrosstermEvent>(128);
    let (clip_tx, mut clip_rx) = mpsc::channel::<ClipboardResult>(16);
    let (elev_probe_tx, mut elev_probe_rx) = mpsc::channel::<AsyncElevationProbeMsg>(16);
    let (daemon_poll_tx, mut daemon_poll_rx) = mpsc::channel::<DaemonJobsPollResult>(4);
    let (async_ui_tx, mut async_ui_rx) = mpsc::channel::<AsyncUiMsg>(32);
    let cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(cancel.clone());
    let clipboard_worker = PersistentClipboard::spawn(clip_tx)?;
    let mut daemon_jobs_in_flight = false;

    // Background crossterm event reader thread (stopped & joined whenever suspending for elevation)
    let mut input_reader = Some(InputReaderHandle::spawn(input_tx.clone())?);

    // Kick off initial telemetry & data fetch
    tracker.spawn(
        backend.clone(),
        CoreCommand::DetectPlatform,
        core_tx.clone(),
    );
    tracker.spawn(
        backend.clone(),
        CoreCommand::SampleResources,
        core_tx.clone(),
    );
    tracker.spawn(backend.clone(), CoreCommand::ScanAgents, core_tx.clone());
    if state.config.auto_check_updates && !state.showing_update_view() {
        state.update_silent_auto_check = true;
        tracker.spawn(
            backend.clone(),
            CoreCommand::CheckUpdate {
                repo: DEFAULT_UPDATE_REPO.to_string(),
                target_package: UpdatePackage::Cli,
                force: false,
                current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            },
            core_tx.clone(),
        );
    }
    let mut pending_effects: VecDeque<TuiEffect> = VecDeque::new();
    let mut startup_daemon_refreshed = false;
    for effect in state.effects_for_tab_entry() {
        match effect {
            TuiEffect::DispatchCore(cmd) => {
                dispatch_core_command_in_tui(&mut tracker, &mut state, &backend, cmd, &core_tx);
            }
            TuiEffect::SilentRefreshDaemonJobs => {
                if spawn_daemon_jobs_poll_unconditional(
                    &backend,
                    &mut daemon_jobs_in_flight,
                    &daemon_poll_tx,
                ) {
                    startup_daemon_refreshed = true;
                }
            }
            other => pending_effects.push_back(other),
        }
    }
    if !startup_daemon_refreshed {
        spawn_daemon_jobs_poll_unconditional(&backend, &mut daemon_jobs_in_flight, &daemon_poll_tx);
    }

    let mut resource_tick = tokio::time::interval(Duration::from_secs(2));
    resource_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut next_ui_tick = tokio::time::Instant::now() + tui_ui_tick_interval(&state);
    let mut next_daemon_poll = tokio::time::Instant::now() + DAEMON_JOBS_POLL_INTERVAL;

    let mut last_diag_id = global_diagnostics().latest_id();
    let mut running = true;
    let mut needs_redraw = true;
    while running {
        while let Some(effect) = pending_effects.pop_front() {
            match effect {
                TuiEffect::Quit => {
                    running = false;
                    break;
                }
                TuiEffect::DispatchCore(cmd) => {
                    dispatch_core_command_in_tui(&mut tracker, &mut state, &backend, cmd, &core_tx);
                }
                TuiEffect::CopyClipboard(cmd_str) => {
                    clipboard_worker.copy_async(cmd_str);
                }
                TuiEffect::ImportCleanerMlFile(path) => {
                    let tx = async_ui_tx.clone();
                    tokio::spawn(async move {
                        let read_path = path.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            std::fs::read_to_string(&read_path).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("read task panicked: {e}")));
                        drop(
                            tx.send(AsyncUiMsg::CleanerMlFileRead { path, result: res })
                                .await,
                        );
                    });
                }
                TuiEffect::InstallRulePackFile { path, dry_run } => {
                    let tx = async_ui_tx.clone();
                    tokio::spawn(async move {
                        let read_path = path.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            std::fs::read_to_string(&read_path).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("read task panicked: {e}")));
                        drop(
                            tx.send(AsyncUiMsg::RulePackFileRead {
                                path,
                                dry_run,
                                result: res,
                            })
                            .await,
                        );
                    });
                }
                TuiEffect::ExportCleanReportMarkdown(path) => {
                    let report = render_clean_report_markdown(&state);
                    let tx = async_ui_tx.clone();
                    tokio::spawn(async move {
                        let write_path = path.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            std::fs::write(&write_path, report).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("write task panicked: {e}")));
                        drop(
                            tx.send(AsyncUiMsg::MarkdownReportWritten { path, result: res })
                                .await,
                        );
                    });
                }
                TuiEffect::ExportCleanupPlanJson(path) => {
                    if let Some(plan) = state.last_cleanup_plan.clone() {
                        let tx = async_ui_tx.clone();
                        tokio::spawn(async move {
                            let write_path = path.clone();
                            let res = tokio::task::spawn_blocking(move || {
                                let json = serde_json::to_string_pretty(&plan)
                                    .map_err(|e| format!("Serialize failed: {e}"))?;
                                std::fs::write(&write_path, json)
                                    .map_err(|e| format!("Write failed: {e}"))
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("write task panicked: {e}")));
                            drop(
                                tx.send(AsyncUiMsg::CleanupPlanWritten { path, result: res })
                                    .await,
                            );
                        });
                    }
                }
                TuiEffect::VerifyCleanupPlanJson(path) => {
                    let tx = async_ui_tx.clone();
                    tokio::spawn(async move {
                        let res = tokio::task::spawn_blocking(move || {
                            let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                            let plan = serde_json::from_str::<CleanupPlan>(&raw)
                                .map_err(|e| e.to_string())?;
                            let ver = verify_cleanup_plan(&plan, None).map_err(|e| e.to_string());
                            Ok((plan, ver))
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("verify task panicked: {e}")));
                        drop(
                            tx.send(AsyncUiMsg::CleanupPlanVerified { result: res })
                                .await,
                        );
                    });
                }
                TuiEffect::EmitCleanupScript { path, items, mode } => {
                    let format = if path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("ps1"))
                    {
                        ScriptFormat::Ps1
                    } else {
                        ScriptFormat::Sh
                    };
                    let paths = state.paths.clone();
                    let profile = state.profile.clone();
                    let tx = async_ui_tx.clone();
                    tokio::spawn(async move {
                        let out_path = path.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            let (safe_items, skipped) =
                                filter_cleanup_script_items_with(&paths, &profile, items)?;
                            if safe_items.is_empty() {
                                return Ok(None);
                            }
                            let actions = clean_items_to_script_actions(&safe_items, mode);
                            emit_script(format, &format!("Cleaner ({mode:?})"), &actions)
                                .and_then(|script| {
                                    if let Some(parent) = out_path.parent()
                                        && !parent.as_os_str().is_empty()
                                    {
                                        std::fs::create_dir_all(parent)
                                            .map_err(BroomieError::Io)?;
                                    }
                                    std::fs::write(&out_path, script).map_err(BroomieError::Io)
                                })
                                .map(|()| Some(skipped))
                                .map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("script emit task panicked: {e}")));
                        drop(
                            tx.send(AsyncUiMsg::CleanupScriptEmitted { path, result: res })
                                .await,
                        );
                    });
                }
                TuiEffect::ImportWinapp2File {
                    path,
                    expected_sha256,
                    dry_run,
                } => {
                    let tx = async_ui_tx.clone();
                    tokio::spawn(async move {
                        let read_path = path.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            std::fs::read_to_string(&read_path).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("read task panicked: {e}")));
                        drop(
                            tx.send(AsyncUiMsg::Winapp2FileRead {
                                path,
                                expected_sha256,
                                dry_run,
                                result: res,
                            })
                            .await,
                        );
                    });
                }
                TuiEffect::InspectDevCacheSweepSteps { stale_days } => {
                    let tx = async_ui_tx.clone();
                    tokio::spawn(async move {
                        let steps = tokio::task::spawn_blocking(move || {
                            broomie_core::inspect_dev_cache_sweep_steps(stale_days)
                        })
                        .await
                        .unwrap_or_default();
                        drop(tx.send(AsyncUiMsg::DevSweepStepsInspected(steps)).await);
                    });
                }
                TuiEffect::RefreshDaemonJobs => {
                    if let Some(dc) = backend.daemon_control() {
                        state.start_busy(BusyOp::DaemonControl, None);
                        let tx = async_ui_tx.clone();
                        tokio::spawn(async move {
                            let (status_res, jobs_res) = tokio::join!(
                                tokio::time::timeout(Duration::from_secs(2), dc.daemon_status()),
                                tokio::time::timeout(
                                    Duration::from_secs(2),
                                    dc.list_background_jobs()
                                ),
                            );
                            let status = status_res.ok().and_then(Result::ok);
                            let jobs = match jobs_res {
                                Ok(Ok(j)) => Ok(j),
                                Ok(Err(e)) => Err(DaemonJobsRefreshError::Failed(e.to_string())),
                                Err(_) => Err(DaemonJobsRefreshError::TimedOut),
                            };
                            drop(
                                tx.send(AsyncUiMsg::DaemonJobsRefreshed { status, jobs })
                                    .await,
                            );
                        });
                    } else {
                        let msg = tr_pick(
                            state.language,
                            "Standalone backend active (no background daemon socket connected).",
                            "Đang chạy chế độ độc lập (chưa kết nối daemon nền).",
                        );
                        state.set_banner(StatusLevel::Info, msg);
                    }
                }
                TuiEffect::SilentRefreshDaemonJobs => {
                    if spawn_daemon_jobs_poll_unconditional(
                        &backend,
                        &mut daemon_jobs_in_flight,
                        &daemon_poll_tx,
                    ) {
                        next_daemon_poll = tokio::time::Instant::now() + DAEMON_JOBS_POLL_INTERVAL;
                    }
                }
                TuiEffect::PrepareAndApplyForceUpdate {
                    repo,
                    target_package,
                } => {
                    tracker.cancel_all_except_update_apply();
                    state.clear_non_update_busy();
                    let cur_backend = backend.clone();
                    let tx = async_ui_tx.clone();
                    tokio::spawn(async move {
                        let local_backend = prepare_force_update_backend_only(cur_backend).await;
                        drop(
                            tx.send(AsyncUiMsg::ForceUpdateBackendPrepared {
                                repo,
                                target_package,
                                local_backend,
                            })
                            .await,
                        );
                    });
                }
                TuiEffect::CancelDaemonJob(job_id) => {
                    if let Some(dc) = backend.daemon_control() {
                        let tx = async_ui_tx.clone();
                        tokio::spawn(async move {
                            let result = match dc.cancel_background_job(job_id.clone()).await {
                                Ok(cancelled) => {
                                    let jobs = dc.list_background_jobs().await.ok();
                                    Ok((cancelled, jobs))
                                }
                                Err(err) => Err(err.to_string()),
                            };
                            drop(
                                tx.send(AsyncUiMsg::DaemonJobCancelled { job_id, result })
                                    .await,
                            );
                        });
                    }
                }
                TuiEffect::CancelActiveTask(kind) => {
                    let cancelled = tracker.cancel_kind(kind);
                    clear_task_pending_flags(&mut state, kind);
                    state.cancel_active_task_by_kind(kind);
                    if cancelled {
                        needs_redraw = true;
                    }
                }
                TuiEffect::ShutdownDaemon { graceful } => {
                    if let Some(dc) = backend.daemon_control() {
                        let cur_backend = backend.clone();
                        let tx = async_ui_tx.clone();
                        tokio::spawn(async move {
                            if let Some(outcome) = perform_daemon_shutdown_rpc(
                                dc.as_ref(),
                                cur_backend.as_ref(),
                                graceful,
                            )
                            .await
                            {
                                drop(tx.send(AsyncUiMsg::DaemonShutdownFinished(outcome)).await);
                            }
                        });
                    }
                }
                TuiEffect::ProbeSystemPermissions { probe_user_folders } => {
                    let tx = elev_probe_tx.clone();
                    let b = Arc::clone(&backend);
                    let profile = state.profile.clone();
                    let paths = state.paths.clone();
                    let touchid = state.touchid_status.clone();
                    let lang = state.language;
                    tokio::spawn(async move {
                        if let Ok(snap) = tokio::task::spawn_blocking(move || {
                            super::permissions::probe_system_permissions(
                                &profile,
                                &paths,
                                b.has_passwordless_elevation(),
                                probe_user_folders,
                                touchid.as_ref(),
                                lang,
                            )
                        })
                        .await
                        {
                            drop(
                                tx.send(AsyncElevationProbeMsg::PermissionsProbed(snap))
                                    .await,
                            );
                        }
                    });
                }
                TuiEffect::ProbePasswordlessElevation { probe_gen } => {
                    let tx = elev_probe_tx.clone();
                    let b = Arc::clone(&backend);
                    tokio::spawn(async move {
                        let active =
                            tokio::task::spawn_blocking(move || b.has_passwordless_elevation())
                                .await
                                .unwrap_or(false);
                        drop(
                            tx.send(AsyncElevationProbeMsg::PasswordlessProbe {
                                probe_gen,
                                active,
                            })
                            .await,
                        );
                    });
                }
                TuiEffect::ResolveElevationAfterConfirm(modal) => {
                    let tx = elev_probe_tx.clone();
                    let b = Arc::clone(&backend);
                    tokio::spawn(async move {
                        let passwordless_active =
                            tokio::task::spawn_blocking(move || b.has_passwordless_elevation())
                                .await
                                .unwrap_or(false);
                        drop(
                            tx.send(AsyncElevationProbeMsg::ConfirmElevationResolved {
                                modal,
                                passwordless_active,
                            })
                            .await,
                        );
                    });
                }
                TuiEffect::GrantSystemPermission(perm_id) => {
                    let tx = elev_probe_tx.clone();
                    let b = Arc::clone(&backend);
                    let profile = state.profile.clone();
                    let paths = state.paths.clone();
                    let touchid = state.touchid_status.clone();
                    let lang = state.language;
                    tokio::spawn(async move {
                        if let Ok(snap) = tokio::task::spawn_blocking(move || {
                            super::permissions::grant_single_permission(
                                &profile,
                                &paths,
                                b.has_passwordless_elevation(),
                                perm_id,
                                touchid.as_ref(),
                                lang,
                            )
                        })
                        .await
                        {
                            drop(
                                tx.send(AsyncElevationProbeMsg::PermissionsGranted(snap))
                                    .await,
                            );
                        }
                    });
                }
                TuiEffect::StabilizeMacosSigning => {
                    let tx = elev_probe_tx.clone();
                    tokio::spawn(async move {
                        let res = tokio::task::spawn_blocking(
                            super::permissions::stabilize_macos_signing_for_tui,
                        )
                        .await
                        .unwrap_or_else(|e| Err(format!("signing join error: {e}")));
                        drop(
                            tx.send(AsyncElevationProbeMsg::SigningStabilized(res))
                                .await,
                        );
                    });
                }
                TuiEffect::RunElevated { item, plan } => {
                    // Stop & join stdin reader before entering cooked mode for sudo/elevation
                    if let Some(mut reader) = input_reader.take() {
                        reader.stop_and_join_async().await;
                    }
                    let elev_res = suspend_for_elevation_outcome_with_async_runner(
                        &mut guard,
                        &backend,
                        &item,
                        &plan,
                        run_interactive_elevated_command,
                    )
                    .await;
                    input_reader = Some(InputReaderHandle::spawn(input_tx.clone())?);
                    match elev_res {
                        Ok(res) if res.succeeded => {
                            state.prune_cleaned_item_ids(std::slice::from_ref(&item.id));
                            state.set_banner(StatusLevel::Success, res.summary_msg);
                        }
                        Ok(res) => {
                            state.set_banner(StatusLevel::Warning, res.summary_msg);
                        }
                        Err(err) => state.set_banner(StatusLevel::Error, err.to_string()),
                    }
                    terminal.clear()?;
                    needs_redraw = true;
                }
                TuiEffect::RunElevatedCore(cmd) => {
                    // Stop & join stdin reader and suspend raw mode before interactive TTY elevation
                    if let Some(mut reader) = input_reader.take() {
                        reader.stop_and_join_async().await;
                    }
                    let kind = TaskKind::from_command(&cmd);
                    let (cmd_module, cmd_feature) = cmd.feature_context();
                    if kind != TaskKind::Resources {
                        record_breadcrumb(BreadcrumbKind::Cmd, cmd_feature);
                    }
                    let child_cancel = cancel.child_token();
                    let (local_tx, mut local_rx) = mpsc::channel::<CoreEvent>(64);
                    guard.suspend()?;
                    println!("\n[broomie] Running elevated operation...\n");
                    let exec_res = tokio::select! {
                        res = backend.execute(cmd, local_tx, child_cancel.clone()) => Some(res),
                        _ = wait_for_sigterm(&mut sigterm) => {
                            child_cancel.cancel();
                            running = false;
                            None
                        }
                        _ = wait_for_sigterm(&mut sigint) => {
                            child_cancel.cancel();
                            running = false;
                            None
                        }
                    };
                    let kind_label = format!("{kind:?}");
                    while let Ok(evt) = local_rx.try_recv() {
                        match evt {
                            CoreEvent::Error(msg) => {
                                let finish_op = kind
                                    .busy_op()
                                    .filter(|&op| !tracker.has_in_flight_busy_op(op));
                                state.apply_scoped_core_error(
                                    Some(kind),
                                    finish_op,
                                    Some((cmd_module, cmd_feature, &kind_label)),
                                    msg,
                                );
                            }
                            other => state.apply_event(other),
                        }
                    }
                    if let Some(Err(err)) = exec_res {
                        let msg = err.to_string();
                        if !matches!(
                            err,
                            BroomieError::Cancelled | BroomieError::ElevationAuthFailed(_)
                        ) {
                            let enriched = format!("[{cmd_module} / {cmd_feature}] {msg}");
                            state.record_structured_core_error(
                                cmd_module,
                                cmd_feature,
                                &kind_label,
                                enriched,
                            );
                        }
                        if matches!(
                            kind,
                            TaskKind::Clean
                                | TaskKind::ApplyOptimization
                                | TaskKind::TouchIdSet
                                | TaskKind::UniversalAppsSlim
                        ) {
                            state.handle_elevation_submit_error(&msg);
                        }
                    }
                    if let Some(op) = kind.busy_op()
                        && !tracker.has_in_flight_busy_op(op)
                    {
                        state.finish_busy(op);
                    }
                    clear_task_pending_flags(&mut state, kind);
                    if matches!(
                        kind,
                        TaskKind::Clean
                            | TaskKind::ApplyOptimization
                            | TaskKind::TouchIdSet
                            | TaskKind::UniversalAppsSlim
                    ) && let Some(modal) = &mut state.elevation_modal
                        && modal.submitting
                    {
                        modal.submitting = false;
                    }
                    if running {
                        let resume_res = guard.resume();
                        input_reader = Some(InputReaderHandle::spawn(input_tx.clone())?);
                        resume_res?;
                        terminal.clear()?;
                        needs_redraw = true;
                    } else {
                        break;
                    }
                }
            }
        }
        if !running {
            break;
        }
        if needs_redraw {
            state.runtime_info = backend.runtime_info();
            terminal.draw(|frame| render_app(frame, &mut state))?;
            needs_redraw = false;
        }
        let desired_tick = tokio::time::Instant::now() + tui_ui_tick_interval(&state);
        if next_ui_tick > desired_tick {
            next_ui_tick = desired_tick;
        }
        let daemon_poll_due = !daemon_jobs_in_flight
            && should_poll_daemon_jobs(&state)
            && backend.daemon_control().is_some();

        tokio::select! {
            biased;

            _ = wait_for_sigterm(&mut sigterm) => {
                running = false;
            }
            _ = wait_for_sigterm(&mut sigint) => {
                running = false;
            }
            term_opt = input_rx.recv() => {
                let Some(term_evt) = term_opt else {
                    break;
                };
                let action = match term_evt {
                    CrosstermEvent::Key(k) => map_key_event(k, &state),
                    CrosstermEvent::Mouse(m) => map_mouse_event(m),
                    CrosstermEvent::Resize(_, _) => {
                        needs_redraw = true;
                        Action::Noop
                    }
                    _ => Action::Noop,
                };
                if action != Action::Noop {
                    needs_redraw = true;
                }
                pending_effects.extend(state.apply_action(action));
            }
            Some(probe_msg) = elev_probe_rx.recv() => {
                needs_redraw = true;
                match probe_msg {
                    AsyncElevationProbeMsg::PasswordlessProbe { probe_gen, active } => {
                        state.apply_passwordless_probe_result(probe_gen, active);
                    }
                    AsyncElevationProbeMsg::ConfirmElevationResolved {
                        modal,
                        passwordless_active,
                    } => {
                        pending_effects.extend(
                            state.apply_elevation_confirm_resolution(*modal, passwordless_active),
                        );
                    }
                    AsyncElevationProbeMsg::PermissionsProbed(snap) => {
                        state.passwordless_elevation_active = snap.entries.iter().any(|e| {
                            e.id == super::permissions::PermissionId::AdminElevation
                                && e.status == super::permissions::PermissionStatus::Granted
                        });
                        state.system_permissions = snap;
                        state.mark_dirty_and_clamp_selections();
                    }
                    AsyncElevationProbeMsg::PermissionsGranted(snap) => {
                        state.passwordless_elevation_active = snap.entries.iter().any(|e| {
                            e.id == super::permissions::PermissionId::AdminElevation
                                && e.status == super::permissions::PermissionStatus::Granted
                        });
                        if let Some(note) = &snap.last_action_note {
                            state.set_banner(StatusLevel::Info, note.clone());
                        }
                        state.system_permissions = snap;
                        state.mark_dirty_and_clamp_selections();
                    }
                    AsyncElevationProbeMsg::SigningStabilized(res) => {
                        state.signing_stabilizing = false;
                        match res {
                            Ok(report) => {
                                state.last_signing_report = Some(report);
                                state.set_banner(
                                    StatusLevel::Success,
                                    tr(state.language, "permissions.signing_stabilized_ok"),
                                );
                                pending_effects.push_back(TuiEffect::ProbeSystemPermissions {
                                    probe_user_folders: false,
                                });
                            }
                            Err(err) => {
                                state.set_banner(StatusLevel::Error, err);
                            }
                        }
                        state.mark_dirty_and_clamp_selections();
                    }
                }
            }
            core_opt = core_rx.recv() => {
                let Some(msg) = core_opt else {
                    break;
                };
                let applied_update = matches!(
                    &msg,
                    TaggedCoreMsg::Event {
                        event,
                        ..
                    } if matches!(**event, CoreEvent::UpdateApplied(_))
                );
                if apply_tagged_core_msg(msg, &mut tracker, &mut state) {
                    needs_redraw = true;
                }
                if applied_update {
                    spawn_detach_stopped_daemon_backend(backend.clone(), &async_ui_tx);
                }
                for cmd in crate::app::take_post_event_commands(&mut state) {
                    dispatch_core_command_in_tui(&mut tracker, &mut state, &backend, cmd, &core_tx);
                }
                if let Some(stale_days) = crate::app::state::take_post_event_dev_sweep_refresh(&mut state) {
                    pending_effects.push_back(TuiEffect::InspectDevCacheSweepSteps { stale_days });
                }
            }
            Some(ui_msg) = async_ui_rx.recv() => {
                needs_redraw = true;
                match ui_msg {
                    AsyncUiMsg::CleanerMlFileRead { path, result } => match result {
                        Ok(xml) => {
                            let source_label = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("cleanerml.xml")
                                .to_string();
                            state.start_busy(BusyOp::CleanerMlImport, None);
                            tracker.spawn(
                                backend.clone(),
                                CoreCommand::ImportCleanerMlXml { source_label, xml },
                                core_tx.clone(),
                            );
                        }
                        Err(err) => {
                            state.set_banner(
                                StatusLevel::Error,
                                format!("Failed to read {}: {err}", path.display()),
                            );
                        }
                    },
                    AsyncUiMsg::RulePackFileRead {
                        path,
                        dry_run,
                        result,
                    } => match result {
                        Ok(raw_toml) => {
                            let filename = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("rule_pack.toml")
                                .to_string();
                            state.start_busy(BusyOp::CommunityRuleInstall, None);
                            tracker.spawn(
                                backend.clone(),
                                CoreCommand::InstallCommunityRulePack {
                                    filename,
                                    raw_toml,
                                    dry_run,
                                },
                                core_tx.clone(),
                            );
                        }
                        Err(err) => {
                            state.set_banner(
                                StatusLevel::Error,
                                format!("Failed to read {}: {err}", path.display()),
                            );
                        }
                    },
                    AsyncUiMsg::MarkdownReportWritten { path, result } => match result {
                        Ok(()) => {
                            state.last_clean_report_path = Some(path.clone());
                            let msg = tr_pick(
                                state.language,
                                &format!("Exported clean report to {}", path.display()),
                                &format!("Đã xuất báo cáo dọn dẹp tới {}", path.display()),
                            )
                            .to_string();
                            state.set_banner(StatusLevel::Success, msg);
                        }
                        Err(err) => {
                            state.set_banner(StatusLevel::Error, format!("Export failed: {err}"));
                        }
                    },
                    AsyncUiMsg::CleanupPlanWritten { path, result } => match result {
                        Ok(()) => {
                            state.last_cleanup_plan_path = Some(path.clone());
                            let msg = format!("Saved Cleanup Plan JSON to {}", path.display());
                            state.set_banner(StatusLevel::Success, msg);
                        }
                        Err(err) => {
                            state.set_banner(StatusLevel::Error, err);
                        }
                    },
                    AsyncUiMsg::CleanupPlanVerified { result } => match result {
                        Ok((plan, ver_res)) => {
                            let (level, msg) = match ver_res {
                                Ok(()) => (
                                    StatusLevel::Success,
                                    format!(
                                        "Verified CleanupPlan ({}, {} items)",
                                        plan.plan_sha256,
                                        plan.items.len()
                                    ),
                                ),
                                Err(err) => (
                                    StatusLevel::Warning,
                                    format!("Plan verification failed: {err}"),
                                ),
                            };
                            state.last_plan_verification = Some(msg.clone());
                            state.last_cleanup_plan = Some(plan);
                            state.set_banner(level, msg);
                        }
                        Err(err) => {
                            state.set_banner(
                                StatusLevel::Error,
                                format!("Invalid plan JSON: {err}"),
                            );
                        }
                    },
                    AsyncUiMsg::CleanupScriptEmitted { path, result } => match result {
                        Ok(None) => {
                            state.set_banner(
                                StatusLevel::Warning,
                                tr(state.language, "running_apps.all_skipped_notice"),
                            );
                        }
                        Ok(Some(skipped)) => {
                            state.last_emitted_script_path = Some(path.clone());
                            let mut msg = tr_fmt(
                                state.language,
                                "cleaner.emit_script_done",
                                &[("path", &path.display().to_string())],
                            );
                            if skipped > 0 {
                                msg.push_str(&format!(" ({skipped} skipped)"));
                            }
                            state.set_banner(StatusLevel::Success, msg);
                        }
                        Err(err) => {
                            state.set_banner(StatusLevel::Error, err);
                        }
                    },
                    AsyncUiMsg::Winapp2FileRead {
                        path,
                        expected_sha256,
                        dry_run,
                        result,
                    } => match result {
                        Ok(ini_content) => {
                            let source_label = path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("Winapp2.ini")
                                .to_string();
                            state.start_busy(
                                BusyOp::Winapp2Import,
                                Some(tr(state.language, "winapp2.title").to_string()),
                            );
                            tracker.spawn(
                                backend.clone(),
                                CoreCommand::ImportWinapp2Ini {
                                    source_label,
                                    ini_content,
                                    expected_sha256,
                                    dry_run,
                                },
                                core_tx.clone(),
                            );
                        }
                        Err(err) => {
                            state.pending_winapp2_import_path = None;
                            state.set_banner(
                                StatusLevel::Error,
                                format!("Failed to read {}: {err}", path.display()),
                            );
                        }
                    },
                    AsyncUiMsg::DevSweepStepsInspected(steps) => {
                        state.dev_sweep_steps = steps;
                    }
                    AsyncUiMsg::DaemonJobsRefreshed { status, jobs } => {
                        state.finish_busy(BusyOp::DaemonControl);
                        if let Some(info) = status {
                            state.daemon_status_info = Some(info);
                        }
                        match jobs {
                            Ok(job_list) => {
                                state.apply_daemon_jobs_snapshot(job_list);
                                next_daemon_poll =
                                    tokio::time::Instant::now() + DAEMON_JOBS_POLL_INTERVAL;
                                let msg = tr_pick(
                                    state.language,
                                    &format!(
                                        "Daemon jobs refreshed ({} total)",
                                        state.daemon_background_jobs.len()
                                    ),
                                    &format!(
                                        "Đã làm mới tác vụ daemon ({} tác vụ)",
                                        state.daemon_background_jobs.len()
                                    ),
                                )
                                .to_string();
                                state.set_banner(StatusLevel::Info, msg);
                            }
                            Err(DaemonJobsRefreshError::Failed(err)) => {
                                state.set_banner(StatusLevel::Error, err);
                            }
                            Err(DaemonJobsRefreshError::TimedOut) => {
                                state.set_banner(
                                    StatusLevel::Warning,
                                    "Timed out querying daemon background jobs",
                                );
                            }
                        }
                    }
                    AsyncUiMsg::DaemonJobCancelled { job_id, result } => match result {
                        Ok((cancelled, jobs_opt)) => {
                            if let Some(jobs) = jobs_opt {
                                state.apply_daemon_jobs_snapshot(jobs);
                            }
                            next_daemon_poll =
                                tokio::time::Instant::now() + DAEMON_JOBS_POLL_INTERVAL;
                            let msg = if cancelled {
                                format!("Cancelled daemon job {job_id}")
                            } else {
                                format!("Job {job_id} already finished or missing")
                            };
                            state.set_banner(StatusLevel::Info, msg);
                        }
                        Err(err) => {
                            state.set_banner(StatusLevel::Error, err);
                        }
                    },
                    AsyncUiMsg::DaemonShutdownFinished(outcome) => {
                        apply_daemon_shutdown_outcome(&mut state, outcome);
                    }
                    AsyncUiMsg::ForceUpdateBackendPrepared {
                        repo,
                        target_package,
                        local_backend,
                    } => {
                        apply_force_update_backend_result(&mut backend, &mut state, local_backend);
                        tracker.spawn(
                            backend.clone(),
                            CoreCommand::ApplyUpdate {
                                repo,
                                target_package,
                                force: true,
                            },
                            core_tx.clone(),
                        );
                    }
                    AsyncUiMsg::DaemonBackendDetached { local_backend } => {
                        if let Some(local) = local_backend {
                            backend = local;
                            state.runtime_info = backend.runtime_info();
                        }
                        state.daemon_status_info = None;
                        state.daemon_background_jobs.clear();
                    }
                }
            }
            Some(poll_res) = daemon_poll_rx.recv() => {
                daemon_jobs_in_flight = false;
                next_daemon_poll = tokio::time::Instant::now() + DAEMON_JOBS_POLL_INTERVAL;
                if backend.daemon_control().is_some()
                    && apply_daemon_jobs_poll_result(&mut state, poll_res)
                {
                    needs_redraw = true;
                }
            }
            Some(clip_res) = clip_rx.recv() => {
                state.apply_clipboard_result(&clip_res.cmd, clip_res.result);
                needs_redraw = true;
            }
            _ = resource_tick.tick() => {
                tracker.spawn(backend.clone(), CoreCommand::SampleResources, core_tx.clone());
            }
            _ = tokio::time::sleep_until(next_daemon_poll), if daemon_poll_due => {
                maybe_spawn_daemon_jobs_poll(
                    &backend,
                    &state,
                    &mut daemon_jobs_in_flight,
                    &daemon_poll_tx,
                );
                next_daemon_poll = tokio::time::Instant::now() + DAEMON_JOBS_POLL_INTERVAL;
            }
            _ = tokio::time::sleep_until(next_ui_tick) => {
                let new_diags = global_diagnostics().entries_since(last_diag_id);
                if !new_diags.is_empty() {
                    for entry in new_diags {
                        last_diag_id = last_diag_id.max(entry.id);
                        state.push_diagnostic(entry, true);
                    }
                    needs_redraw = true;
                }
                let now = Instant::now();
                if state.prune_expired_toasts(now) {
                    needs_redraw = true;
                }
                if state.prune_expired_completed_job(now) {
                    needs_redraw = true;
                }
                if state.is_busy
                    || !state.active_tasks.is_empty()
                    || state.has_running_daemon_jobs()
                {
                    state.throbber_state.calc_next();
                    needs_redraw = true;
                }
                next_ui_tick = tokio::time::Instant::now() + tui_ui_tick_interval(&state);
            }
        }
    }

    cancel.cancel();
    drop(input_rx);
    if let Some(mut reader) = input_reader.take() {
        reader.stop_and_join_async().await;
    }
    guard.restore();
    drop(clipboard_worker);
    Ok(())
}

struct DaemonShutdownOutcome {
    accepted: bool,
    detail: Result<String, String>,
    runtime_info: broomie_core::BackendRuntimeInfo,
}

async fn perform_daemon_shutdown_rpc(
    dc: &dyn DaemonControl,
    backend: &dyn CoreBackend,
    graceful: bool,
) -> Option<DaemonShutdownOutcome> {
    let res = dc.request_shutdown(graceful, !graceful).await;
    let runtime_info = backend.runtime_info();
    Some(match res {
        Ok((accepted, detail)) => DaemonShutdownOutcome {
            accepted,
            detail: Ok(detail),
            runtime_info,
        },
        Err(err) => DaemonShutdownOutcome {
            accepted: false,
            detail: Err(err.to_string()),
            runtime_info,
        },
    })
}

fn apply_daemon_shutdown_outcome(state: &mut AppState, outcome: DaemonShutdownOutcome) {
    state.runtime_info = outcome.runtime_info;
    match outcome.detail {
        Ok(detail) => {
            if outcome.accepted {
                state.daemon_status_info = None;
                state.daemon_background_jobs.clear();
                state.set_banner(StatusLevel::Success, detail);
            } else {
                state.set_banner(StatusLevel::Warning, detail);
            }
        }
        Err(err) => {
            if !matches!(state.runtime_info.mode, BackendMode::Daemon { .. }) {
                state.daemon_status_info = None;
                state.daemon_background_jobs.clear();
            }
            state.set_banner(StatusLevel::Error, err);
        }
    }
}

#[cfg(test)]
pub(super) async fn handle_shutdown_daemon_effect(
    state: &mut AppState,
    backend: &dyn CoreBackend,
    graceful: bool,
) -> bool {
    let Some(dc) = backend.daemon_control() else {
        return false;
    };
    if let Some(outcome) = perform_daemon_shutdown_rpc(dc.as_ref(), backend, graceful).await {
        apply_daemon_shutdown_outcome(state, outcome);
        true
    } else {
        false
    }
}

fn render_clean_report_markdown(state: &AppState) -> String {
    let mut lines = vec![
        "# Broomie Clean Summary Report".to_string(),
        String::new(),
        format!("- Generated: {}", chrono::Utc::now().to_rfc3339()),
        format!("- Deletion mode: {:?}", state.cleaner_deletion_mode),
    ];
    if let Some(summary) = &state.last_clean_summary {
        lines.push(format!("- Session: `{}`", summary.session_id));
        lines.push(format!("- Freed bytes: `{}`", summary.freed_bytes));
        lines.push(format!(
            "- Outcomes: {} succeeded, {} failed, {} skipped",
            summary.succeeded_count, summary.failed_count, summary.skipped_count
        ));
        lines.push(String::new());
        lines.push("## Outcomes".to_string());
        for o in summary.outcomes.iter().take(200) {
            lines.push(format!(
                "- [{}] `{}` ({} B){}",
                o.outcome,
                o.path.display(),
                o.size_bytes,
                o.error
                    .as_deref()
                    .map(|e| format!(" — {e}"))
                    .unwrap_or_default()
            ));
        }
    } else if let Some(scan) = &state.scan_summary {
        lines.push(format!("- Pending scan items: {}", scan.items.len()));
        lines.push(format!("- Total reclaimable bytes: {}", scan.total_bytes));
    } else {
        lines.push("- No scan or clean batch recorded yet.".to_string());
    }
    lines.push(String::new());
    lines.join("\n")
}

async fn prepare_force_update_backend_only(
    backend: Arc<dyn CoreBackend>,
) -> Option<Arc<dyn CoreBackend>> {
    let dc = backend.daemon_control()?;
    let proc_backend = tokio::task::spawn_blocking(SysProcessBackend::new)
        .await
        .ok();
    let proc_signaler = proc_backend
        .as_ref()
        .map(|p| p as &dyn broomie_core::platform::ProcessSignaler);
    let proc_inspector = proc_backend
        .as_ref()
        .map(|p| p as &dyn broomie_core::platform::ProcessInspector);
    let ep_opt = dc.daemon_endpoint().or_else(|| {
        if matches!(backend.runtime_info().mode, BackendMode::Daemon { .. }) {
            resolve_daemon_endpoint(&backend.paths()).ok()
        } else {
            None
        }
    });
    let pid_opt = dc
        .daemon_pid()
        .or_else(|| match backend.runtime_info().mode {
            BackendMode::Daemon { pid, .. } => Some(pid),
            BackendMode::Standalone => None,
        });
    let prepped = if let Some(ep) = ep_opt.as_ref() {
        match force_stop_running_daemon(ep, proc_signaler, proc_inspector).await {
            Ok(DaemonUpdatePrepOutcome::NotRunning) => false,
            Ok(_) => true,
            Err(err) => {
                tracing::debug!(
                    %err,
                    "force_stop_running_daemon before self-update returned error"
                );
                false
            }
        }
    } else {
        false
    };
    if !prepped && let Err(err) = dc.request_shutdown(false, true).await {
        tracing::debug!(
            %err,
            "daemon force shutdown before self-update returned error"
        );
    }
    if let Some(pid) = pid_opt
        && let Err(err) =
            ensure_daemon_pid_stopped(ep_opt.as_ref(), pid, true, proc_signaler, proc_inspector)
                .await
    {
        tracing::debug!(
            %err,
            pid,
            "daemon pid cleanup after force shutdown returned error"
        );
    }
    let paths = backend.paths();
    let local: Arc<dyn CoreBackend> =
        tokio::task::spawn_blocking(move || RealCoreBackend::new_with_paths(paths))
            .await
            .ok()?
            .ok()
            .map(|l| Arc::new(l) as Arc<dyn CoreBackend>)?;
    Some(local)
}

fn apply_force_update_backend_result(
    backend: &mut Arc<dyn CoreBackend>,
    state: &mut AppState,
    local_backend: Option<Arc<dyn CoreBackend>>,
) {
    if let Some(local) = local_backend {
        *backend = local;
        state.runtime_info = backend.runtime_info();
    }
    state.daemon_status_info = None;
    state.daemon_background_jobs.clear();
}

#[cfg(test)]
pub(super) async fn prepare_force_update_backend(
    backend: &mut Arc<dyn CoreBackend>,
    state: &mut AppState,
) {
    if backend.daemon_control().is_none() {
        return;
    }
    let local = prepare_force_update_backend_only(backend.clone()).await;
    apply_force_update_backend_result(backend, state, local);
}

/// Validates cleanup items against active-process checks and [`SafetyGuard`] before emitting
/// an offline cleanup script, matching live cleaner safety semantics.
#[cfg(test)]
pub(crate) fn filter_cleanup_script_items(
    state: &AppState,
    items: Vec<CleanItem>,
) -> Result<(Vec<CleanItem>, usize), String> {
    filter_cleanup_script_items_with(&state.paths, &state.profile, items)
}

pub(crate) fn filter_cleanup_script_items_with(
    paths: &StandardPaths,
    profile: &PlatformProfile,
    items: Vec<CleanItem>,
) -> Result<(Vec<CleanItem>, usize), String> {
    let guard = SafetyGuard::new(paths, profile.privilege);
    let inspector = SysProcessBackend::new();
    let is_synthetic_mock_env = profile.hostname == "broomie-mock" && !paths.home.exists();

    let mut safe_items = Vec::with_capacity(items.len());
    let mut skipped = 0usize;

    for item in items {
        if item.requires_elevation.is_some() && profile.privilege == PrivilegeLevel::User {
            skipped += 1;
            continue;
        }
        if guard
            .check_active_process(&item, &inspector, false)
            .is_err()
        {
            skipped += 1;
            continue;
        }
        if is_synthetic_mock_env
            && (!item.active_pids.is_empty()
                || matches!(item.activity, Some(ProjectActivityStatus::Active { .. })))
        {
            skipped += 1;
            continue;
        }
        let needs_path_validation = matches!(
            item.method,
            CleanMethod::FileDelete
                | CleanMethod::CloudDehydrate
                | CleanMethod::SqliteVacuum
                | CleanMethod::SqliteDomainPrune { .. }
        );
        if needs_path_validation {
            match guard.validate_path(&item.path, item.allowed_root.as_deref()) {
                Ok(()) => {}
                Err(SafetyError::Io { ref source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    if !is_synthetic_mock_env {
                        skipped += 1;
                        continue;
                    }
                }
                Err(
                    err @ (SafetyError::ProtectedPath { .. } | SafetyError::SymlinkEscape { .. }),
                ) => {
                    return Err(format!("Safety violation: {err}"));
                }
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            }
            if guard.is_whitelisted_path(&item.path) {
                skipped += 1;
                continue;
            }
        }
        if matches!(item.method, CleanMethod::FileDelete)
            && !is_synthetic_mock_env
            && is_cloud_placeholder(&item.path)
        {
            skipped += 1;
            continue;
        }
        if matches!(
            item.method,
            CleanMethod::SqliteVacuum | CleanMethod::SqliteDomainPrune { .. }
        ) && guard.check_sqlite_wal_in_use(&item.path, false).is_err()
        {
            skipped += 1;
            continue;
        }
        safe_items.push(item);
    }

    Ok((safe_items, skipped))
}

fn spawn_detach_stopped_daemon_backend(
    backend: Arc<dyn CoreBackend>,
    async_ui_tx: &mpsc::Sender<AsyncUiMsg>,
) {
    let Some(dc) = backend.daemon_control() else {
        return;
    };
    let tx = async_ui_tx.clone();
    tokio::spawn(async move {
        if dc.daemon_status().await.is_ok() {
            return;
        }
        let paths = backend.paths();
        let local = tokio::task::spawn_blocking(move || RealCoreBackend::new_with_paths(paths))
            .await
            .ok()
            .and_then(Result::ok)
            .map(|l| Arc::new(l) as Arc<dyn CoreBackend>);
        drop(
            tx.send(AsyncUiMsg::DaemonBackendDetached {
                local_backend: local,
            })
            .await,
        );
    });
}
