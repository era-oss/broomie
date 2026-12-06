use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use broomie_core::cleaners::CleanItem;
use broomie_core::events::BackendMode;
use broomie_core::platform::{ElevationPlan, SysProcessBackend};
use broomie_core::{
    BroomieError, CleanupPlan, CoreBackend, CoreCommand, CoreEvent, DEFAULT_UPDATE_REPO,
    DaemonUpdatePrepOutcome, Language, RealCoreBackend, UpdatePackage, ensure_daemon_pid_stopped,
    force_stop_running_daemon, global_diagnostics, is_daemon_busy_error_message,
    resolve_daemon_endpoint, verify_cleanup_plan,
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
use crate::views;

use super::clipboard::{ClipboardResult, PersistentClipboard};
use super::state::{AppState, BusyOp, FocusPane, StatusLevel, TabId, TuiEffect};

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
    state.hygiene_body_area = Rect::default();
    state.hygiene_row_map.clear();
    state.subview_bar_areas.clear();
    state.logs_action_areas.clear();
    state.view_action_areas.clear();
    state.dashboard_action_areas.clear();
    state.disk_breadcrumb_areas.clear();

    if tier.is_rail() {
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
        TabId::Disk => views::disk::render(frame, area, state),
        TabId::Monitor => views::monitor::render(frame, area, state),
        TabId::Agents => views::agents::render(frame, area, state),
        TabId::JunkRadar => views::junk_radar::render(frame, area, state),
        TabId::Tools => views::tools::render(frame, area, state),
        TabId::Logs => views::logs::render(frame, area, state),
        TabId::Update => views::update::render(frame, area, state),
        TabId::Recovery => views::recovery::render(frame, area, state),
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
pub(super) enum TaskKind {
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
        )
    }

    fn busy_op(self) -> Option<BusyOp> {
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
            Self::InspectActiveCleanBlockers | Self::QuitBlockingProcesses => None,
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

pub(super) struct TaskTracker {
    root_cancel: CancellationToken,
    slots: HashMap<TaskKind, (u64, CancellationToken)>,
    contexts: HashMap<(TaskKind, u64), (&'static str, &'static str)>,
    in_flight: HashSet<(TaskKind, u64)>,
    resource_in_flight: bool,
}

impl TaskTracker {
    pub(super) fn new(root_cancel: CancellationToken) -> Self {
        Self {
            root_cancel,
            slots: HashMap::new(),
            contexts: HashMap::new(),
            in_flight: HashSet::new(),
            resource_in_flight: false,
        }
    }

    pub(super) fn spawn(
        &mut self,
        backend: Arc<dyn CoreBackend>,
        cmd: CoreCommand,
        tagged_tx: mpsc::Sender<TaggedCoreMsg>,
    ) {
        let kind = TaskKind::from_command(&cmd);
        if kind == TaskKind::Resources && self.resource_in_flight {
            return;
        }
        if kind.is_cancellable_scan()
            && let Some((_, prev_cancel)) = self.slots.get(&kind)
        {
            prev_cancel.cancel();
        }
        let (cmd_module, cmd_feature) = cmd.feature_context();
        let next_gen = self.slots.get(&kind).map_or(1, |(g, _)| g + 1);
        let child_cancel = self.root_cancel.child_token();
        self.slots.insert(kind, (next_gen, child_cancel.clone()));
        self.contexts
            .insert((kind, next_gen), (cmd_module, cmd_feature));
        self.in_flight.insert((kind, next_gen));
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
        self.resource_in_flight = false;
    }

    fn mark_done(&mut self, kind: TaskKind, generation: u64) {
        self.in_flight.remove(&(kind, generation));
        self.contexts.remove(&(kind, generation));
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

    pub(super) fn active_busy_count(&self) -> usize {
        self.in_flight
            .iter()
            .filter(|(k, _)| k.busy_op().is_some())
            .count()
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
    match kind {
        TaskKind::SentinelStatus | TaskKind::SentinelService => {
            state.sentinel_toggle_pending = false;
        }
        TaskKind::AutoStartStatus | TaskKind::AutoStartSet => {
            state.auto_start_toggle_pending = false;
        }
        TaskKind::RecoveryDestCheck => {
            state.recovery_pending_export = false;
        }
        TaskKind::RecoveryScan => {
            state.recovery_scan_progress = None;
        }
        TaskKind::RecoveryImage => {
            state.recovery_image_progress = None;
        }
        TaskKind::CreateDdrescueImage => {
            state.ddrescue_progress = None;
        }
        TaskKind::UpdateCheck => {
            state.update_force_after_check = false;
            state.update_silent_auto_check = false;
        }
        _ => {}
    }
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
                    if let Some(op) = kind.busy_op() {
                        state.finish_busy(op);
                    }
                    clear_task_pending_flags(state, kind);
                    if kind == TaskKind::InspectCollectorBasketRisks
                        && let Some(review) = &mut state.basket_risk_review
                    {
                        review.scanning = false;
                        review.error = Some(msg.clone());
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
                    if is_daemon_busy_error_message(&msg) {
                        state.open_force_update_confirm_from_error(&msg);
                        state.set_banner(
                            StatusLevel::Warning,
                            crate::i18n::tr(state.language, "update.daemon_busy_redirect"),
                        );
                    } else if kind == TaskKind::UpdateCheck
                        && std::mem::take(&mut state.update_silent_auto_check)
                    {
                        tracing::debug!(%msg, "silent TUI startup update check failed");
                    } else {
                        let (cmd_module, cmd_feature) = tracker.context(kind, generation);
                        let prefix = format!("[{cmd_module} / {cmd_feature}]");
                        let enriched_msg = if msg.starts_with(&prefix) {
                            msg
                        } else {
                            format!("{prefix} {msg}")
                        };
                        state.record_structured_core_error(
                            cmd_module,
                            cmd_feature,
                            &format!("{kind:?}"),
                            enriched_msg,
                        );
                    }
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
            was_busy != state.is_busy || was_submitting != is_submitting
        }
    }
}

const FAST_UI_TICK: Duration = Duration::from_millis(150);
const IDLE_UI_TICK: Duration = Duration::from_millis(750);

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
}

/// Returns the UI tick interval for [`run_tui`]: fast (`150ms`) while busy or toast
/// animations are active, and relaxed (`750ms`) when completely idle.
pub fn tui_ui_tick_interval(state: &AppState) -> Duration {
    if state.is_busy || !state.toasts.is_empty() {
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

    let (core_tx, mut core_rx) = mpsc::channel::<TaggedCoreMsg>(128);
    let (input_tx, mut input_rx) = mpsc::channel::<CrosstermEvent>(128);
    let (clip_tx, mut clip_rx) = mpsc::channel::<ClipboardResult>(16);
    let (elev_probe_tx, mut elev_probe_rx) = mpsc::channel::<AsyncElevationProbeMsg>(16);
    let cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(cancel.clone());
    let clipboard_worker = PersistentClipboard::spawn(clip_tx)?;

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
    if state.config.auto_check_updates && state.active_tab != TabId::Update {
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
    for effect in state.effects_for_tab_entry() {
        match effect {
            TuiEffect::DispatchCore(cmd) => {
                tracker.spawn(backend.clone(), cmd, core_tx.clone());
            }
            TuiEffect::SilentRefreshDaemonJobs => {
                refresh_daemon_jobs_silently(&backend, &mut state).await;
            }
            other => pending_effects.push_back(other),
        }
    }

    let mut resource_tick = tokio::time::interval(Duration::from_secs(2));
    resource_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut next_ui_tick = tokio::time::Instant::now() + tui_ui_tick_interval(&state);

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
                    tracker.spawn(backend.clone(), cmd, core_tx.clone());
                }
                TuiEffect::CopyClipboard(cmd_str) => {
                    clipboard_worker.copy_async(cmd_str);
                }
                TuiEffect::ImportCleanerMlFile(path) => match std::fs::read_to_string(&path) {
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
                TuiEffect::InstallRulePackFile { path, dry_run } => {
                    match std::fs::read_to_string(&path) {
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
                    }
                }
                TuiEffect::ExportCleanReportMarkdown(path) => {
                    let report = render_clean_report_markdown(&state);
                    match std::fs::write(&path, report) {
                        Ok(()) => {
                            state.last_clean_report_path = Some(path.clone());
                            let msg = match state.language {
                                Language::En => {
                                    format!("Exported clean report to {}", path.display())
                                }
                                Language::Vi => {
                                    format!("Đã xuất báo cáo dọn dẹp tới {}", path.display())
                                }
                            };
                            state.set_banner(StatusLevel::Success, msg);
                        }
                        Err(err) => {
                            state.set_banner(StatusLevel::Error, format!("Export failed: {err}"));
                        }
                    }
                }
                TuiEffect::ExportCleanupPlanJson(path) => {
                    if let Some(plan) = &state.last_cleanup_plan {
                        match serde_json::to_string_pretty(plan) {
                            Ok(json) => match std::fs::write(&path, json) {
                                Ok(()) => {
                                    state.last_cleanup_plan_path = Some(path.clone());
                                    let msg =
                                        format!("Saved Cleanup Plan JSON to {}", path.display());
                                    state.set_banner(StatusLevel::Success, msg);
                                }
                                Err(err) => state
                                    .set_banner(StatusLevel::Error, format!("Write failed: {err}")),
                            },
                            Err(err) => state
                                .set_banner(StatusLevel::Error, format!("Serialize failed: {err}")),
                        }
                    }
                }
                TuiEffect::VerifyCleanupPlanJson(path) => {
                    match std::fs::read_to_string(&path)
                        .map_err(|e| e.to_string())
                        .and_then(|raw| {
                            serde_json::from_str::<CleanupPlan>(&raw).map_err(|e| e.to_string())
                        }) {
                        Ok(plan) => {
                            let (level, msg) = match verify_cleanup_plan(&plan, None) {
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
                    }
                }
                TuiEffect::RefreshDaemonJobs => {
                    if let Some(dc) = backend.daemon_control() {
                        state.start_busy(BusyOp::DaemonControl, None);
                        let status_res =
                            tokio::time::timeout(Duration::from_secs(2), dc.daemon_status()).await;
                        let jobs_res =
                            tokio::time::timeout(Duration::from_secs(2), dc.list_background_jobs())
                                .await;
                        state.finish_busy(BusyOp::DaemonControl);
                        if let Ok(Ok(info)) = status_res {
                            state.daemon_status_info = Some(info);
                        }
                        match jobs_res {
                            Ok(Ok(jobs)) => {
                                state.daemon_background_jobs = jobs;
                                state.mark_dirty_and_clamp_selections();
                                let msg = match state.language {
                                    Language::En => format!(
                                        "Daemon jobs refreshed ({} total)",
                                        state.daemon_background_jobs.len()
                                    ),
                                    Language::Vi => format!(
                                        "Đã làm mới tác vụ daemon ({} tác vụ)",
                                        state.daemon_background_jobs.len()
                                    ),
                                };
                                state.set_banner(StatusLevel::Info, msg);
                            }
                            Ok(Err(err)) => {
                                state.set_banner(StatusLevel::Error, err.to_string());
                            }
                            Err(_) => {
                                state.set_banner(
                                    StatusLevel::Warning,
                                    "Timed out querying daemon background jobs",
                                );
                            }
                        }
                    } else {
                        let msg = match state.language {
                            Language::En => {
                                "Standalone backend active (no background daemon socket connected)."
                                    .to_string()
                            }
                            Language::Vi => {
                                "Đang chạy chế độ độc lập (chưa kết nối daemon nền).".to_string()
                            }
                        };
                        state.set_banner(StatusLevel::Info, msg);
                    }
                }
                TuiEffect::SilentRefreshDaemonJobs => {
                    if refresh_daemon_jobs_silently(&backend, &mut state).await {
                        needs_redraw = true;
                    }
                }
                TuiEffect::PrepareAndApplyForceUpdate {
                    repo,
                    target_package,
                } => {
                    tracker.cancel_all_except_update_apply();
                    state.clear_non_update_busy();
                    prepare_force_update_backend(&mut backend, &mut state).await;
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
                TuiEffect::CancelDaemonJob(job_id) => {
                    if let Some(dc) = backend.daemon_control() {
                        match dc.cancel_background_job(job_id.clone()).await {
                            Ok(cancelled) => {
                                if let Ok(jobs) = dc.list_background_jobs().await {
                                    state.daemon_background_jobs = jobs;
                                }
                                let msg = if cancelled {
                                    format!("Cancelled daemon job {job_id}")
                                } else {
                                    format!("Job {job_id} already finished or missing")
                                };
                                state.set_banner(StatusLevel::Info, msg);
                            }
                            Err(err) => {
                                state.set_banner(StatusLevel::Error, err.to_string());
                            }
                        }
                    }
                }
                TuiEffect::ShutdownDaemon { graceful } => {
                    if handle_shutdown_daemon_effect(&mut state, backend.as_ref(), graceful).await {
                        needs_redraw = true;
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
                    while let Ok(evt) = local_rx.try_recv() {
                        state.apply_event(evt);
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
                                &format!("{kind:?}"),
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
                    detach_stopped_daemon_backend(&mut backend, &mut state).await;
                    needs_redraw = true;
                }
                for cmd in crate::app::take_post_event_commands(&mut state) {
                    tracker.spawn(backend.clone(), cmd, core_tx.clone());
                }
            }
            Some(clip_res) = clip_rx.recv() => {
                state.apply_clipboard_result(&clip_res.cmd, clip_res.result);
                needs_redraw = true;
            }
            _ = resource_tick.tick() => {
                tracker.spawn(backend.clone(), CoreCommand::SampleResources, core_tx.clone());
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
                if state.prune_expired_toasts(Instant::now()) {
                    needs_redraw = true;
                }
                if state.is_busy {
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

pub(super) async fn handle_shutdown_daemon_effect(
    state: &mut AppState,
    backend: &dyn CoreBackend,
    graceful: bool,
) -> bool {
    let Some(dc) = backend.daemon_control() else {
        return false;
    };
    match dc.request_shutdown(graceful, !graceful).await {
        Ok((accepted, detail)) => {
            state.runtime_info = backend.runtime_info();
            if accepted {
                state.daemon_status_info = None;
                state.daemon_background_jobs.clear();
                state.set_banner(StatusLevel::Success, detail);
            } else {
                state.set_banner(StatusLevel::Warning, detail);
            }
            true
        }
        Err(err) => {
            state.runtime_info = backend.runtime_info();
            if !matches!(state.runtime_info.mode, BackendMode::Daemon { .. }) {
                state.daemon_status_info = None;
                state.daemon_background_jobs.clear();
            }
            state.set_banner(StatusLevel::Error, err.to_string());
            true
        }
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

async fn refresh_daemon_jobs_silently(
    backend: &Arc<dyn CoreBackend>,
    state: &mut AppState,
) -> bool {
    let Some(dc) = backend.daemon_control() else {
        return false;
    };
    let mut changed = false;
    if let Ok(Ok(info)) = tokio::time::timeout(Duration::from_secs(2), dc.daemon_status()).await {
        state.daemon_status_info = Some(info);
        changed = true;
    }
    if let Ok(Ok(jobs)) =
        tokio::time::timeout(Duration::from_secs(2), dc.list_background_jobs()).await
    {
        state.daemon_background_jobs = jobs;
        state.mark_dirty_and_clamp_selections();
        changed = true;
    }
    changed
}

pub(super) async fn prepare_force_update_backend(
    backend: &mut Arc<dyn CoreBackend>,
    state: &mut AppState,
) {
    let Some(dc) = backend.daemon_control() else {
        return;
    };
    let proc_backend = SysProcessBackend::new();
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
        match force_stop_running_daemon(ep, Some(&proc_backend), Some(&proc_backend)).await {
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
        && let Err(err) = ensure_daemon_pid_stopped(
            ep_opt.as_ref(),
            pid,
            true,
            Some(&proc_backend),
            Some(&proc_backend),
        )
        .await
    {
        tracing::debug!(
            %err,
            pid,
            "daemon pid cleanup after force shutdown returned error"
        );
    }
    if let Ok(local) = RealCoreBackend::new_with_paths(backend.paths()) {
        *backend = Arc::new(local);
        state.runtime_info = backend.runtime_info();
    }
    state.daemon_status_info = None;
    state.daemon_background_jobs.clear();
}

async fn detach_stopped_daemon_backend(backend: &mut Arc<dyn CoreBackend>, state: &mut AppState) {
    let Some(dc) = backend.daemon_control() else {
        return;
    };
    if dc.daemon_status().await.is_ok() {
        return;
    }
    if let Ok(local) = RealCoreBackend::new_with_paths(backend.paths()) {
        *backend = Arc::new(local);
        state.runtime_info = backend.runtime_info();
    }
    state.daemon_status_info = None;
    state.daemon_background_jobs.clear();
}
