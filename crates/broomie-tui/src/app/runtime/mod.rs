use std::collections::VecDeque;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use broomie_core::cleaners::CleanItem;
use broomie_core::platform::ElevationPlan;
use broomie_core::{
    BackgroundJobInfo, BreadcrumbKind, BroomieError, CleanupPlan, CoreBackend, CoreCommand,
    CoreEvent, DEFAULT_UPDATE_REPO, DaemonStatusInfo, Language, ScriptFormat, UpdatePackage,
    clean_items_to_script_actions, emit_script, global_diagnostics, record_breadcrumb,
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
use tokio_util::sync::CancellationToken;

use crate::action::{Action, map_key_event, map_mouse_event};
use crate::components::widgets::{LayoutTier, format_mode_label};
use crate::components::{mini_hud, modals, toasts};
use crate::error::TuiError;
use crate::i18n::{format_number, tr, tr_args, tr_fmt, tr_plural_fmt};
use crate::views;

use crate::app::clipboard::{ClipboardResult, PersistentClipboard};
use crate::app::state::{AppState, BusyOp, FocusPane, StatusLevel, TabId, TuiEffect};

mod effects;
mod task_tracker;

use effects::{
    DAEMON_JOBS_POLL_INTERVAL, DaemonShutdownOutcome, apply_daemon_shutdown_outcome,
    apply_force_update_backend_result, clear_task_pending_flags, perform_daemon_shutdown_rpc,
    prepare_force_update_backend_only, prepare_normal_update_backend_only,
    render_clean_report_markdown, spawn_daemon_jobs_poll_unconditional,
    spawn_detach_stopped_daemon_backend,
};
pub(in crate::app) use effects::{
    DaemonJobsPollResult, FAST_UI_TICK, IDLE_UI_TICK, apply_daemon_jobs_poll_result,
    apply_tagged_core_msg, dispatch_core_command_in_tui, filter_cleanup_script_items_with_lang,
    maybe_spawn_daemon_jobs_poll, should_poll_daemon_jobs,
};
#[cfg(test)]
pub(in crate::app) use effects::{
    filter_cleanup_script_items, handle_shutdown_daemon_effect, prepare_force_update_backend,
};
#[cfg(test)]
pub(in crate::app) use task_tracker::SpawnOutcome;
pub use task_tracker::TaskKind;
pub(in crate::app) use task_tracker::{TaggedCoreMsg, TaskTracker};

static PANIC_HOOK_ONCE: Once = Once::new();
pub(in crate::app) static GUARD_PANIC_ACTIVE: AtomicBool = AtomicBool::new(false);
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
    state.brand_area = Rect::default();
    state.logs_rail_area = Rect::default();
    state.recovery_unlock_power_area = Rect::default();
    state.list_body_area = Rect::default();
    state.inspector_area = Rect::default();
    state.modal_popup_area = Rect::default();
    state.modal_list_area = Rect::default();
    state.modal_action_areas.clear();
    state.hygiene_body_area = Rect::default();
    state.network_anomaly_body_area = Rect::default();
    state.sleep_body_area = Rect::default();
    state.locks_body_area = Rect::default();
    state.flight_firewall_body_area = Rect::default();
    state.hygiene_row_map.clear();
    state.subview_bar_areas.clear();
    state.radar_subview_bar_areas.clear();
    state.logs_jobs_tab_areas.clear();
    state.logs_action_areas.clear();
    state.view_action_areas.clear();
    state.dashboard_action_areas.clear();
    state.first_run_banner_area = Rect::default();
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
        TabId::Disk => views::disk::render(frame, area, state),
        TabId::Schedules => views::schedules::render(frame, area, state),
        TabId::Apps | TabId::Optimize => views::tools::render(frame, area, state),
        TabId::Recovery => views::recovery::render(frame, area, state),
        TabId::Monitor => views::monitor::render(frame, area, state),
        TabId::Agents => views::agents::render(frame, area, state),
        TabId::JunkRadar => views::junk_radar::render(frame, area, state),
        TabId::Settings => views::tools::render_settings_tab(frame, area, state),
        TabId::Update => views::update::render(frame, area, state),
        TabId::About => views::about::render(frame, area, state),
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

pub(in crate::app) fn claim_panic_restore_for_thread(
    panicking_thread: std::thread::ThreadId,
) -> bool {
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
    lang: Language,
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
            tr_fmt(
                lang,
                "tui_m.elevated_cmd_succeeded",
                &[("cmd", &plan.display_command())],
            ),
        ),
        Ok(false) => {
            let msg = tr_fmt(
                lang,
                "tui_m.elevated_cmd_nonzero",
                &[("cmd", &plan.display_command())],
            );
            (false, "Failed".to_string(), Some(msg.clone()), msg)
        }
        Err(err) => {
            let msg = tr_fmt(lang, "tui_m.elevated_cmd_launch_failed", &[("err", &err)]);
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

async fn run_interactive_elevated_command(
    plan: ElevationPlan,
    lang: Language,
) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || {
        println!(
            "{}",
            tr_fmt(
                lang,
                "tui_m.running_elevated_cmd",
                &[("cmd", &plan.display_command())],
            )
        );
        std::process::Command::new(&plan.command)
            .args(&plan.args)
            .status()
            .map(|st| st.success())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| {
        tr_fmt(
            lang,
            "tui_m.elevated_task_failed",
            &[("err", &e.to_string())],
        )
    })?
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
    suspend_for_elevation_outcome_with_async_runner(
        guard,
        backend,
        item,
        plan,
        |p| async move { runner(&p) },
        Language::En,
    )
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
        |p| run_interactive_elevated_command(p, Language::En),
        Language::En,
    )
    .await
    .map(|r| r.summary_msg)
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

pub(in crate::app::runtime) enum DaemonJobsRefreshError {
    TimedOut,
    Failed(String),
}

pub(in crate::app::runtime) enum AsyncUiMsg {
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
    NormalUpdateBackendPrepared {
        repo: String,
        target_package: UpdatePackage,
        local_backend: Option<Arc<dyn CoreBackend>>,
    },
    DaemonBackendDetached {
        local_backend: Option<Arc<dyn CoreBackend>>,
    },
}

/// Returns a bitmask of currently open modal/overlay states so input coalescing stops across
/// modal transitions without swallowing keystrokes intended for the newly opened modal.
fn modal_presence_mask(state: &AppState) -> u8 {
    u8::from(state.confirm_modal.is_some())
        | (u8::from(state.running_apps_modal.is_some()) << 1)
        | (u8::from(state.prompt_modal.is_some()) << 2)
        | (u8::from(state.elevation_modal.is_some()) << 3)
        | (u8::from(state.show_help) << 4)
        | (u8::from(state.show_logs_jobs_overlay) << 5)
        | (u8::from(state.command_palette.is_some()) << 6)
        | (u8::from(state.search_active) << 7)
}

/// Returns the UI tick interval for [`run_tui`]: fast (`250ms`) while busy, detached daemon
/// jobs, or Docker confirm countdowns are active (unless `reduced_motion` suppresses spinner
/// ticks), and relaxed (`750ms`) when idle or showing only static toasts/notices.
pub fn tui_ui_tick_interval(state: &AppState) -> Duration {
    if state.docker_volume_confirm_active() {
        return FAST_UI_TICK;
    }
    if state.effective_reduced_motion() {
        return IDLE_UI_TICK;
    }
    if state.is_busy || !state.active_tasks.is_empty() || state.has_running_daemon_jobs() {
        FAST_UI_TICK
    } else {
        IDLE_UI_TICK
    }
}

/// Returns `true` when new diagnostic entries exist beyond `last_diag_id`, avoiding an
/// unconditional lock + `Vec` allocation on idle ticks.
pub(crate) fn has_new_diagnostics(
    store: &broomie_core::DiagnosticLogStore,
    last_diag_id: u64,
) -> bool {
    store.latest_id() > last_diag_id
}

const MIN_TUI_NETWORK_POLL_INTERVAL: Duration = Duration::from_secs(2);

pub(crate) fn should_poll_resource_tick(state: &AppState) -> bool {
    match state.active_tab {
        TabId::Monitor => !state.monitor_paused,
        TabId::Dashboard => true,
        _ => false,
    }
}

pub(crate) fn should_poll_tui_process_network(
    last_poll: Option<tokio::time::Instant>,
    cadence: Duration,
    now: tokio::time::Instant,
) -> bool {
    let min_interval = cadence.max(MIN_TUI_NETWORK_POLL_INTERVAL);
    last_poll.is_none_or(|prev| now.duration_since(prev) >= min_interval)
}

/// Runs the interactive 9-tab Ratatui TUI until the user exits (`q` / `Ctrl+C`).
pub async fn run_tui(
    backend: Arc<dyn CoreBackend>,
    initial_tab: Option<TabId>,
) -> Result<(), TuiError> {
    run_tui_with_language(backend, initial_tab, None).await
}

/// Runs the interactive Ratatui TUI with an optional initial language override (`--lang` / env).
pub async fn run_tui_with_language(
    mut backend: Arc<dyn CoreBackend>,
    initial_tab: Option<TabId>,
    lang_override: Option<broomie_core::Language>,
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

    let mut cfg = backend.config();
    if let Some(lang) = lang_override {
        cfg.lang = lang;
    }
    let mut state = AppState::new(backend.profile(), cfg, backend.paths(), initial_tab)
        .with_runtime_info(backend.runtime_info())
        .with_read_only(backend.is_read_only());
    apply_tui_post_update_boot_outcome(&mut state, &backend.paths());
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

    let mut next_resource_tick = tokio::time::Instant::now() + state.monitor_cadence.duration();
    let mut last_resource_cadence = state.monitor_cadence;
    let mut last_active_tab = state.active_tab;
    let mut last_network_poll: Option<tokio::time::Instant> = None;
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
                    let lang = state.language;
                    tokio::spawn(async move {
                        let read_path = path.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            std::fs::read_to_string(&read_path).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| {
                            Err(tr_fmt(
                                lang,
                                "tui_m.task_panicked_read",
                                &[("err", &e.to_string())],
                            ))
                        });
                        drop(
                            tx.send(AsyncUiMsg::CleanerMlFileRead { path, result: res })
                                .await,
                        );
                    });
                }
                TuiEffect::InstallRulePackFile { path, dry_run } => {
                    let tx = async_ui_tx.clone();
                    let lang = state.language;
                    tokio::spawn(async move {
                        let read_path = path.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            std::fs::read_to_string(&read_path).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| {
                            Err(tr_fmt(
                                lang,
                                "tui_m.task_panicked_read",
                                &[("err", &e.to_string())],
                            ))
                        });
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
                    let lang = state.language;
                    tokio::spawn(async move {
                        let write_path = path.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            if let Some(parent) = write_path.parent()
                                && !parent.as_os_str().is_empty()
                            {
                                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                            }
                            std::fs::write(&write_path, report).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| {
                            Err(tr_fmt(
                                lang,
                                "tui_m.task_panicked_write",
                                &[("err", &e.to_string())],
                            ))
                        });
                        drop(
                            tx.send(AsyncUiMsg::MarkdownReportWritten { path, result: res })
                                .await,
                        );
                    });
                }
                TuiEffect::ExportCleanupPlanJson(path) => {
                    if let Some(plan) = state.last_cleanup_plan.clone() {
                        let tx = async_ui_tx.clone();
                        let lang = state.language;
                        tokio::spawn(async move {
                            let write_path = path.clone();
                            let res = tokio::task::spawn_blocking(move || {
                                if let Some(parent) = write_path.parent()
                                    && !parent.as_os_str().is_empty()
                                {
                                    std::fs::create_dir_all(parent).map_err(|e| {
                                        tr_fmt(
                                            lang,
                                            "tui_m.write_failed",
                                            &[("err", &e.to_string())],
                                        )
                                    })?;
                                }
                                let json = serde_json::to_string_pretty(&plan).map_err(|e| {
                                    tr_fmt(
                                        lang,
                                        "tui_m.serialize_failed",
                                        &[("err", &e.to_string())],
                                    )
                                })?;
                                std::fs::write(&write_path, json).map_err(|e| {
                                    tr_fmt(lang, "tui_m.write_failed", &[("err", &e.to_string())])
                                })
                            })
                            .await
                            .unwrap_or_else(|e| {
                                Err(tr_fmt(
                                    lang,
                                    "tui_m.task_panicked_write",
                                    &[("err", &e.to_string())],
                                ))
                            });
                            drop(
                                tx.send(AsyncUiMsg::CleanupPlanWritten { path, result: res })
                                    .await,
                            );
                        });
                    }
                }
                TuiEffect::VerifyCleanupPlanJson(path) => {
                    let tx = async_ui_tx.clone();
                    let lang = state.language;
                    tokio::spawn(async move {
                        let res = tokio::task::spawn_blocking(move || {
                            let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                            let plan = serde_json::from_str::<CleanupPlan>(&raw)
                                .map_err(|e| e.to_string())?;
                            let ver = verify_cleanup_plan(&plan, None).map_err(|e| e.to_string());
                            Ok((plan, ver))
                        })
                        .await
                        .unwrap_or_else(|e| {
                            Err(tr_fmt(
                                lang,
                                "tui_m.task_panicked_verify",
                                &[("err", &e.to_string())],
                            ))
                        });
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
                    let lang = state.language;
                    tokio::spawn(async move {
                        let out_path = path.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            let (safe_items, skipped) = filter_cleanup_script_items_with_lang(
                                &paths, &profile, items, lang,
                            )?;
                            if safe_items.is_empty() {
                                return Ok(None);
                            }
                            let actions = clean_items_to_script_actions(&safe_items, mode);
                            let script_header = tr_fmt(
                                lang,
                                "tui_m.emit_script_header",
                                &[("mode", format_mode_label(mode, lang))],
                            );
                            emit_script(format, &script_header, &actions)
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
                        .unwrap_or_else(|e| {
                            Err(tr_fmt(
                                lang,
                                "tui_m.task_panicked_script",
                                &[("err", &e.to_string())],
                            ))
                        });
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
                    let lang = state.language;
                    tokio::spawn(async move {
                        let read_path = path.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            std::fs::read_to_string(&read_path).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| {
                            Err(tr_fmt(
                                lang,
                                "tui_m.task_panicked_read",
                                &[("err", &e.to_string())],
                            ))
                        });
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
                        let msg = tr(
                            state.language,
                            "tui.runtime.standalone_backend_active_no_backgro",
                        );
                        state.set_banner(StatusLevel::Info, msg);
                    }
                }
                TuiEffect::SilentRefreshDaemonJobs => {
                    if state.last_update_apply.is_none()
                        && spawn_daemon_jobs_poll_unconditional(
                            &backend,
                            &mut daemon_jobs_in_flight,
                            &daemon_poll_tx,
                        )
                    {
                        next_daemon_poll = tokio::time::Instant::now() + DAEMON_JOBS_POLL_INTERVAL;
                    }
                }
                TuiEffect::PrepareAndApplyForceUpdate {
                    repo,
                    target_package,
                } => {
                    for kind in tracker.cancel_all_except_update_apply() {
                        state.clear_pending_flags_for_task(kind);
                    }
                    state.clear_non_update_busy();
                    state.clear_pending_passwordless_fallback();
                    state.clear_pending_elevation_auth();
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
                TuiEffect::PrepareAndApplyNormalUpdate {
                    repo,
                    target_package,
                } => {
                    let cur_backend = backend.clone();
                    let tx = async_ui_tx.clone();
                    tokio::spawn(async move {
                        let local_backend = prepare_normal_update_backend_only(cur_backend).await;
                        drop(
                            tx.send(AsyncUiMsg::NormalUpdateBackendPrepared {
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
                    let touchid = state
                        .touchid_status
                        .as_ref()
                        .map(crate::app::permissions::touchid_probe_from_status);
                    let lang = state.language;
                    tokio::spawn(async move {
                        if let Ok(snap) = tokio::task::spawn_blocking(move || {
                            crate::app::permissions::probe_system_permissions(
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
                    let touchid = state
                        .touchid_status
                        .as_ref()
                        .map(crate::app::permissions::touchid_probe_from_status);
                    let lang = state.language;
                    tokio::spawn(async move {
                        if let Ok(snap) = tokio::task::spawn_blocking(move || {
                            crate::app::permissions::grant_single_permission(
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
                    let lang = state.language;
                    tokio::spawn(async move {
                        let res = tokio::task::spawn_blocking(move || {
                            crate::app::permissions::stabilize_macos_signing_for_tui_lang(lang)
                        })
                        .await
                        .unwrap_or_else(|e| {
                            Err(tr_fmt(
                                lang,
                                "tui_m.signing_join_error",
                                &[("err", &e.to_string())],
                            ))
                        });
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
                    let lang = state.language;
                    let elev_res = suspend_for_elevation_outcome_with_async_runner(
                        &mut guard,
                        &backend,
                        &item,
                        &plan,
                        move |p| run_interactive_elevated_command(p, lang),
                        lang,
                    )
                    .await;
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
                    if guard.is_active() {
                        input_reader = Some(InputReaderHandle::spawn(input_tx.clone())?);
                        terminal.clear()?;
                        needs_redraw = true;
                    }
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
                    println!("{}", tr(state.language, "tui_m.running_elevated_op"));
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
            terminal.draw(|frame| render_app(frame, &mut state))?;
            needs_redraw = false;
        }
        let desired_tick = tokio::time::Instant::now() + tui_ui_tick_interval(&state);
        if next_ui_tick > desired_tick {
            next_ui_tick = desired_tick;
        }
        if last_resource_cadence != state.monitor_cadence {
            last_resource_cadence = state.monitor_cadence;
            let desired_res = tokio::time::Instant::now() + state.monitor_cadence.duration();
            if next_resource_tick > desired_res {
                next_resource_tick = desired_res;
            }
        }
        if last_active_tab != state.active_tab {
            last_active_tab = state.active_tab;
            if state.active_tab == TabId::Monitor {
                let desired_res = tokio::time::Instant::now() + state.monitor_cadence.duration();
                if next_resource_tick > desired_res {
                    next_resource_tick = desired_res;
                }
            }
        }
        let resource_tick_due = should_poll_resource_tick(&state);
        let daemon_poll_due = !daemon_jobs_in_flight
            && state.last_update_apply.is_none()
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
                let Some(first_evt) = term_opt else {
                    break;
                };
                let mut next_evt = Some(first_evt);
                let mut coalesced = 0usize;
                while let Some(term_evt) = next_evt {
                    let prev_modals = modal_presence_mask(&state);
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
                    let effects = state.apply_action(action);
                    let stop_coalesce = effects.iter().any(|e| {
                        matches!(
                            e,
                            TuiEffect::Quit
                                | TuiEffect::RunElevated { .. }
                                | TuiEffect::RunElevatedCore(_)
                                | TuiEffect::PrepareAndApplyForceUpdate { .. }
                                | TuiEffect::PrepareAndApplyNormalUpdate { .. }
                        )
                    }) || modal_presence_mask(&state) != prev_modals;
                    pending_effects.extend(effects);
                    coalesced += 1;
                    if stop_coalesce || coalesced >= 64 {
                        break;
                    }
                    next_evt = input_rx.try_recv().ok();
                }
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
                        state.apply_system_permissions_snapshot(snap, false);
                    }
                    AsyncElevationProbeMsg::PermissionsGranted(snap) => {
                        state.apply_system_permissions_snapshot(snap, true);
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
                if state.pending_restart_after_update.is_some() {
                    break;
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
                                tr_fmt(
                                    state.language,
                                    "tui_m.failed_to_read_file",
                                    &[("path", &path.display().to_string()), ("err", &err)],
                                ),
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
                                tr_fmt(
                                    state.language,
                                    "tui_m.failed_to_read_file",
                                    &[("path", &path.display().to_string()), ("err", &err)],
                                ),
                            );
                        }
                    },
                    AsyncUiMsg::MarkdownReportWritten { path, result } => match result {
                        Ok(()) => {
                            state.last_clean_report_path = Some(path.clone());
                            let msg = tr_args(
                                state.language,
                                "tui.runtime.exported_clean_report_to",
                                &[&path.display().to_string()],
                            );
                            state.set_banner(StatusLevel::Success, msg);
                        }
                        Err(err) => {
                            state.set_banner(
                                StatusLevel::Error,
                                tr_fmt(state.language, "tui_m.export_failed", &[("err", &err)]),
                            );
                        }
                    },
                    AsyncUiMsg::CleanupPlanWritten { path, result } => match result {
                        Ok(()) => {
                            state.last_cleanup_plan_path = Some(path.clone());
                            let msg = tr_fmt(
                                state.language,
                                "tui_m.saved_cleanup_plan_json",
                                &[("path", &path.display().to_string())],
                            );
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
                                    tr_plural_fmt(
                                        state.language,
                                        "tui_p.verified_cleanup_plan",
                                        plan.items.len(),
                                        &[("sha", &plan.plan_sha256)],
                                    ),
                                ),
                                Err(err) => (
                                    StatusLevel::Warning,
                                    tr_fmt(
                                        state.language,
                                        "tui_m.plan_verification_failed",
                                        &[("err", &err)],
                                    ),
                                ),
                            };
                            state.last_plan_verification = Some(msg.clone());
                            state.last_cleanup_plan = Some(plan);
                            state.set_banner(level, msg);
                        }
                        Err(err) => {
                            state.set_banner(
                                StatusLevel::Error,
                                tr_fmt(state.language, "tui_m.invalid_plan_json", &[("err", &err)]),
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
                                msg.push_str(&tr_fmt(
                                    state.language,
                                    "tui_m.skipped_suffix",
                                    &[("count", &format_number(state.language, skipped))],
                                ));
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
                                    trim_installed: state.config.winapp2_trim_installed,
                                },
                                core_tx.clone(),
                            );
                        }
                        Err(err) => {
                            state.pending_winapp2_import_path = None;
                            state.set_banner(
                                StatusLevel::Error,
                                tr_fmt(
                                    state.language,
                                    "tui_m.failed_to_read_file",
                                    &[("path", &path.display().to_string()), ("err", &err)],
                                ),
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
                                let msg = tr_args(
                                    state.language,
                                    "tui.runtime.daemon_jobs_refreshed_total",
                                    &[&format_number(
                                        state.language,
                                        state.daemon_background_jobs.len(),
                                    )],
                                );
                                state.set_banner(StatusLevel::Info, msg);
                            }
                            Err(DaemonJobsRefreshError::Failed(err)) => {
                                state.set_banner(StatusLevel::Error, err);
                            }
                            Err(DaemonJobsRefreshError::TimedOut) => {
                                state.set_banner(
                                    StatusLevel::Warning,
                                    tr(state.language, "tui_m.timed_out_daemon_jobs"),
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
                                tr_fmt(
                                    state.language,
                                    "tui_m.cancelled_daemon_job",
                                    &[("id", &job_id)],
                                )
                            } else {
                                tr_fmt(
                                    state.language,
                                    "tui_m.daemon_job_already_finished",
                                    &[("id", &job_id)],
                                )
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
                    AsyncUiMsg::NormalUpdateBackendPrepared {
                        repo,
                        target_package,
                        local_backend,
                    } => {
                        let exec_backend = local_backend.unwrap_or_else(|| backend.clone());
                        tracker.spawn(
                            exec_backend,
                            CoreCommand::ApplyUpdate {
                                repo,
                                target_package,
                                force: false,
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
                    && state.last_update_apply.is_none()
                    && apply_daemon_jobs_poll_result(&mut state, poll_res)
                {
                    needs_redraw = true;
                }
            }
            Some(clip_res) = clip_rx.recv() => {
                state.apply_clipboard_result(&clip_res.cmd, clip_res.result);
                needs_redraw = true;
            }
            _ = tokio::time::sleep_until(next_resource_tick), if resource_tick_due => {
                let cadence_dur = if state.active_tab == TabId::Monitor {
                    state.monitor_cadence.duration()
                } else {
                    Duration::from_secs(5)
                };
                let now = tokio::time::Instant::now();
                next_resource_tick = now + cadence_dur;
                if state.active_tab == TabId::Monitor {
                    if !state.monitor_paused {
                        tracker.spawn(backend.clone(), CoreCommand::SampleResources, core_tx.clone());
                        if state.monitor_subview == crate::app::MonitorSubView::Network
                            && should_poll_tui_process_network(last_network_poll, cadence_dur, now)
                        {
                            last_network_poll = Some(now);
                            tracker.spawn(
                                backend.clone(),
                                CoreCommand::SampleProcessNetwork { top: 10 },
                                core_tx.clone(),
                            );
                        }
                        if state.monitor_subview == crate::app::MonitorSubView::Processes
                            && state.process_inspector_open
                            && let Some(pid) = state.selected_process_pid
                        {
                            tracker.spawn(
                                backend.clone(),
                                CoreCommand::InspectProcessDetail { pid },
                                core_tx.clone(),
                            );
                        }
                    }
                } else if state.active_tab == TabId::Dashboard {
                    tracker.spawn(
                        backend.clone(),
                        CoreCommand::SampleResourcesLite,
                        core_tx.clone(),
                    );
                }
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
                let diag_store = global_diagnostics();
                if has_new_diagnostics(diag_store, last_diag_id) {
                    let new_diags = diag_store.entries_since(last_diag_id);
                    if !new_diags.is_empty() {
                        for entry in new_diags {
                            last_diag_id = last_diag_id.max(entry.id);
                            state.push_diagnostic(entry, true);
                        }
                        needs_redraw = true;
                    }
                }
                let now = Instant::now();
                if state.prune_expired_toasts(now) {
                    needs_redraw = true;
                }
                if state.prune_expired_completed_job(now) {
                    needs_redraw = true;
                }
                if !state.effective_reduced_motion()
                    && (state.is_busy
                        || !state.active_tasks.is_empty()
                        || state.has_running_daemon_jobs())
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
    drop(
        tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(broomie_core::flush_pending_staging_drains),
        )
        .await,
    );
    if let Some(applied) = state.pending_restart_after_update.take() {
        execute_tui_post_quit_restart(&backend, &applied).await?;
    }
    Ok(())
}

/// Checks `update_handoff.json` on TUI startup and displays a post-update confirmation toast or
/// rollback alert banner.
pub(crate) fn apply_tui_post_update_boot_outcome(
    state: &mut AppState,
    paths: &broomie_core::platform::StandardPaths,
) {
    use broomie_core::update_handoff::{
        HandoffState, confirm_post_update_boot, handoff_manifest_path, read_handoff_manifest,
    };

    let mpath = handoff_manifest_path(&paths.state_dir);
    let Ok(Some(manifest)) = read_handoff_manifest(&mpath) else {
        return;
    };
    let current_ver = env!("CARGO_PKG_VERSION").trim_start_matches(['v', 'V']);
    match manifest.state {
        HandoffState::AppliedUnverified => {
            if confirm_post_update_boot(&paths.state_dir).is_ok() {
                let ver = manifest.target_version.clone();
                state.set_banner(
                    StatusLevel::Success,
                    tr_fmt(
                        state.language,
                        "tui_m.update.updated_toast",
                        &[("ver", &ver)],
                    ),
                );
            }
        }
        HandoffState::PendingSwap
            if manifest.already_swapped
                && manifest.target_version.trim_start_matches(['v', 'V']) == current_ver =>
        {
            if let Err(err) = std::fs::remove_file(&mpath) {
                tracing::debug!(%err, "failed removing consumed TUI handoff manifest");
            }
            let ver = manifest.target_version.clone();
            state.set_banner(
                StatusLevel::Success,
                tr_fmt(
                    state.language,
                    "tui_m.update.updated_toast",
                    &[("ver", &ver)],
                ),
            );
        }
        HandoffState::RolledBack => {
            let ack_path = paths.state_dir.join("tui_update_rollback_ack.txt");
            let stamp = manifest.updated_at_ms.to_string();
            let already_acked = std::fs::read_to_string(&ack_path)
                .map(|raw| raw.trim() == stamp)
                .unwrap_or(false);
            if !already_acked {
                drop(std::fs::create_dir_all(&paths.state_dir));
                drop(std::fs::write(&ack_path, stamp));
                let reason = manifest
                    .failure_reason
                    .clone()
                    .unwrap_or_else(|| "post-launch health check failed".to_string());
                state.set_banner(
                    StatusLevel::Warning,
                    tr_fmt(
                        state.language,
                        "tui_m.update.rollback_banner",
                        &[("ver", &manifest.target_version), ("reason", &reason)],
                    ),
                );
            }
        }
        HandoffState::PendingSwap | HandoffState::Confirmed => {}
    }
}

async fn execute_tui_post_quit_restart(
    backend: &Arc<dyn CoreBackend>,
    applied: &broomie_core::UpdateApplyResult,
) -> Result<(), TuiError> {
    use broomie_core::update_handoff::{
        StageUpdateRequest, handoff_manifest_path, spawn_staged_update_trampoline,
        stage_and_verify_update,
    };

    let paths = backend.paths();
    if let Some(ctrl) = backend.daemon_control() {
        drop(tokio::time::timeout(Duration::from_secs(3), ctrl.request_shutdown(true, true)).await);
    } else if let Ok(ep) = broomie_core::resolve_daemon_endpoint(&paths) {
        let sys = broomie_core::platform::SysProcessBackend::new();
        drop(
            tokio::time::timeout(
                Duration::from_secs(3),
                broomie_core::force_stop_running_daemon(&ep, Some(&sys), Some(&sys)),
            )
            .await,
        );
    }

    let current_exe = std::env::current_exe().ok();
    let trampoline_bin = [Some(applied.binary_path.clone()), current_exe]
        .into_iter()
        .flatten()
        .find(|p| p.is_file() && !p.is_symlink())
        .unwrap_or_else(|| applied.binary_path.clone());
    let relaunch_target = applied
        .relaunch_path
        .clone()
        .filter(|p| p.is_file() && !p.is_symlink())
        .or_else(|| {
            (applied.binary_path.is_file() && !applied.binary_path.is_symlink())
                .then(|| applied.binary_path.clone())
        });

    let stage_res = stage_and_verify_update(&StageUpdateRequest {
        state_dir: paths.state_dir.clone(),
        previous_version: applied.previous_version.clone(),
        target_version: applied.new_version.clone(),
        sha256_verified: applied.sha256_verified.clone(),
        method: applied.method,
        staged_binary: trampoline_bin.clone(),
        target_binary: applied.binary_path.clone(),
        relaunch_target: relaunch_target.clone(),
        relaunch_args: Vec::new(),
        sibling_cli_staged: None,
        sibling_cli_target: None,
        pending_msi: applied.pending_installer.clone(),
        helper_binary_staged: None,
        helper_binary_target: None,
        macos_app_bundle: None,
        macos_launchctl_label: None,
        run_smoke_probe: false,
        already_swapped: true,
    });
    if let Err(ref err) = stage_res {
        tracing::warn!(%err, "failed to stage update handoff manifest prior to relaunch");
    }

    #[cfg(unix)]
    if applied.pending_installer.is_none()
        && let Some(exe) = relaunch_target.as_ref().filter(|p| p.is_file())
    {
        use std::os::unix::process::CommandExt as _;
        let err = std::process::Command::new(exe).exec();
        return Err(TuiError::Core(broomie_core::BroomieError::CommandFailed {
            program: exe.display().to_string(),
            reason: format!("exec relaunch failed: {err}"),
        }));
    }

    if let Err(err) = stage_res {
        return Err(TuiError::Core(err));
    }
    let mpath = handoff_manifest_path(&paths.state_dir);
    spawn_staged_update_trampoline(&mpath, &trampoline_bin).map_err(TuiError::Core)?;
    Ok(())
}

#[cfg(test)]
mod m3_runtime_tests {
    use super::*;
    use broomie_core::platform::StandardPaths;
    use broomie_core::update_handoff::{
        HandoffState, UpdateHandoffManifest, handoff_manifest_path, read_handoff_manifest,
    };
    use broomie_core::{MockCoreBackend, UpdateMethod};

    fn test_manifest(state: HandoffState, failure_reason: Option<&str>) -> UpdateHandoffManifest {
        UpdateHandoffManifest {
            schema_version: 1,
            state,
            created_at_ms: 1_700_000_000_000,
            updated_at_ms: 1_700_000_009_000,
            parent_pid: 42_000,
            previous_version: "1.1.0".to_string(),
            target_version: "1.2.0".to_string(),
            sha256_verified: "abc123".to_string(),
            method: UpdateMethod::BinarySwap,
            staged_binary: PathBuf::from("/tmp/staged"),
            target_binary: PathBuf::from("/tmp/target"),
            backup_binary: None,
            relaunch_target: None,
            relaunch_args: Vec::new(),
            sibling_cli_staged: None,
            sibling_cli_target: None,
            sibling_cli_backup: None,
            pending_msi: None,
            helper_binary_staged: None,
            helper_binary_target: None,
            macos_app_bundle: None,
            macos_launchctl_label: None,
            already_swapped: true,
            failure_reason: failure_reason.map(str::to_string),
        }
    }

    #[test]
    fn tui_boot_outcome_confirms_applied_and_alerts_rollback_once() {
        let Ok(tmp) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let mut paths = StandardPaths::for_home(tmp.path().to_path_buf());
        paths.state_dir = tmp.path().to_path_buf();
        let mpath = handoff_manifest_path(&paths.state_dir);
        let Ok(json) =
            serde_json::to_string_pretty(&test_manifest(HandoffState::AppliedUnverified, None))
        else {
            panic!("serialize");
        };
        assert!(std::fs::write(&mpath, json).is_ok());

        let backend = MockCoreBackend::new();
        let mut state = AppState::new(
            backend.profile(),
            backend.config(),
            paths.clone(),
            Some(TabId::Dashboard),
        );
        apply_tui_post_update_boot_outcome(&mut state, &paths);
        let msg = state
            .status_banner
            .as_ref()
            .map(|b| b.message.clone())
            .unwrap_or_default();
        assert!(msg.contains("1.2.0"));

        let Ok(Some(after)) = read_handoff_manifest(&mpath) else {
            panic!("read");
        };
        assert_eq!(after.state, HandoffState::Confirmed);

        // Rollback banner displays once for a RolledBack stamp.
        let Ok(rb_json) = serde_json::to_string_pretty(&test_manifest(
            HandoffState::RolledBack,
            Some("crashed after launch"),
        )) else {
            panic!("serialize rollback");
        };
        assert!(std::fs::write(&mpath, rb_json).is_ok());

        let mut rb_state = AppState::new(
            backend.profile(),
            backend.config(),
            paths.clone(),
            Some(TabId::Dashboard),
        );
        apply_tui_post_update_boot_outcome(&mut rb_state, &paths);
        let rb_msg = rb_state
            .status_banner
            .as_ref()
            .map(|b| b.message.clone())
            .unwrap_or_default();
        assert!(rb_msg.contains("1.2.0"));
        assert!(rb_msg.contains("crashed after launch"));

        let mut rb_state_again = AppState::new(
            backend.profile(),
            backend.config(),
            paths.clone(),
            Some(TabId::Dashboard),
        );
        apply_tui_post_update_boot_outcome(&mut rb_state_again, &paths);
        assert!(rb_state_again.status_banner.is_none());
    }

    #[tokio::test]
    async fn normal_update_backend_prep_keeps_standalone_and_mock_unchanged() {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let prep = prepare_normal_update_backend_only(backend).await;
        assert!(prep.is_none());
    }

    #[test]
    fn resource_tick_disabled_on_non_live_tabs_and_network_throttled() {
        let backend = MockCoreBackend::new();
        let mut state = AppState::new(
            backend.profile(),
            backend.config(),
            backend.paths(),
            Some(TabId::Dashboard),
        );
        assert!(super::should_poll_resource_tick(&state));

        state.active_tab = TabId::Cleaner;
        assert!(!super::should_poll_resource_tick(&state));

        state.active_tab = TabId::Monitor;
        assert!(super::should_poll_resource_tick(&state));
        state.monitor_paused = true;
        assert!(!super::should_poll_resource_tick(&state));

        let t0 = tokio::time::Instant::now();
        assert!(super::should_poll_tui_process_network(
            None,
            Duration::from_secs(1),
            t0
        ));
        assert!(!super::should_poll_tui_process_network(
            Some(t0),
            Duration::from_secs(1),
            t0 + Duration::from_millis(1000)
        ));
        assert!(super::should_poll_tui_process_network(
            Some(t0),
            Duration::from_secs(1),
            t0 + Duration::from_secs(2)
        ));
        assert!(!super::should_poll_tui_process_network(
            Some(t0),
            Duration::from_secs(5),
            t0 + Duration::from_secs(3)
        ));
    }

    #[test]
    fn ui_tick_stays_idle_for_static_toasts_and_guards_diag_poll() {
        let store = broomie_core::DiagnosticLogStore::new(16);
        assert!(!super::has_new_diagnostics(&store, 0));
        let recorded = store.record(
            broomie_core::DiagnosticLevel::Warn,
            "broomie_tui::test",
            "new entry",
            None,
        );
        assert!(super::has_new_diagnostics(&store, 0));
        assert!(!super::has_new_diagnostics(&store, recorded.id));

        let backend = broomie_core::MockCoreBackend::new();
        let mut state = AppState::new(
            backend.profile(),
            backend.config(),
            backend.paths(),
            Some(TabId::Dashboard),
        );
        state.push_toast(StatusLevel::Info, "Notice", "static toast");
        assert_eq!(super::tui_ui_tick_interval(&state), super::IDLE_UI_TICK);
        state.is_busy = true;
        assert_eq!(super::tui_ui_tick_interval(&state), super::FAST_UI_TICK);
    }

    #[test]
    fn modal_presence_mask_tracks_command_palette_and_search_active() {
        let backend = broomie_core::MockCoreBackend::new();
        let mut state = AppState::new(
            backend.profile(),
            backend.config(),
            backend.paths(),
            Some(TabId::Dashboard),
        );
        let base = super::modal_presence_mask(&state);
        assert_eq!(base, 0);

        state.command_palette = Some(crate::app::state::CommandPaletteState::for_language(
            state.language,
        ));
        let with_palette = super::modal_presence_mask(&state);
        assert_eq!(with_palette, 1 << 6);

        state.command_palette = None;
        assert_eq!(super::modal_presence_mask(&state), 0);

        state.search_active = true;
        let with_search = super::modal_presence_mask(&state);
        assert_eq!(with_search, 1 << 7);

        state.command_palette = Some(crate::app::state::CommandPaletteState::for_language(
            state.language,
        ));
        assert_eq!(super::modal_presence_mask(&state), (1 << 6) | (1 << 7));
    }
}
