use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use broomie_core::{
    BackendMode, BroomieError, CoreBackend, CoreCommand, DaemonEvent, DaemonPushEvent, DaemonTopic,
    DiagnosticLevel, DiagnosticLogStore, Language, MenuBarModule, MenuBarWidgetStyle,
    RealCoreBackend, ScanProfile, global_diagnostics, write_clean_report_ledger,
};
use broomie_i18n::{tr, tr_fmt};
use rune::{
    AppHandle, Chord, FieldMenuRequest, FileDialogOptions, KeyEvent, PopupMenuRequest, Tray,
    TrayEvent, TrayIcon, TrayItem, TraySpec, Tx, WakeKey,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::dispatch::dispatch_live;
use super::tasks::{
    GuiTaskManager, SpawnOutcome, SpawnPolicy, TaskSlot, on_slot_cancelled,
    record_completed_job_notice_if_last, sync_task_state,
};
use crate::state::{
    AppsSubView, DevCachesSubView, DiskSubView, DupesMode, FilePickTarget, FolderPickTarget,
    GuiAction, GuiSection, GuiState, GuiToastLevel, MonitorSubView, RecoverySubTab,
    SpaceLensViewMode, format_tray_menu_summary, format_tray_tooltip, now_epoch_ms,
};
use crate::widgets::GuiHost;

const EMBEDDED_TRAY_PNG: &[u8] = include_bytes!("../../../../assets/icons/broomie-128.png");
pub const DATASET_PACK_EXTENSIONS: &[&str] = &["mmdb", "ini", "toml", "bin"];
pub(super) const LIVE_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub(super) const DASHBOARD_POLL_INTERVAL: Duration = Duration::from_secs(5);
pub(super) const AGENTS_ACTIVE_POLL_INTERVAL: Duration = Duration::from_secs(5);
pub(super) const AGENTS_IDLE_POLL_INTERVAL: Duration = Duration::from_secs(10);
pub(super) const TRAY_POLL_INTERVAL: Duration = Duration::from_secs(60);
pub(super) const TRAY_ANALYTICS_INTERVAL: Duration = Duration::from_secs(600);
pub(super) const TRAY_EXTRA_POLL_INTERVAL: Duration = Duration::from_secs(60);
const JOBS_DRAWER_POLL_INTERVAL: Duration = Duration::from_secs(2);
const JOBS_DRAWER_PUBSUB_POLL_INTERVAL: Duration = Duration::from_secs(10);
const JOBS_DRAWER_TICK_INTERVAL: Duration = Duration::from_secs(1);
const DAEMON_JOBS_RPC_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const MIN_NETWORK_POLL_INTERVAL: Duration = Duration::from_secs(2);
const DAEMON_PUBSUB_RECONNECT_INITIAL: Duration = Duration::from_secs(1);
const DAEMON_PUBSUB_RECONNECT_MAX: Duration = Duration::from_secs(30);

/// Drives the GUI/Tray Daemon Pub/Sub subscription with bounded exponential-backoff reconnection
/// (`initial_backoff -> 2x -> ... -> max_backoff`) so daemon restarts automatically restore push
/// telemetry instead of permanently stranding the tray on 60s fallback polling.
pub(super) async fn run_daemon_pubsub_reconnect_loop<
    SubFn,
    SubFut,
    ActiveFn,
    EventFn,
    WaitFn,
    WaitFut,
>(
    cancel: CancellationToken,
    initial_backoff: Duration,
    max_backoff: Duration,
    mut subscribe: SubFn,
    mut on_active: ActiveFn,
    mut on_event: EventFn,
    mut wait_backoff: WaitFn,
) where
    SubFn: FnMut() -> SubFut,
    SubFut: std::future::Future<
            Output = Result<tokio::sync::broadcast::Receiver<DaemonPushEvent>, BroomieError>,
        >,
    ActiveFn: FnMut(bool),
    EventFn: FnMut(DaemonEvent),
    WaitFn: FnMut(Duration, CancellationToken) -> WaitFut,
    WaitFut: std::future::Future<Output = ()>,
{
    let base = initial_backoff.max(Duration::from_millis(1));
    let cap = max_backoff.max(base);
    let mut backoff = base;

    loop {
        if cancel.is_cancelled() {
            break;
        }
        let sub_res = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = subscribe() => res,
        };
        match sub_res {
            Ok(mut rx) => {
                backoff = base;
                on_active(true);
                let mut cancelled = false;
                loop {
                    let next = tokio::select! {
                        biased;
                        () = cancel.cancelled() => {
                            cancelled = true;
                            break;
                        }
                        recv = rx.recv() => recv,
                    };
                    match next {
                        Ok(push) => on_event(push.event),
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                on_active(false);
                if cancelled || cancel.is_cancelled() {
                    break;
                }
                tracing::debug!(
                    backoff_ms = backoff.as_millis() as u64,
                    "daemon Pub/Sub stream closed; scheduling reconnect"
                );
            }
            Err(err) => {
                tracing::debug!(
                    %err,
                    backoff_ms = backoff.as_millis() as u64,
                    "daemon Pub/Sub subscribe unavailable; scheduling reconnect"
                );
            }
        }

        wait_backoff(backoff, cancel.clone()).await;
        backoff = backoff.saturating_mul(2).min(cap);
    }
}

pub(super) const WAKE_LIVE_POLL: WakeKey = WakeKey::new(1);
pub(crate) const WAKE_TOAST_PRUNE: WakeKey = WakeKey::new(2);
pub(super) const WAKE_COUNTDOWN: WakeKey = WakeKey::new(3);
pub(super) const WAKE_JOBS_DRAWER: WakeKey = WakeKey::new(4);
pub(super) const WAKE_COMPLETED_NOTICE: WakeKey = WakeKey::new(5);
pub(super) const WAKE_TRAY_POLL: WakeKey = WakeKey::new(6);

pub(super) fn should_track_resources_fp(window_visible: bool, section: GuiSection) -> bool {
    window_visible && matches!(section, GuiSection::Dashboard | GuiSection::Monitor)
}

pub(super) fn should_track_agents_fp(window_visible: bool, section: GuiSection) -> bool {
    window_visible && matches!(section, GuiSection::Agents | GuiSection::Dashboard)
}

pub(super) fn should_track_process_network_fp(
    window_visible: bool,
    section: GuiSection,
    subview: MonitorSubView,
) -> bool {
    window_visible && section == GuiSection::Monitor && subview == MonitorSubView::Network
}

pub(super) fn remaining_poll_delay(
    last_poll: Instant,
    interval: Duration,
    now: Instant,
) -> Duration {
    interval.saturating_sub(now.saturating_duration_since(last_poll))
}

pub(super) fn should_poll_process_network(
    last_network_poll: Option<Instant>,
    monitor_cadence: Duration,
    now: Instant,
) -> bool {
    let min_interval = monitor_cadence.max(MIN_NETWORK_POLL_INTERVAL);
    last_network_poll.is_none_or(|prev| now.duration_since(prev) >= min_interval)
}

pub(super) fn is_live_poll_section(section: GuiSection) -> bool {
    matches!(
        section,
        GuiSection::Dashboard | GuiSection::Monitor | GuiSection::Agents
    )
}

fn menubar_extra_refresh_due_enabled(gui: &GuiState) -> bool {
    let mb = &gui.config.menubar_stats;
    !mb.paused
        && broomie_core::should_show_tray_icon(gui.active_minimize_to_tray(), mb)
        && (mb.is_module_enabled(MenuBarModule::Battery)
            || mb.is_module_enabled(MenuBarModule::Bluetooth)
            || mb.is_module_enabled(MenuBarModule::Sensors))
}

#[cfg(test)]
pub(crate) fn effective_live_poll_plan(
    gui: &GuiState,
    window_visible: bool,
    daemon_pubsub_active: bool,
) -> Option<(Duration, Vec<CoreCommand>)> {
    let section_plan = (window_visible && gui.monitor_live && is_live_poll_section(gui.section))
        .then(|| {
            (
                live_section_poll_interval(gui),
                live_section_poll_commands(gui),
            )
        });
    let overlay_plan = overlay_poll_plan_with_pubsub(gui, daemon_pubsub_active);
    match (section_plan, overlay_plan) {
        (Some((sec_int, mut cmds)), Some((ov_int, ov_cmd))) => {
            let wants_full = matches!(ov_cmd, CoreCommand::SampleResources);
            if let Some(pos) = cmds.iter().position(|c| {
                matches!(
                    c,
                    CoreCommand::SampleResources | CoreCommand::SampleResourcesLite
                )
            }) {
                if wants_full {
                    cmds[pos] = CoreCommand::SampleResources;
                }
            } else {
                cmds.push(ov_cmd);
            }
            Some((sec_int.min(ov_int), cmds))
        }
        (Some(plan), None) => Some(plan),
        (None, Some((ov_int, ov_cmd))) => Some((ov_int, vec![ov_cmd])),
        (None, None) => None,
    }
}

pub(super) fn sync_live_or_tray_wakes(s: &RuneAppState, tx: &mut Tx, now: Instant) {
    let monitor_busy = s.tasks.is_slot_active(TaskSlot::MonitorTick);
    let clamp_busy = |d: Duration| {
        if monitor_busy {
            d.max(Duration::from_millis(500))
        } else {
            d
        }
    };
    let live_rem = (s.window_visible && s.gui.monitor_live && is_live_poll_section(s.gui.section))
        .then(|| {
            let interval = live_section_poll_interval(&s.gui);
            remaining_poll_delay(s.last_live_poll, interval, now)
        });
    let overlay_rem = overlay_poll_plan_with_pubsub(&s.gui, s.tray_overlays.daemon_pubsub_active)
        .map(|(interval, _)| {
            s.tray_overlays
                .last_overlay_poll
                .map_or(Duration::ZERO, |prev| {
                    remaining_poll_delay(prev, interval, now)
                })
        });
    let combined_live_rem = match (live_rem, overlay_rem) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    if let Some(remaining) = combined_live_rem {
        tx.wake_after_key(WAKE_LIVE_POLL, clamp_busy(remaining));
        tx.cancel_wake(WAKE_TRAY_POLL);
    } else if !s.window_visible && s.tray.is_some() && !s.tray_overlays.daemon_pubsub_active {
        let remaining = remaining_poll_delay(s.last_tray_poll, TRAY_POLL_INTERVAL, now);
        tx.wake_after_key(WAKE_TRAY_POLL, clamp_busy(remaining));
        tx.cancel_wake(WAKE_LIVE_POLL);
    } else if s.gui.tray_popover_open && !s.gui.config.menubar_stats.paused {
        let remaining = s
            .tray_overlays
            .last_menubar_extra_poll
            .map_or(Duration::ZERO, |prev| {
                remaining_poll_delay(prev, Duration::from_secs(30), now)
            });
        tx.wake_after_key(WAKE_TRAY_POLL, clamp_busy(remaining));
        tx.cancel_wake(WAKE_LIVE_POLL);
    } else if s.tray.is_some()
        && !s.gui.tray_popover_open
        && menubar_extra_refresh_due_enabled(&s.gui)
    {
        let remaining = s
            .tray_overlays
            .last_menubar_extra_poll
            .map_or(Duration::ZERO, |prev| {
                remaining_poll_delay(prev, TRAY_EXTRA_POLL_INTERVAL, now)
            });
        tx.wake_after_key(WAKE_TRAY_POLL, clamp_busy(remaining));
        tx.cancel_wake(WAKE_LIVE_POLL);
    } else {
        tx.cancel_wake(WAKE_LIVE_POLL);
        tx.cancel_wake(WAKE_TRAY_POLL);
    }
}

/// Drains newly recorded live diagnostics from `store` into `gui` using a lock-free,
/// zero-allocation atomic watermark fast path when no new entries exist.
///
/// Returns `true` when at least one new entry was surfaced into `gui`.
pub(crate) fn drain_live_diagnostics_from_store(
    gui: &mut GuiState,
    store: &DiagnosticLogStore,
    last_diag_id: &AtomicU64,
) -> bool {
    let entries = super::tasks::drain_live_diagnostics_from(store, last_diag_id);
    if entries.is_empty() {
        return false;
    }
    super::tasks::push_live_diagnostics(gui, entries)
}

pub(crate) fn live_section_poll_interval(gui: &GuiState) -> Duration {
    match gui.section {
        GuiSection::Dashboard => DASHBOARD_POLL_INTERVAL,
        GuiSection::Monitor => gui.monitor_cadence.duration(),
        GuiSection::Agents => {
            let has_active_agents = gui.agents.as_ref().is_some_and(|a| a.active_count > 0);
            if has_active_agents {
                AGENTS_ACTIVE_POLL_INTERVAL
            } else {
                AGENTS_IDLE_POLL_INTERVAL
            }
        }
        _ => LIVE_POLL_INTERVAL,
    }
}

pub(crate) fn live_section_poll_commands(gui: &GuiState) -> Vec<CoreCommand> {
    match gui.section {
        GuiSection::Dashboard => vec![CoreCommand::SampleResourcesLite],
        GuiSection::Monitor => {
            let mut cmds = vec![CoreCommand::SampleResources];
            if gui.monitor_subview == MonitorSubView::Network {
                cmds.push(CoreCommand::SampleProcessNetwork { top: 10 });
            }
            cmds
        }
        GuiSection::Agents => vec![CoreCommand::ScanAgents],
        _ => vec![CoreCommand::SampleResourcesLite],
    }
}

pub(crate) fn should_fetch_tray_analytics(gui: &GuiState, now: Instant) -> bool {
    gui.space_reclaimed_analytics.is_none()
        || gui.tray_analytics_dirty
        || gui
            .last_space_reclaimed_fetch
            .is_none_or(|prev| now.saturating_duration_since(prev) >= TRAY_ANALYTICS_INTERVAL)
}

#[cfg(test)]
pub(crate) fn overlay_poll_plan(gui: &GuiState) -> Option<(Duration, CoreCommand)> {
    overlay_poll_plan_with_pubsub(gui, false)
}

/// Returns the background overlay polling plan, suppressing redundant polling when the
/// daemon Pub/Sub stream is actively pushing telemetry (`daemon_pubsub_active == true`).
pub(crate) fn overlay_poll_plan_with_pubsub(
    gui: &GuiState,
    daemon_pubsub_active: bool,
) -> Option<(Duration, CoreCommand)> {
    if daemon_pubsub_active || gui.config.menubar_stats.paused {
        return None;
    }
    let interval = gui.config.menubar_stats.update_interval();
    if gui.tray_popover_open {
        Some((interval, CoreCommand::SampleResources))
    } else if gui.config.tray_floating_widget_enabled && gui.monitor_live {
        Some((
            interval.max(DASHBOARD_POLL_INTERVAL),
            CoreCommand::SampleResourcesLite,
        ))
    } else if broomie_core::should_show_tray_icon(
        gui.active_minimize_to_tray(),
        &gui.config.menubar_stats,
    ) && gui.config.menubar_stats.widget_style != MenuBarWidgetStyle::IconOnly
    {
        Some((interval, CoreCommand::SampleResourcesLite))
    } else {
        None
    }
}

pub(crate) fn hidden_tray_poll_commands(include_analytics: bool) -> Vec<CoreCommand> {
    let mut cmds = vec![
        CoreCommand::SampleResourcesLite,
        CoreCommand::EvaluateSmartCareContext {
            policy_override: None,
        },
    ];
    if include_analytics {
        cmds.push(CoreCommand::GetSpaceReclaimedAnalytics { days: 30 });
    }
    cmds
}

/// Returns `true` when `err` indicates the shared daemon IPC connection closed or broke.
pub(crate) fn is_daemon_ipc_disconnect_error(err: &BroomieError) -> bool {
    match err {
        BroomieError::Io(io_err) => matches!(
            io_err.kind(),
            std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::NotConnected
        ),
        BroomieError::Other(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("while mutating command was in flight") {
                return false;
            }
            lower.contains("daemon ipc connection closed")
                || lower.contains("daemon execute response channel closed")
                || lower.contains("daemon attach response channel closed")
                || lower.contains("daemon rpc response channel closed")
                || (lower.contains("failed to send") && lower.contains("to daemon"))
                || lower.contains("daemon connection closed")
                || lower.contains("daemon disconnected")
        }
        _ => false,
    }
}

/// Transitions both `app_backend` and `tasks.backend` to `standalone` and updates `gui` cleanly.
///
/// Returns `true` on the first transition from daemon mode (emitting at most one toast).
pub(crate) fn fallback_to_standalone_with(
    gui: &mut GuiState,
    app_backend: &mut Arc<dyn CoreBackend>,
    tasks: &mut GuiTaskManager,
    standalone: Arc<dyn CoreBackend>,
    toast_msg: Option<String>,
    toast_level: GuiToastLevel,
) -> bool {
    let was_daemon = app_backend.daemon_control().is_some()
        || tasks.backend.daemon_control().is_some()
        || matches!(gui.runtime_info.mode, BackendMode::Daemon { .. });
    *app_backend = Arc::clone(&standalone);
    tasks.backend = Arc::clone(&standalone);
    gui.runtime_info = standalone.runtime_info();
    gui.daemon_status = None;
    gui.background_jobs.clear();
    if !was_daemon {
        return false;
    }
    for slot in tasks.cancel_all() {
        on_slot_cancelled(gui, slot);
    }
    sync_task_state(gui, tasks);
    gui.busy = !gui.running_tasks.is_empty();
    if let Some(msg) = toast_msg {
        let lang = gui.active_lang();
        gui.push_toast(toast_level, tr(lang, "toast.source.daemon"), msg, None);
    }
    true
}

pub(crate) fn effective_disconnect_toast(
    force_update_detaching: bool,
    toast_msg: Option<String>,
) -> Option<String> {
    if force_update_detaching {
        None
    } else {
        toast_msg
    }
}

pub(crate) fn should_hide_to_tray(minimize_to_tray: bool, has_tray: bool) -> bool {
    minimize_to_tray && has_tray
}

pub(crate) fn schedule_toast_prune(gui: &GuiState, tx: &mut Tx) {
    if let Some(ms) = gui.next_toast_expiry_ms(now_epoch_ms()) {
        tx.wake_after_key(WAKE_TOAST_PRUNE, Duration::from_millis(ms));
    } else {
        tx.cancel_wake(WAKE_TOAST_PRUNE);
    }
}

/// Compact fingerprint of tray-visible state used to skip redundant OS tray IPC calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrayFingerprint {
    pub lang: Language,
    pub health_score: Option<u8>,
    pub is_daemon: bool,
    pub sentinel_installed: bool,
    pub window_visible: bool,
    pub update_available: bool,
    pub update_ready_version: Option<String>,
    pub update_latest_version: Option<String>,
    pub reclaimed_30d_bytes: Option<u64>,
    pub low_disk_alert_count: usize,
    pub menubar_paused: bool,
    pub menubar_style: MenuBarWidgetStyle,
    pub menubar_modules: Vec<MenuBarModule>,
    pub cpu_bucket: u8,
    pub ram_bucket: u8,
}

impl TrayFingerprint {
    pub(crate) fn from_gui(gui: &GuiState, window_visible: bool) -> Self {
        let update_ready_version = gui
            .last_update_apply
            .as_ref()
            .map(|a| a.new_version.clone());
        let update_latest_version = gui
            .update_check
            .as_ref()
            .filter(|u| {
                u.update_available && !gui.config.is_update_version_skipped(&u.latest_version)
            })
            .map(|u| u.latest_version.clone());
        Self {
            lang: gui.active_lang(),
            health_score: gui.health_score().map(|h| h.score),
            is_daemon: matches!(gui.runtime_info.mode, BackendMode::Daemon { .. }),
            sentinel_installed: gui
                .sentinel_status
                .as_ref()
                .is_some_and(|s| s.service_installed),
            window_visible,
            update_available: gui
                .update_check
                .as_ref()
                .is_some_and(|u| u.update_available),
            update_ready_version,
            update_latest_version,
            reclaimed_30d_bytes: gui
                .space_reclaimed_analytics
                .as_ref()
                .map(|a| a.total_bytes),
            low_disk_alert_count: gui
                .smart_care_context
                .as_ref()
                .map_or(0, |ctx| ctx.low_disk_alerts.len()),
            menubar_paused: gui.config.menubar_stats.paused,
            menubar_style: gui.config.menubar_stats.widget_style,
            menubar_modules: gui.config.menubar_stats.enabled_modules.clone(),
            cpu_bucket: gui.resources.as_ref().map_or(0, |r| {
                (((r.cpu_total_percent.clamp(0.0, 100.0) / 5.0).round() as u8) * 5).min(100)
            }),
            ram_bucket: gui.resources.as_ref().map_or(0, |r| {
                if r.mem_total_bytes > 0 {
                    let pct = ((r.mem_used_bytes as f64 / r.mem_total_bytes as f64) * 100.0) as f32;
                    (((pct.clamp(0.0, 100.0) / 5.0).round() as u8) * 5).min(100)
                } else {
                    0
                }
            }),
        }
    }
}

pub(crate) fn should_sync_tray(
    last_fingerprint: &mut Option<TrayFingerprint>,
    next: TrayFingerprint,
) -> bool {
    if last_fingerprint.as_ref() == Some(&next) {
        return false;
    }
    *last_fingerprint = Some(next);
    true
}

/// Live Rune application state integrating [`GuiState`], [`GuiTaskManager`], system tray,
/// and Linux in-window menus.
pub struct RuneAppState {
    pub gui: GuiState,
    pub(super) backend: Arc<dyn CoreBackend>,
    pub(super) rt_handle: tokio::runtime::Handle,
    pub(super) tasks: GuiTaskManager,
    pub(super) home_dir: PathBuf,
    pub(super) tray: Option<Tray>,
    pub(super) tray_rx: Option<mpsc::Receiver<TrayEvent>>,
    pub(super) last_tray_fingerprint: Option<TrayFingerprint>,
    pub(super) window_visible: bool,
    pub(super) popup_menu: Option<PopupMenuRequest>,
    pub(super) field_menu: Option<FieldMenuRequest>,
    pub(super) last_live_poll: Instant,
    pub(super) last_tray_poll: Instant,
    pub(super) last_auto_fetched_snapshot: Option<String>,
    pub(super) last_auto_fetched_source: Option<PathBuf>,
    pub(super) force_update_detaching_gen: Option<u64>,
    pub(super) force_update_prep_gen: u64,
    pub(super) quitting_for_update: bool,
    pub(super) tray_overlays: super::tray_overlay::TrayOverlays,
    pub(super) app_handle: AppHandle<RuneAppState>,
}

impl GuiHost for RuneAppState {
    fn gui(&self) -> &GuiState {
        &self.gui
    }

    fn gui_mut(&mut self) -> &mut GuiState {
        &mut self.gui
    }

    fn dispatch_action(&mut self, tx: &mut Tx, action: GuiAction) {
        dispatch_live(self, tx, action);
    }

    fn cancel_task_slot(&mut self, slot: crate::state::TaskSlot) {
        self.cancel_slot(slot);
    }
}

impl RuneAppState {
    pub(super) fn cleanup_for_quit(&mut self) {
        self.stop_daemon_pubsub_subscription();
        self.gui.clear_session_elevation_password();
        self.gui.widgets.clear_password();
        self.tray_overlays.close_all(&mut self.gui);
        self.tray = None;
        self.last_tray_fingerprint = None;
    }

    pub(super) fn stop_daemon_pubsub_subscription(&mut self) {
        if let Some(cancel) = self.tray_overlays.daemon_pubsub_cancel.take() {
            cancel.cancel();
        }
        self.tray_overlays.daemon_pubsub_active = false;
    }

    /// Subscribes the Ambient Tray Popover & Floating Mini-Widget to the Daemon Pub/Sub push
    /// stream when running in Daemon mode, automatically reconnecting with bounded exponential
    /// backoff (1s -> 2s -> 4s -> ... -> 30s) whenever the daemon restarts or the stream closes.
    pub(super) fn start_daemon_pubsub_subscription(&mut self) {
        self.stop_daemon_pubsub_subscription();
        let Some(ctrl) = self.backend.daemon_control() else {
            return;
        };
        let cancel = CancellationToken::new();
        self.tray_overlays.daemon_pubsub_cancel = Some(cancel.clone());
        let app_handle = self.app_handle.clone();
        self.rt_handle.spawn(async move {
            let active_handle = app_handle.clone();
            let event_handle = app_handle.clone();
            run_daemon_pubsub_reconnect_loop(
                cancel,
                DAEMON_PUBSUB_RECONNECT_INITIAL,
                DAEMON_PUBSUB_RECONNECT_MAX,
                move || {
                    let ctrl = Arc::clone(&ctrl);
                    async move { ctrl.subscribe_events(DaemonTopic::ALL.to_vec()).await }
                },
                move |active| {
                    active_handle.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                        s.tray_overlays.daemon_pubsub_active = active;
                        sync_live_or_tray_wakes(s, tx, Instant::now());
                    });
                },
                move |ev| {
                    event_handle.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                        apply_daemon_push_to_app(s, tx, ev);
                    });
                },
                |delay, token| async move {
                    tokio::select! {
                        biased;
                        () = token.cancelled() => {}
                        () = tokio::time::sleep(delay) => {}
                    }
                },
            )
            .await;
        });
    }

    pub(super) fn restore_window_on_reopen(
        &mut self,
        has_visible_windows: bool,
        tx: &mut Tx,
    ) -> bool {
        self.tray_overlays.hide_popover(&mut self.gui);
        if !has_visible_windows || !self.window_visible {
            self.app_handle.open();
            self.app_handle.focus();
            self.window_visible = true;
            self.sync_tray_menu();
            sync_live_or_tray_wakes(self, tx, Instant::now());
        }
        false
    }

    pub(super) fn sync_task_state(&mut self) {
        self.tasks.set_lang(self.gui.active_lang());
        sync_task_state(&mut self.gui, &self.tasks);
    }

    pub(super) fn cancel_slot(&mut self, slot: TaskSlot) {
        self.tasks.set_lang(self.gui.active_lang());
        if slot == TaskSlot::Update {
            self.force_update_prep_gen = self.force_update_prep_gen.wrapping_add(1);
        }
        let cancelled_info = self.tasks.cancel_slot_returning_info(slot);
        on_slot_cancelled(&mut self.gui, slot);
        self.sync_task_state();
        self.gui.busy = !self.gui.running_tasks.is_empty();
        if let Some(info) = cancelled_info {
            record_completed_job_notice_if_last(&mut self.gui, &info, true, false, None);
        }
    }

    pub(super) fn try_spawn_scan(
        &mut self,
        slot: TaskSlot,
        cmds: Vec<CoreCommand>,
        notify_if_busy: bool,
    ) -> SpawnOutcome {
        self.tasks.set_lang(self.gui.active_lang());
        let outcome = self.tasks.try_spawn_commands(
            slot,
            cmds,
            SpawnPolicy::IgnoreIfRunning,
            &self.gui.background_jobs,
        );
        if outcome == SpawnOutcome::AlreadyRunning {
            if notify_if_busy {
                let lang = self.gui.active_lang();
                let label = self.tasks.active_label_for_slot(slot, lang);
                self.gui.status_message =
                    tr_fmt(lang, "tasks.already_running", &[("label", &label)]);
            }
            self.sync_task_state();
            self.gui.busy = !self.gui.running_tasks.is_empty();
            return outcome;
        }
        self.gui.last_completed_job = None;
        self.sync_task_state();
        self.gui.busy = !self.gui.running_tasks.is_empty();
        outcome
    }

    pub(super) fn try_spawn_scan_cmd(
        &mut self,
        slot: TaskSlot,
        cmd: CoreCommand,
        notify_if_busy: bool,
    ) -> SpawnOutcome {
        self.try_spawn_scan(slot, vec![cmd], notify_if_busy)
    }

    pub(super) fn maybe_spawn_automatic_update_check(&mut self, now: Instant) -> bool {
        let Some(cmd) = self.gui.automatic_update_check(now) else {
            return false;
        };
        if self.try_spawn_scan_cmd(TaskSlot::Update, cmd, false) != SpawnOutcome::Spawned {
            return false;
        }
        self.gui.mark_automatic_update_check_started(now);
        true
    }

    pub(super) fn spawn_command(&mut self, slot: TaskSlot, cmd: CoreCommand) {
        self.spawn_commands(slot, vec![cmd]);
    }

    pub(super) fn spawn_commands(&mut self, slot: TaskSlot, cmds: Vec<CoreCommand>) {
        self.tasks.set_lang(self.gui.active_lang());
        if slot.is_scan_slot()
            && cmds
                .iter()
                .any(|c| broomie_core::scan_dedup_key(c).is_some())
        {
            let _ = self.try_spawn_scan(slot, cmds, false);
            return;
        }
        if self.tasks.cancel_slot(slot) {
            on_slot_cancelled(&mut self.gui, slot);
        }
        if slot == TaskSlot::ConfigSave {
            self.gui.settings_save_pending = false;
            self.gui.settings_save_gen = None;
        }
        self.gui.last_completed_job = None;
        let _ = self
            .tasks
            .try_spawn_commands(slot, cmds, SpawnPolicy::AlwaysRun, &[]);
        self.sync_task_state();
    }

    /// Spawns `cmd` on an in-process backend (bypassing the daemon); see
    /// [`super::tasks::GuiTaskManager::spawn_local_command`].
    pub(super) fn spawn_local_command(&mut self, slot: TaskSlot, cmd: CoreCommand) {
        self.tasks.set_lang(self.gui.active_lang());
        if self.tasks.cancel_slot(slot) {
            on_slot_cancelled(&mut self.gui, slot);
        }
        if slot == TaskSlot::ConfigSave {
            self.gui.settings_save_pending = false;
            self.gui.settings_save_gen = None;
        }
        self.gui.last_completed_job = None;
        self.tasks.spawn_local_command(slot, cmd);
        self.sync_task_state();
    }

    pub(super) fn fallback_to_standalone(
        &mut self,
        toast_msg: Option<String>,
        toast_level: GuiToastLevel,
        tx: &mut Tx,
    ) {
        let is_daemon = self.backend.daemon_control().is_some()
            || self.tasks.backend.daemon_control().is_some()
            || matches!(self.gui.runtime_info.mode, BackendMode::Daemon { .. });
        if !is_daemon {
            return;
        }
        let standalone: Arc<dyn CoreBackend> =
            match RealCoreBackend::new_with_paths(self.backend.paths()) {
                Ok(local) => Arc::new(local),
                Err(err) => {
                    tracing::error!(%err, "failed to create local RealCoreBackend fallback");
                    let lang = self.gui.active_lang();
                    self.gui.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "toast.source.daemon"),
                        broomie_i18n::tr_fmt(
                            lang,
                            "toast.daemon.fallback_failed",
                            &[("err", &err.to_string())],
                        ),
                        None,
                    );
                    schedule_toast_prune(&self.gui, tx);
                    return;
                }
            };
        let detaching = self.force_update_detaching_gen.is_some();
        let keep_busy_for_force_update = detaching && self.gui.update_applying;
        let toast_msg = effective_disconnect_toast(detaching, toast_msg);
        if fallback_to_standalone_with(
            &mut self.gui,
            &mut self.backend,
            &mut self.tasks,
            standalone,
            toast_msg,
            toast_level,
        ) {
            self.stop_daemon_pubsub_subscription();
            if keep_busy_for_force_update {
                self.gui.busy = true;
            }
            self.sync_tray_menu();
            schedule_toast_prune(&self.gui, tx);
            sync_live_or_tray_wakes(self, tx, Instant::now());
        }
    }

    pub(super) fn maybe_auto_fetch_recovery_details(&mut self) {
        if self.tasks.is_slot_active(TaskSlot::RecoveryMeta) {
            return;
        }
        let mut cmds = Vec::new();
        if self.gui.section == GuiSection::Recovery
            && self.gui.recovery.sub_tab == RecoverySubTab::Snapshots
            && let Some(sid) = self.gui.recovery.selected_snapshot_id.clone()
            && self.gui.recovery.snapshot_rel_path.as_os_str().is_empty()
            && self.gui.recovery.snapshot_entries.is_empty()
            && self.last_auto_fetched_snapshot.as_ref() != Some(&sid)
            && self
                .gui
                .recovery
                .snapshots
                .iter()
                .any(|snap| snap.id == sid)
        {
            self.last_auto_fetched_snapshot = Some(sid.clone());
            cmds.push(CoreCommand::BrowseSnapshotDir {
                snapshot_id: sid,
                rel_path: PathBuf::new(),
            });
        }
        if matches!(
            self.gui.recovery.sub_tab,
            crate::state::RecoverySubTab::DeepScan | crate::state::RecoverySubTab::Imaging
        ) && let Some(src) = self.gui.recovery.selected_source_path.clone()
            && self.last_auto_fetched_source.as_ref() != Some(&src)
        {
            self.last_auto_fetched_source = Some(src.clone());
            if self.gui.recovery.inspection.is_none() {
                cmds.push(CoreCommand::InspectRecoverySource {
                    source_path: src.clone(),
                    unlocked_session_id: self.gui.recovery.active_unlocked_session_id.clone(),
                });
            }
            let blocked_by_perm = self
                .gui
                .recovery
                .inspection
                .as_ref()
                .is_some_and(|i| i.permission_notice.is_some());
            if self.gui.recovery.sector_hex_bytes.is_empty() && !blocked_by_perm {
                cmds.push(CoreCommand::ReadRecoverySourceHex {
                    source_path: src,
                    offset: self.gui.recovery.sector_hex_offset,
                    length: 512,
                });
            }
        }
        if !cmds.is_empty() {
            self.spawn_commands(TaskSlot::RecoveryMeta, cmds);
            self.sync_task_state();
        }
    }

    pub(super) fn refresh_dev_subview_after_clean(&mut self, subview: DevCachesSubView) {
        match subview {
            DevCachesSubView::DevCaches => {
                let _ = self.try_spawn_scan_cmd(
                    TaskSlot::DevScan,
                    CoreCommand::ScanCleaners {
                        profile: ScanProfile::Dev,
                        filter: None,
                        idle_days_override: Some(self.gui.dev_idle_days),
                        include_recent_projects: self.gui.dev_include_recent,
                        sweep_days: self.gui.dev_sweep_days.days(),
                    },
                    false,
                );
            }
            DevCachesSubView::Docker => {
                let _ = self.try_spawn_scan_cmd(
                    TaskSlot::DevScan,
                    CoreCommand::ScanCleaners {
                        profile: ScanProfile::Dev,
                        filter: None,
                        idle_days_override: Some(self.gui.dev_idle_days),
                        include_recent_projects: self.gui.dev_include_recent,
                        sweep_days: self.gui.dev_sweep_days.days(),
                    },
                    false,
                );
                let _ =
                    self.try_spawn_scan_cmd(TaskSlot::DevInfra, CoreCommand::ScanDevInfra, false);
            }
            DevCachesSubView::AiModels => {
                let _ = self.try_spawn_scan_cmd(
                    TaskSlot::DevAiModels,
                    CoreCommand::ScanAiModels,
                    false,
                );
            }
            DevCachesSubView::AgentStorage => {
                let _ = self.try_spawn_scan_cmd(
                    TaskSlot::DevAgentStorage,
                    CoreCommand::ScanAgentStorage,
                    false,
                );
            }
            DevCachesSubView::GitHygiene => {
                let _ = self.try_spawn_scan_cmd(
                    TaskSlot::DevGitHygiene,
                    CoreCommand::ScanGitHygiene { roots: Vec::new() },
                    false,
                );
            }
            DevCachesSubView::DevInfra => {
                let _ =
                    self.try_spawn_scan_cmd(TaskSlot::DevInfra, CoreCommand::ScanDevInfra, false);
            }
        }
    }

    pub(super) fn refresh_apps_after_cleanup(&mut self) {
        let _ = self.try_spawn_scan(
            TaskSlot::Apps,
            vec![
                CoreCommand::ListInstalledApps,
                CoreCommand::FindAppRemnants { app_filter: None },
                CoreCommand::ScanOrphanedAppData,
                CoreCommand::ListInstallTraces { limit: 50 },
            ],
            false,
        );
    }

    pub(super) fn refresh_disk_insights_and_usage(&mut self) {
        let root = if self.gui.disk_root.as_os_str().is_empty() {
            self.home_dir.clone()
        } else {
            self.gui.disk_root.clone()
        };
        let _ = self.try_spawn_scan(
            TaskSlot::DiskTree,
            vec![
                CoreCommand::ListHiddenSpaceInsights,
                CoreCommand::ScanDisk {
                    root,
                    max_depth: Some(3),
                },
            ],
            false,
        );
    }

    pub(super) fn ensure_tray(&mut self) {
        if !broomie_core::should_show_tray_icon(
            self.gui.active_minimize_to_tray(),
            &self.gui.config.menubar_stats,
        ) {
            self.tray = None;
            self.tray_rx = None;
            self.last_tray_fingerprint = None;
            self.tray_overlays.last_menubar_icon_fp = None;
            self.tray_overlays.last_highlighted = None;
            self.tray_overlays.menubar_icon_is_custom = false;
            return;
        }
        if self.tray.is_some() {
            self.sync_tray_menu();
            return;
        }

        let now = chrono::Local::now();
        let mut icon = load_tray_icon();
        let live_sample = build_menubar_live_sample(&self.gui, menubar_dark_bar(&self.gui));
        let wide_strip = cfg!(target_os = "macos");
        let mut custom = false;
        if let Some(live_icon) = super::menubar_icon::render_menubar_tray_icon_at(
            &self.gui.config.menubar_stats,
            &live_sample,
            wide_strip,
            now,
        ) {
            icon = live_icon;
            custom = true;
        }
        let menu = build_tray_menu(&self.gui, &live_sample);
        let tooltip = build_tray_tooltip(&self.gui);
        let spec = TraySpec::new("dev.broomie.app", "Broomie", icon)
            .tooltip(tooltip)
            .icon_name("broomie")
            .menu(menu);

        let (tx, rx) = mpsc::channel(64);
        let wake_handle = self.app_handle.clone();
        match Tray::new(spec, move |ev: TrayEvent| {
            if let Err(err) = tx.try_send(ev) {
                tracing::trace!(%err, "tray event dropped or receiver closed");
            }
            wake_handle.wake();
        }) {
            Ok(tray) => {
                let title = super::menubar_icon::format_menubar_title_for_platform_at(
                    &self.gui.config.menubar_stats,
                    &live_sample,
                    wide_strip,
                    now,
                );
                if !title.is_empty() {
                    tray.set_title(title);
                }
                let a11y = super::menubar_icon::format_menubar_accessibility_label_at(
                    &self.gui.config.menubar_stats,
                    &live_sample,
                    now,
                );
                tray.set_accessibility_label(a11y);
                self.tray_overlays.menubar_icon_is_custom = custom;
                self.tray_overlays.last_menubar_dark_bar = Some(live_sample.dark_bar);
                self.tray_overlays.last_highlighted = None;
                self.tray_overlays.last_menubar_icon_fp = Some(live_sample.visual_fingerprint_at(
                    &self.gui.config.menubar_stats,
                    wide_strip,
                    now,
                ));
                self.tray = Some(tray);
                self.tray_rx = Some(rx);
                self.last_tray_fingerprint =
                    Some(TrayFingerprint::from_gui(&self.gui, self.window_visible));
            }
            Err(err) => {
                tracing::warn!(%err, "failed to create system tray icon");
            }
        }
    }

    pub(super) fn sync_tray_menu(&mut self) -> bool {
        let overlay_changed = self.tray_overlays.sync_from_gui(&self.gui);
        let Some(tray) = &self.tray else {
            self.last_tray_fingerprint = None;
            self.tray_overlays.last_menubar_icon_fp = None;
            self.tray_overlays.last_menubar_dark_bar = None;
            self.tray_overlays.last_highlighted = None;
            return overlay_changed;
        };

        // 1. Update live menu bar icon & title (fingerprint-gated for <1% idle CPU).
        let now = chrono::Local::now();
        let wide_strip = cfg!(target_os = "macos");
        let live_sample = build_menubar_live_sample(&self.gui, menubar_dark_bar(&self.gui));
        let icon_fp =
            live_sample.visual_fingerprint_at(&self.gui.config.menubar_stats, wide_strip, now);
        let mut updated = overlay_changed;
        if self.tray_overlays.last_menubar_icon_fp != Some(icon_fp) {
            self.tray_overlays.last_menubar_icon_fp = Some(icon_fp);
            self.tray_overlays.last_menubar_dark_bar = Some(live_sample.dark_bar);
            match super::menubar_icon::render_menubar_tray_icon_at(
                &self.gui.config.menubar_stats,
                &live_sample,
                wide_strip,
                now,
            ) {
                Some(live_icon) => {
                    if let Err(err) = tray.set_icon(live_icon) {
                        tracing::trace!(%err, "live menu bar tray icon update failed");
                    }
                    self.tray_overlays.menubar_icon_is_custom = true;
                }
                None if self.tray_overlays.menubar_icon_is_custom => {
                    if let Err(err) = tray.set_icon(load_tray_icon()) {
                        tracing::trace!(%err, "restore static tray icon failed");
                    }
                    self.tray_overlays.menubar_icon_is_custom = false;
                }
                None => {}
            }
            let title = super::menubar_icon::format_menubar_title_for_platform_at(
                &self.gui.config.menubar_stats,
                &live_sample,
                wide_strip,
                now,
            );
            tray.set_title(title);
            let a11y = super::menubar_icon::format_menubar_accessibility_label_at(
                &self.gui.config.menubar_stats,
                &live_sample,
                now,
            );
            tray.set_accessibility_label(a11y);
            updated = true;
        }
        if self.tray_overlays.last_highlighted != Some(self.gui.tray_popover_open) {
            self.tray_overlays.last_highlighted = Some(self.gui.tray_popover_open);
            tray.set_highlighted(self.gui.tray_popover_open);
            updated = true;
        }

        // 2. Update context menu & tooltip only when TrayFingerprint changes.
        let next = TrayFingerprint::from_gui(&self.gui, self.window_visible);
        if !should_sync_tray(&mut self.last_tray_fingerprint, next) {
            return updated;
        }
        tray.set_menu(build_tray_menu(&self.gui, &live_sample));
        tray.set_tooltip(build_tray_tooltip(&self.gui));
        true
    }

    fn drain_tray_events(&mut self, tx: &mut Tx) {
        let mut collected = Vec::new();
        if let Some(rx) = &mut self.tray_rx {
            while let Ok(ev) = rx.try_recv() {
                collected.push(ev);
            }
        }
        for ev in collected {
            match ev {
                TrayEvent::Activate { .. } => {
                    if self.gui.config.tray_popover_enabled {
                        self.tray_overlays
                            .ensure_prewarmed(&self.app_handle, &self.gui);
                        self.tray_overlays.toggle_popover(&mut self.gui);
                        if self.gui.tray_popover_open {
                            self.spawn_popover_refresh_commands();
                        }
                    } else {
                        self.app_handle.open();
                        self.app_handle.focus();
                        self.window_visible = true;
                    }
                }
                TrayEvent::Menu(id) => match id.as_str() {
                    "popover" => {
                        self.tray_overlays
                            .ensure_prewarmed(&self.app_handle, &self.gui);
                        self.tray_overlays.toggle_popover(&mut self.gui);
                        if self.gui.tray_popover_open {
                            self.spawn_popover_refresh_commands();
                        }
                    }
                    "menubar_pause" => {
                        dispatch_live(self, tx, GuiAction::ToggleMenuBarPaused);
                    }
                    other if other.starts_with("mb_style:") => {
                        if let Some(style) =
                            MenuBarWidgetStyle::from_id(&other["mb_style:".len()..])
                        {
                            dispatch_live(self, tx, GuiAction::SetMenuBarWidgetStyle(style));
                        }
                    }
                    other if other.starts_with("mb_mod:") => {
                        if let Some(module) = MenuBarModule::from_id(&other["mb_mod:".len()..]) {
                            dispatch_live(self, tx, GuiAction::ToggleMenuBarModule(module));
                        }
                    }
                    "screen_clean" => {
                        self.tray_overlays
                            .ensure_prewarmed(&self.app_handle, &self.gui);
                        self.tray_overlays.start_screen_clean(&mut self.gui);
                    }
                    "open" => {
                        self.tray_overlays.hide_popover(&mut self.gui);
                        self.app_handle.open();
                        self.app_handle.focus();
                        self.window_visible = true;
                    }
                    "smart_care" => {
                        self.tray_overlays.hide_popover(&mut self.gui);
                        self.app_handle.open();
                        self.app_handle.focus();
                        self.window_visible = true;
                        dispatch_live(self, tx, GuiAction::SmartCareScan);
                    }
                    "restart_update" => {
                        self.tray_overlays.hide_popover(&mut self.gui);
                        dispatch_live(self, tx, GuiAction::RestartAfterUpdate);
                    }
                    "open_update" => {
                        self.tray_overlays.hide_popover(&mut self.gui);
                        self.app_handle.open();
                        self.app_handle.focus();
                        self.window_visible = true;
                        dispatch_live(self, tx, GuiAction::Navigate(GuiSection::Update));
                    }
                    "quit" => {
                        self.cleanup_for_quit();
                        tx.quit();
                    }
                    _ => {}
                },
                TrayEvent::ThemeChanged(dark) => {
                    record_system_dark(dark);
                    self.sync_tray_menu();
                }
                _ => {}
            }
        }
    }

    pub(super) fn refresh_daemon_jobs_async(&self) {
        let Some(ctrl) = self.backend.daemon_control() else {
            return;
        };
        if self
            .tasks
            .daemon_jobs_in_flight
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }
        struct InFlightGuard(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for InFlightGuard {
            fn drop(&mut self) {
                self.0.store(false, std::sync::atomic::Ordering::Release);
            }
        }
        let guard = InFlightGuard(Arc::clone(&self.tasks.daemon_jobs_in_flight));
        let backend = Arc::clone(&self.backend);
        let handle = self.app_handle.clone();
        self.rt_handle.spawn(async move {
            let _in_flight = guard;
            let (status_res, jobs_res) = tokio::join!(
                tokio::time::timeout(DAEMON_JOBS_RPC_TIMEOUT, ctrl.daemon_status()),
                tokio::time::timeout(DAEMON_JOBS_RPC_TIMEOUT, ctrl.list_background_jobs()),
            );
            let status_res = status_res.ok();
            if let Some(Err(err)) = &status_res
                && is_daemon_ipc_disconnect_error(err)
                && !matches!(backend.runtime_info().mode, BackendMode::Daemon { .. })
            {
                let msg = err.to_string();
                handle.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                    let lang = s.gui.active_lang();
                    s.fallback_to_standalone(
                        Some(tr_fmt(
                            lang,
                            "gui_m.tray.disconnected_standalone",
                            &[("msg", &msg)],
                        )),
                        GuiToastLevel::Warn,
                        tx,
                    );
                });
                return;
            }
            let status = status_res.and_then(Result::ok);
            let jobs = jobs_res.ok().and_then(Result::ok).unwrap_or_default();
            handle.update_if(move |s: &mut RuneAppState, _tx: &mut Tx| {
                let status_changed = s.gui.daemon_status != status;
                let jobs_changed = s.gui.background_jobs != jobs;
                if status_changed {
                    s.gui.daemon_status = status;
                }
                if jobs_changed {
                    let prev_jobs = std::mem::take(&mut s.gui.background_jobs);
                    super::notifications::notify_daemon_jobs_if_minimized(s, &prev_jobs, &jobs);
                    s.gui.background_jobs = jobs;
                }
                s.gui.runtime_info = s.tasks.backend.runtime_info();
                let _ = s.sync_tray_menu();
                s.window_visible && (status_changed || jobs_changed)
            });
        });
    }
}

fn load_tray_icon() -> TrayIcon {
    match image::load_from_memory(EMBEDDED_TRAY_PNG) {
        Ok(img) => {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            TrayIcon::rgba(w, h, rgba.into_raw())
        }
        Err(_) => TrayIcon::rgba(0, 0, Vec::new()),
    }
}

/// Tracks the last observed OS appearance (`0 = unknown, 1 = light, 2 = dark`) so menu bar
/// icons render crisp tracks/needles in both macOS Light Mode and Dark Mode.
static LAST_SYSTEM_DARK: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub(super) fn record_system_dark(dark: bool) {
    LAST_SYSTEM_DARK.store(
        if dark { 2 } else { 1 },
        std::sync::atomic::Ordering::Relaxed,
    );
}

fn menubar_dark_bar(gui: &GuiState) -> bool {
    match LAST_SYSTEM_DARK.load(std::sync::atomic::Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => !matches!(gui.active_theme(), broomie_core::ThemeKind::StudioLight),
    }
}

/// Returns the extra slow-cadence hardware/sensor commands needed when `Battery`, `Bluetooth`,
/// or `Sensors` are enabled in the menu bar even while the popover is closed.
pub(super) fn menubar_extra_refresh_commands(
    gui: &GuiState,
    last_poll: Option<Instant>,
    now: Instant,
) -> Vec<CoreCommand> {
    let mb = &gui.config.menubar_stats;
    if mb.paused || !broomie_core::should_show_tray_icon(gui.active_minimize_to_tray(), mb) {
        return Vec::new();
    }
    let needs_hw = mb.is_module_enabled(MenuBarModule::Battery)
        || mb.is_module_enabled(MenuBarModule::Bluetooth);
    let needs_sensors = mb.is_module_enabled(MenuBarModule::Sensors);
    if !needs_hw && !needs_sensors {
        return Vec::new();
    }
    if last_poll.is_some_and(|prev| now.saturating_duration_since(prev) < TRAY_EXTRA_POLL_INTERVAL)
    {
        return Vec::new();
    }
    let mut cmds = Vec::new();
    if needs_hw {
        cmds.push(CoreCommand::SampleHardwareHealth);
    }
    if needs_sensors {
        cmds.push(CoreCommand::SampleDeepSensors);
    }
    cmds
}

fn is_root_or_boot_mount(mount_point: &str) -> bool {
    let trimmed = mount_point.trim();
    if trimmed == "/" {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    upper == "C:\\" || upper == "C:/" || upper == "C:"
}

fn select_menubar_disk(
    disks: &[broomie_core::monitor::DiskStats],
) -> Option<&broomie_core::monitor::DiskStats> {
    disks
        .iter()
        .filter(|d| d.total_bytes > 0)
        .find(|d| is_root_or_boot_mount(&d.mount_point.to_string_lossy()))
        .or_else(|| {
            disks.iter().filter(|d| d.total_bytes > 0).min_by(|a, b| {
                let fa = a.available_bytes as f64 / a.total_bytes as f64;
                let fb = b.available_bytes as f64 / b.total_bytes as f64;
                fa.partial_cmp(&fb).unwrap_or(std::cmp::Ordering::Equal)
            })
        })
}

pub(super) fn build_menubar_live_sample(
    gui: &GuiState,
    dark_bar: bool,
) -> super::menubar_icon::MenuBarLiveSample {
    let res = gui.resources.as_ref();
    let cpu_percent = res.map_or(0.0, |r| r.cpu_total_percent);
    let gpu_percent = res.and_then(|r| r.gpu_usage_percent).or_else(|| {
        gui.deep_sensors
            .as_ref()
            .and_then(|d| d.gpus.iter().find_map(|g| g.busy_percent))
    });
    let mem_percent = res.map_or(0.0, |r| {
        if r.mem_total_bytes > 0 {
            ((r.mem_used_bytes as f64 / r.mem_total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
        } else {
            0.0
        }
    });
    let disk_used_percent = res.and_then(|r| {
        select_menubar_disk(&r.disks).map(|d| {
            let used = d.total_bytes.saturating_sub(d.available_bytes);
            ((used as f64 / d.total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
        })
    });
    let (battery_percent, battery_charging) = gui
        .hardware_health
        .as_ref()
        .and_then(|h| h.battery.as_ref())
        .filter(|b| b.present)
        .map_or((None, false), |b| (b.percent, b.charging));
    let cpu_temp_c = res.and_then(|r| r.cpu_temp_celsius).or_else(|| {
        gui.deep_sensors
            .as_ref()
            .and_then(|d| d.apple_silicon.as_ref().and_then(|a| a.cpu_temp_celsius))
    });
    // Use the lowest connected Bluetooth device battery % so a low accessory is never masked.
    let bluetooth_avg_percent = gui.hardware_health.as_ref().and_then(|hw| {
        hw.bluetooth_batteries
            .iter()
            .filter_map(|b| b.battery_percent)
            .min()
            .map(|p| p.min(100))
    });

    let needs_histories = gui.config.menubar_stats.widget_style == MenuBarWidgetStyle::Sparkline;
    let tail = |src: &std::collections::VecDeque<f32>| -> Vec<f32> {
        if !needs_histories {
            return Vec::new();
        }
        let skip = src.len().saturating_sub(16);
        src.iter().skip(skip).copied().collect()
    };

    super::menubar_icon::MenuBarLiveSample {
        cpu_percent,
        gpu_percent,
        mem_percent,
        disk_used_percent,
        net_rx_bps: res.map_or(0.0, |r| r.net_rx_bytes_per_sec),
        net_tx_bps: res.map_or(0.0, |r| r.net_tx_bytes_per_sec),
        battery_percent,
        battery_charging,
        cpu_temp_c,
        bluetooth_avg_percent,
        cpu_history: tail(&gui.cpu_history),
        mem_history: tail(&gui.mem_history),
        net_history: tail(&gui.net_rx_history),
        dark_bar,
    }
}

fn popover_refresh_commands(
    gui: &GuiState,
    last_extra: Option<Instant>,
    now: Instant,
) -> (Vec<CoreCommand>, bool, bool) {
    let mut cmds = vec![
        CoreCommand::SampleProcessNetwork { top: 10 },
        CoreCommand::GetNetworkUsage,
    ];
    let need_extra = last_extra
        .is_none_or(|prev| now.saturating_duration_since(prev) >= Duration::from_secs(30));
    let need_public_ip = gui.config.menubar_stats.show_public_ip
        && !gui.public_ip_refreshing
        && (need_extra || gui.public_ip_updated_at.is_none());
    if need_extra {
        cmds.push(CoreCommand::SampleHardwareHealth);
        cmds.push(CoreCommand::SampleDeepSensors);
        cmds.push(CoreCommand::SampleNetworkContext);
    }
    (cmds, need_extra, need_public_ip)
}

fn extend_unique_popover_commands(dst: &mut Vec<CoreCommand>, extra: Vec<CoreCommand>) {
    for cmd in extra {
        let dup = matches!(cmd, CoreCommand::SampleProcessNetwork { .. })
            && dst
                .iter()
                .any(|c| matches!(c, CoreCommand::SampleProcessNetwork { .. }));
        if !dup {
            dst.push(cmd);
        }
    }
}

impl RuneAppState {
    fn spawn_public_ip_probe_if_needed(&mut self, needed: bool) {
        if !needed || self.gui.public_ip_refreshing {
            return;
        }
        if self.tasks.try_spawn_commands(
            TaskSlot::MonitorProbe,
            vec![CoreCommand::SamplePublicIp { force: false }],
            SpawnPolicy::IgnoreIfRunning,
            &[],
        ) == SpawnOutcome::Spawned
        {
            self.gui.public_ip_refreshing = true;
        }
    }

    fn spawn_popover_refresh_commands(&mut self) {
        let now = Instant::now();
        let (extra, need_extra, need_public_ip) =
            popover_refresh_commands(&self.gui, self.tray_overlays.last_menubar_extra_poll, now);
        let mut cmds = vec![CoreCommand::SampleResources];
        cmds.extend(extra);
        let outcome = self.tasks.try_spawn_commands(
            TaskSlot::MonitorTick,
            cmds,
            SpawnPolicy::IgnoreIfRunning,
            &[],
        );
        if need_extra && outcome == SpawnOutcome::Spawned {
            self.tray_overlays.last_menubar_extra_poll = Some(now);
        }
        self.spawn_public_ip_probe_if_needed(need_public_ip);
        self.sync_task_state();
    }
}

fn build_tray_tooltip(gui: &GuiState) -> String {
    format_tray_tooltip(gui)
}

fn build_tray_menu(
    gui: &GuiState,
    sample: &super::menubar_icon::MenuBarLiveSample,
) -> Vec<TrayItem> {
    let summary = format_tray_menu_summary(gui);
    let lang = gui.active_lang();
    let mb = &gui.config.menubar_stats;
    let mut items = Vec::new();
    if let Some(applied) = &gui.last_update_apply {
        items.push(TrayItem::action(
            "restart_update",
            tr_fmt(
                lang,
                "tray.restart_to_update",
                &[("version", &applied.new_version)],
            ),
        ));
        items.push(TrayItem::Separator);
    } else if let Some(upd) = &gui.update_check
        && upd.update_available
        && !gui.config.is_update_version_skipped(&upd.latest_version)
    {
        items.push(TrayItem::action(
            "open_update",
            tr_fmt(
                lang,
                "tray.update_available",
                &[("version", &upd.latest_version)],
            ),
        ));
        items.push(TrayItem::Separator);
    }

    let live_line = format!(
        "CPU {:.0}% · RAM {:.0}% · ↓{} ↑{}",
        sample.cpu_percent,
        sample.mem_percent,
        mb.network_speed_unit.format_compact(sample.net_rx_bps),
        mb.network_speed_unit.format_compact(sample.net_tx_bps),
    );
    let style_items: Vec<TrayItem> = MenuBarWidgetStyle::ALL
        .iter()
        .map(|s| {
            TrayItem::check(
                format!("mb_style:{}", s.id()),
                tr(lang, s.i18n_key()),
                mb.widget_style == *s,
            )
        })
        .collect();
    let mod_items: Vec<TrayItem> = MenuBarModule::ALL
        .iter()
        .map(|m| {
            TrayItem::check(
                format!("mb_mod:{}", m.id()),
                tr(lang, m.i18n_key()),
                mb.is_module_enabled(*m),
            )
        })
        .collect();

    items.extend([
        TrayItem::action("status_live_stats", live_line).enabled(false),
        TrayItem::action("status_health", summary.health_text).enabled(false),
        TrayItem::action("status_reclaimed_30d", summary.reclaimed_30d_text).enabled(false),
    ]);
    if let Some(low_disk) = summary.low_disk_text {
        items.push(TrayItem::action("status_low_disk", low_disk).enabled(false));
    }
    items.extend([
        TrayItem::action("status_daemon", summary.daemon_text).enabled(false),
        TrayItem::action("status_sentinel", summary.sentinel_text).enabled(false),
        TrayItem::Separator,
        TrayItem::check(
            "menubar_pause",
            tr(lang, "menubar.action.pause_live"),
            mb.paused,
        ),
        TrayItem::submenu(tr(lang, "menubar.style.title"), style_items),
        TrayItem::submenu(tr(lang, "menubar.modules.title"), mod_items),
        TrayItem::Separator,
        TrayItem::action("popover", tr(lang, "tray.popover.title")),
        TrayItem::action("screen_clean", tr(lang, "tray.popover.screen_clean_btn")),
        TrayItem::action("open", summary.open_label),
        TrayItem::action("smart_care", summary.smart_care_label),
        TrayItem::Separator,
        TrayItem::action("quit", summary.quit_label),
    ]);
    items
}

fn surface_file_dialog_error(app: &mut RuneAppState, title: &str, detail: &str, tx: &mut Tx) {
    let entry = app.gui.make_diagnostic(
        DiagnosticLevel::Error,
        "broomie_gui::dialog",
        format!("{title}: {detail}"),
        None,
    );
    app.gui.push_diagnostic(entry, true);
    app.gui
        .push_toast(GuiToastLevel::Error, title, detail.to_string(), None);
    schedule_toast_prune(&app.gui, tx);
}

/// Returns the contextual search widget key that `⌘F` / `Ctrl+F` focuses for the active view.
pub(crate) fn contextual_search_focus_key(gui: &GuiState) -> Option<&'static str> {
    match gui.section {
        GuiSection::AppsStartup => match gui.apps_subview {
            AppsSubView::Uninstaller => Some("apps-search-input"),
            AppsSubView::Orphans => Some("orphans-search-input"),
            _ => None,
        },
        GuiSection::Optimize => Some("opt-search-input"),
        GuiSection::Recovery => match gui.recovery.sub_tab {
            RecoverySubTab::TrashUndo => Some("recovery-trash-search"),
            RecoverySubTab::DeepScan => Some("recovery-cand-search"),
            _ => Some("header-search-input"),
        },
        GuiSection::Monitor => match gui.monitor_subview {
            crate::state::MonitorSubView::Processes => Some("monitor-port-filter-input"),
            _ => None,
        },
        GuiSection::Cleaner
        | GuiSection::DevCaches
        | GuiSection::Disk
        | GuiSection::Agents
        | GuiSection::Logs => Some("header-search-input"),
        GuiSection::Dashboard
        | GuiSection::Schedules
        | GuiSection::JunkRadar
        | GuiSection::Settings
        | GuiSection::Update
        | GuiSection::About => None,
    }
}

fn has_blocking_modal_or_drawer(g: &GuiState) -> bool {
    g.confirm_modal.is_some()
        || g.running_apps_modal.is_some()
        || g.update_available_modal.is_some()
        || g.elevation_prompt.is_some()
        || g.onboarding_open
        || g.jobs_drawer_open
        || g.log_detail_modal_open
        || g.supported_agents_catalog_open
        || g.triggers_modal_open
        || g.recovery.evacuation_wizard_open
}

fn is_bare_question_mark(ev: &KeyEvent) -> bool {
    !ev.mods.ctrl
        && !ev.mods.alt
        && !ev.mods.logo
        && matches!(&ev.key, rune::Key::Text(s) if s == "?")
}

struct ParsedChords {
    mod_p: Option<Chord>,
    mod_k: Option<Chord>,
    mod_f: Option<Chord>,
    mod_shift_r: Option<Chord>,
    mod_comma: Option<Chord>,
    mod_r: Option<Chord>,
    mod_eq: Option<Chord>,
    mod_plus: Option<Chord>,
    mod_minus: Option<Chord>,
    mod_0: Option<Chord>,
    up: Option<Chord>,
    down: Option<Chord>,
    left: Option<Chord>,
    right: Option<Chord>,
    enter: Option<Chord>,
    escape: Option<Chord>,
    space: Option<Chord>,
    backspace: Option<Chord>,
    key_j: Option<Chord>,
    key_k: Option<Chord>,
    mod_digits: [Option<Chord>; 9],
}

fn chord_matches(chord: &Option<Chord>, ev: &KeyEvent, tx: &Tx) -> bool {
    chord.as_ref().is_some_and(|c| c.matches_tx(ev, tx))
}

fn parsed_chords() -> &'static ParsedChords {
    static CHORDS: std::sync::LazyLock<ParsedChords> = std::sync::LazyLock::new(|| {
        let p = |spec: &str| Chord::parse(spec).ok();
        ParsedChords {
            mod_p: p("mod+p"),
            mod_k: p("mod+k"),
            mod_f: p("mod+f"),
            mod_shift_r: p("mod+shift+r"),
            mod_comma: p("mod+,"),
            mod_r: p("mod+r"),
            mod_eq: p("mod+="),
            mod_plus: p("mod++"),
            mod_minus: p("mod+-"),
            mod_0: p("mod+0"),
            up: p("up"),
            down: p("down"),
            left: p("left"),
            right: p("right"),
            enter: p("enter"),
            escape: p("escape"),
            space: p("space"),
            backspace: p("backspace"),
            key_j: p("j"),
            key_k: p("k"),
            mod_digits: [
                p("mod+1"),
                p("mod+2"),
                p("mod+3"),
                p("mod+4"),
                p("mod+5"),
                p("mod+6"),
                p("mod+7"),
                p("mod+8"),
                p("mod+9"),
            ],
        }
    });
    &CHORDS
}

pub(crate) fn handle_key_capture<S: GuiHost>(
    host: &mut S,
    ev: &KeyEvent,
    tx: &mut Tx,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> bool {
    let chords = parsed_chords();
    let blocking_modal_or_drawer = has_blocking_modal_or_drawer(host.gui());
    if !blocking_modal_or_drawer
        && (chord_matches(&chords.mod_p, ev, tx) || chord_matches(&chords.mod_k, ev, tx))
    {
        dispatch(host, tx, GuiAction::ToggleCommandPalette);
        return true;
    }
    if rune_kit::shell::is_sidebar_toggle(ev) {
        host.gui_mut().widgets.sidebar_pane.toggle();
        return true;
    }
    if ev.is_command('i') && ev.mods.alt {
        dispatch(host, tx, GuiAction::ToggleInspector);
        return true;
    }
    if !blocking_modal_or_drawer
        && !host.gui().command_palette.open
        && !host.gui().shortcuts_modal_open
    {
        if chord_matches(&chords.mod_f, ev, tx) {
            if let Some(target_key) = contextual_search_focus_key(host.gui()) {
                tx.focus(target_key, true);
            } else {
                dispatch(host, tx, GuiAction::ToggleCommandPalette);
            }
            return true;
        }
        if chord_matches(&chords.mod_shift_r, ev, tx) {
            dispatch(host, tx, GuiAction::Navigate(GuiSection::Recovery));
            return true;
        }
        if chord_matches(&chords.mod_comma, ev, tx) {
            dispatch(host, tx, GuiAction::Navigate(GuiSection::Settings));
            return true;
        }
        if chord_matches(&chords.mod_r, ev, tx) {
            dispatch(host, tx, GuiAction::RefreshActiveSection);
            return true;
        }
        if chord_matches(&chords.mod_eq, ev, tx) || chord_matches(&chords.mod_plus, ev, tx) {
            dispatch(host, tx, GuiAction::StepUiFontScale(1));
            return true;
        }
        if chord_matches(&chords.mod_minus, ev, tx) {
            dispatch(host, tx, GuiAction::StepUiFontScale(-1));
            return true;
        }
        if chord_matches(&chords.mod_0, ev, tx) {
            dispatch(host, tx, GuiAction::ResetUiFontScale);
            return true;
        }
    }

    if host.gui().command_palette.open {
        if chord_matches(&chords.up, ev, tx) {
            dispatch(host, tx, GuiAction::CommandPaletteMove(-1));
            return true;
        }
        if chord_matches(&chords.down, ev, tx) {
            dispatch(host, tx, GuiAction::CommandPaletteMove(1));
            return true;
        }
        if chord_matches(&chords.enter, ev, tx) {
            dispatch(host, tx, GuiAction::CommandPaletteActivate);
            return true;
        }
    }

    if chord_matches(&chords.escape, ev, tx) {
        let g = host.gui();
        if g.confirm_modal.is_some() {
            dispatch(host, tx, GuiAction::ConfirmModalCancel);
            return true;
        }
        if g.running_apps_modal.is_some() {
            dispatch(host, tx, GuiAction::RunningAppsCancel);
            return true;
        }
        if g.update_available_modal.is_some() {
            dispatch(host, tx, GuiAction::RemindLaterUpdatePopup);
            return true;
        }
        if let Some(prompt) = &g.elevation_prompt {
            if !prompt.submitting {
                dispatch(host, tx, GuiAction::CancelElevation);
            }
            return true;
        }
        if g.quick_look.is_some() {
            dispatch(host, tx, GuiAction::CloseQuickLook);
            return true;
        }
        if g.shortcuts_modal_open {
            dispatch(host, tx, GuiAction::CloseShortcutsModal);
            return true;
        }
        if g.command_palette.open {
            dispatch(host, tx, GuiAction::CloseCommandPalette);
            return true;
        }
        if g.onboarding_open {
            dispatch(host, tx, GuiAction::SkipOnboarding);
            return true;
        }
        if g.jobs_drawer_open {
            dispatch(host, tx, GuiAction::CloseJobsDrawer);
            return true;
        }
        if g.log_detail_modal_open {
            dispatch(host, tx, GuiAction::CloseLogDetailModal);
            return true;
        }
        if g.supported_agents_catalog_open {
            dispatch(host, tx, GuiAction::CloseSupportedAgentsCatalog);
            return true;
        }
        if g.triggers_modal_open {
            dispatch(host, tx, GuiAction::ToggleTriggersModal(false));
            return true;
        }
        if g.recovery.evacuation_wizard_open {
            dispatch(host, tx, GuiAction::ToggleEvacuationWizard(false));
            return true;
        }
        if g.active_filter_menu.is_some() {
            dispatch(host, tx, GuiAction::CloseFilterMenu);
            return true;
        }
        if g.dev_settings_popover_open {
            dispatch(host, tx, GuiAction::CloseDevSettingsPopover);
            return true;
        }
        if g.drag_drop_hover {
            dispatch(host, tx, GuiAction::SetDragDropHover(false));
            return true;
        }
        if g.section.supports_inspector() && g.widgets.inspector_pane.is_open() {
            dispatch(host, tx, GuiAction::ToggleInspector);
            return true;
        }
    }

    // `⌘1..9` (`Ctrl+1..9` on Linux/Windows) switch directly among the top 9 sidebar sections.
    if !has_blocking_modal_or_drawer(host.gui())
        && !host.gui().command_palette.open
        && !host.gui().shortcuts_modal_open
    {
        for (idx, &section) in GuiSection::PRIMARY_SHORTCUT_SECTIONS.iter().enumerate() {
            if let Some(chord) = chords.mod_digits.get(idx)
                && chord_matches(chord, ev, tx)
            {
                dispatch(host, tx, GuiAction::Navigate(section));
                return true;
            }
        }
    }

    // Text-input safe bare shortcuts (`?`, `j`/`k`, `Space`, `Enter`, `Backspace`).
    if tx.text_focused() {
        return false;
    }

    let g = host.gui();
    if is_bare_question_mark(ev) && !has_blocking_modal_or_drawer(g) && !g.command_palette.open {
        dispatch(host, tx, GuiAction::ToggleShortcutsModal);
        return true;
    }

    let no_overlay_blocking =
        !has_blocking_modal_or_drawer(g) && !g.command_palette.open && !g.shortcuts_modal_open;
    if !no_overlay_blocking {
        return false;
    }

    if chord_matches(&chords.key_j, ev, tx) {
        dispatch(host, tx, GuiAction::KeyboardNavMove(1));
        return true;
    }
    if chord_matches(&chords.key_k, ev, tx) {
        dispatch(host, tx, GuiAction::KeyboardNavMove(-1));
        return true;
    }
    if chord_matches(&chords.space, ev, tx) {
        if g.section == GuiSection::Disk
            && (matches!(
                g.disk_subview,
                DiskSubView::SpaceLens | DiskSubView::LargeOld
            ) || (g.disk_subview == DiskSubView::Duplicates
                && g.dupes_mode == crate::state::DupesMode::Media))
        {
            dispatch(host, tx, GuiAction::ToggleSpacebarQuickLook);
        } else {
            dispatch(host, tx, GuiAction::KeyboardNavToggle);
        }
        return true;
    }
    if chord_matches(&chords.enter, ev, tx) {
        dispatch(host, tx, GuiAction::KeyboardNavActivate);
        return true;
    }
    if chord_matches(&chords.backspace, ev, tx)
        && g.section == GuiSection::Disk
        && g.disk_subview == DiskSubView::SpaceLens
        && !g.disk_breadcrumb.is_empty()
    {
        dispatch(host, tx, GuiAction::KeyboardNavBack);
        return true;
    }

    if g.section == GuiSection::Disk
        && g.disk_subview == DiskSubView::SpaceLens
        && g.disk_view_mode == SpaceLensViewMode::MillerColumns
    {
        if chord_matches(&chords.up, ev, tx) {
            dispatch(host, tx, GuiAction::MillerMoveRow(-1));
            return true;
        }
        if chord_matches(&chords.down, ev, tx) {
            dispatch(host, tx, GuiAction::MillerMoveRow(1));
            return true;
        }
        if chord_matches(&chords.left, ev, tx) {
            dispatch(host, tx, GuiAction::MillerMoveColumn(-1));
            return true;
        }
        if chord_matches(&chords.right, ev, tx) {
            dispatch(host, tx, GuiAction::MillerMoveColumn(1));
            return true;
        }
    }

    false
}

pub(super) fn handle_global_key_capture(s: &mut RuneAppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    handle_key_capture(s, ev, tx, dispatch_live)
}

pub(super) fn poll_app_state(s: &mut RuneAppState, _elapsed_secs: f64, tx: &mut Tx) -> bool {
    let mut changed = false;
    s.drain_tray_events(tx);
    if s.tray.is_some()
        && s.tray_overlays.last_menubar_dark_bar != Some(menubar_dark_bar(&s.gui))
        && s.sync_tray_menu()
    {
        changed = true;
    }

    if s.window_visible
        && s.gui.section == GuiSection::AppsStartup
        && s.gui.apps_subview == AppsSubView::Uninstaller
        && !s.gui.installed_apps.is_empty()
    {
        s.tasks.enqueue_visible_app_icons_if_dirty(&mut s.gui);
    }
    if s.tasks.drain_app_icon_results(&mut s.gui) {
        changed = true;
    }

    if drain_live_diagnostics_from_store(&mut s.gui, global_diagnostics(), s.tasks.last_diag_id()) {
        changed = true;
    }

    let now_ms = now_epoch_ms();
    if s.gui.prune_expired_toasts(now_ms) {
        changed = true;
    }
    schedule_toast_prune(&s.gui, tx);

    if s.gui.pending_irreversible_countdown.is_some() {
        dispatch_live(s, tx, GuiAction::TickIrreversibleCountdown);
        changed = true;
        if s.gui.pending_irreversible_countdown.is_some() {
            tx.wake_after_key(WAKE_COUNTDOWN, Duration::from_millis(200));
        } else {
            tx.cancel_wake(WAKE_COUNTDOWN);
        }
    } else {
        tx.cancel_wake(WAKE_COUNTDOWN);
    }

    if s.window_visible
        && s.gui.section == GuiSection::Disk
        && s.gui.disk_subview == DiskSubView::Duplicates
        && s.gui.dupes_mode == DupesMode::Media
        && s.gui.visible_media_thumbnails_need_load()
    {
        dispatch_live(s, tx, GuiAction::LoadVisibleMediaThumbnails);
        changed = true;
    }

    let now = Instant::now();
    let is_live_section = is_live_poll_section(s.gui.section);
    let overlay_plan = overlay_poll_plan_with_pubsub(&s.gui, s.tray_overlays.daemon_pubsub_active);
    let popover_active = s.gui.tray_popover_open && !s.gui.config.menubar_stats.paused;
    let mut overlay_satisfied_by_live = false;
    let mut extra_satisfied = false;
    let mut monitor_tick_attempted = false;
    let mut live_ran = false;
    if s.window_visible && s.gui.monitor_live && is_live_section {
        live_ran = true;
        let poll_interval = live_section_poll_interval(&s.gui);
        if now.duration_since(s.last_live_poll) >= poll_interval {
            let mut cmds = live_section_poll_commands(&s.gui);
            let mut satisfied_overlay = false;
            if let Some((_, ref ov_cmd)) = overlay_plan {
                let wants_full = matches!(ov_cmd, CoreCommand::SampleResources);
                if let Some(pos) = cmds.iter().position(|c| {
                    matches!(
                        c,
                        CoreCommand::SampleResources | CoreCommand::SampleResourcesLite
                    )
                }) {
                    if wants_full {
                        cmds[pos] = CoreCommand::SampleResources;
                    }
                    satisfied_overlay = true;
                } else {
                    cmds.push(ov_cmd.clone());
                    satisfied_overlay = true;
                }
            }
            let mut added_extra = false;
            let mut need_public_ip = false;
            if popover_active {
                let (pop_cmds, need_extra, want_ip) =
                    popover_refresh_commands(&s.gui, s.tray_overlays.last_menubar_extra_poll, now);
                extend_unique_popover_commands(&mut cmds, pop_cmds);
                added_extra = need_extra;
                need_public_ip = want_ip;
            } else if !s.gui.tray_popover_open && s.tray.is_some() {
                let extra = menubar_extra_refresh_commands(
                    &s.gui,
                    s.tray_overlays.last_menubar_extra_poll,
                    now,
                );
                if !extra.is_empty() {
                    added_extra = true;
                    cmds.extend(extra);
                }
            }
            let wants_net = popover_active
                || (s.gui.section == GuiSection::Monitor
                    && s.gui.monitor_subview == MonitorSubView::Network);
            if wants_net
                && !should_poll_process_network(s.tasks.last_network_poll, poll_interval, now)
            {
                cmds.retain(|c| !matches!(c, CoreCommand::SampleProcessNetwork { .. }));
            }
            let spawned_net = cmds
                .iter()
                .any(|c| matches!(c, CoreCommand::SampleProcessNetwork { .. }));
            monitor_tick_attempted = true;
            let outcome = s.tasks.try_spawn_commands(
                TaskSlot::MonitorTick,
                cmds,
                SpawnPolicy::IgnoreIfRunning,
                &[],
            );
            if outcome == SpawnOutcome::Spawned {
                s.last_live_poll = now;
                if satisfied_overlay {
                    s.tray_overlays.last_overlay_poll = Some(now);
                    overlay_satisfied_by_live = true;
                }
                if added_extra {
                    s.tray_overlays.last_menubar_extra_poll = Some(now);
                    extra_satisfied = true;
                }
                if spawned_net {
                    s.tasks.last_network_poll = Some(now);
                }
            }
            s.spawn_public_ip_probe_if_needed(need_public_ip);
            if s.gui.section == GuiSection::Monitor
                && s.gui.monitor_subview == MonitorSubView::Processes
                && s.gui.widgets.inspector_pane.is_open()
                && let Some(pid) = s.gui.selected_process_pid
            {
                let _ = s.tasks.try_spawn_commands(
                    TaskSlot::MonitorProcessInspect,
                    vec![CoreCommand::InspectProcessDetail { pid }],
                    SpawnPolicy::IgnoreIfRunning,
                    &[],
                );
            }
            s.sync_task_state();
        }
    }
    if !overlay_satisfied_by_live && let Some((poll_interval, poll_cmd)) = overlay_plan {
        let due = s
            .tray_overlays
            .last_overlay_poll
            .is_none_or(|prev| now.duration_since(prev) >= poll_interval);
        if due {
            let mut cmds = vec![poll_cmd];
            let mut added_extra = false;
            let mut need_public_ip = false;
            if popover_active {
                let (pop_cmds, need_extra, want_ip) =
                    popover_refresh_commands(&s.gui, s.tray_overlays.last_menubar_extra_poll, now);
                extend_unique_popover_commands(&mut cmds, pop_cmds);
                added_extra = need_extra;
                need_public_ip = want_ip;
            } else if !s.gui.tray_popover_open && s.tray.is_some() {
                let extra = menubar_extra_refresh_commands(
                    &s.gui,
                    s.tray_overlays.last_menubar_extra_poll,
                    now,
                );
                if !extra.is_empty() {
                    added_extra = true;
                    cmds.extend(extra);
                }
            }
            if popover_active
                && !should_poll_process_network(s.tasks.last_network_poll, poll_interval, now)
            {
                cmds.retain(|c| !matches!(c, CoreCommand::SampleProcessNetwork { .. }));
            }
            let spawned_net = cmds
                .iter()
                .any(|c| matches!(c, CoreCommand::SampleProcessNetwork { .. }));
            monitor_tick_attempted = true;
            let outcome = s.tasks.try_spawn_commands(
                TaskSlot::MonitorTick,
                cmds,
                SpawnPolicy::IgnoreIfRunning,
                &[],
            );
            if outcome == SpawnOutcome::Spawned {
                s.tray_overlays.last_overlay_poll = Some(now);
                if !live_ran {
                    s.last_live_poll = now;
                }
                if added_extra {
                    s.tray_overlays.last_menubar_extra_poll = Some(now);
                    extra_satisfied = true;
                }
                if spawned_net {
                    s.tasks.last_network_poll = Some(now);
                }
            }
            s.spawn_public_ip_probe_if_needed(need_public_ip);
            s.sync_task_state();
        }
    } else if !live_ran
        && !s.window_visible
        && s.tray.is_some()
        && !s.tray_overlays.daemon_pubsub_active
        && now.duration_since(s.last_tray_poll) >= TRAY_POLL_INTERVAL
    {
        let include_analytics = should_fetch_tray_analytics(&s.gui, now);
        let mut cmds = hidden_tray_poll_commands(include_analytics);
        let mut added_extra = false;
        if !s.gui.tray_popover_open {
            let extra = menubar_extra_refresh_commands(
                &s.gui,
                s.tray_overlays.last_menubar_extra_poll,
                now,
            );
            if !extra.is_empty() {
                added_extra = true;
                cmds.extend(extra);
            }
        }
        monitor_tick_attempted = true;
        let outcome = s.tasks.try_spawn_commands(
            TaskSlot::MonitorTick,
            cmds,
            SpawnPolicy::IgnoreIfRunning,
            &[],
        );
        if outcome == SpawnOutcome::Spawned {
            s.last_tray_poll = now;
            if added_extra {
                s.tray_overlays.last_menubar_extra_poll = Some(now);
                extra_satisfied = true;
            }
            if include_analytics {
                s.gui.last_space_reclaimed_fetch = Some(now);
                s.gui.tray_analytics_dirty = false;
            }
        }
        s.sync_task_state();
    }
    if !extra_satisfied && !s.gui.tray_popover_open && s.tray.is_some() {
        let extra =
            menubar_extra_refresh_commands(&s.gui, s.tray_overlays.last_menubar_extra_poll, now);
        if !extra.is_empty() {
            let outcome = s.tasks.try_spawn_commands(
                TaskSlot::MonitorTick,
                extra,
                SpawnPolicy::IgnoreIfRunning,
                &[],
            );
            if outcome == SpawnOutcome::Spawned {
                s.tray_overlays.last_menubar_extra_poll = Some(now);
            }
            s.sync_task_state();
        }
    } else if popover_active
        && !monitor_tick_attempted
        && !extra_satisfied
        && s.tray_overlays
            .last_menubar_extra_poll
            .is_none_or(|prev| now.saturating_duration_since(prev) >= Duration::from_secs(30))
    {
        s.spawn_popover_refresh_commands();
    }
    sync_live_or_tray_wakes(s, tx, now);

    changed |= s.maybe_spawn_automatic_update_check(now);

    if s.tray_overlays.should_sync_in_poll(&s.gui) {
        s.tray_overlays.sync_from_gui(&s.gui);
    }

    if should_track_resources_fp(s.window_visible, s.gui.section) {
        let res_fp = s.gui.resources_fingerprint();
        if res_fp != s.gui.last_resources_fp {
            s.gui.last_resources_fp = res_fp;
            changed = true;
        }
    }
    if should_track_agents_fp(s.window_visible, s.gui.section) {
        let agents_fp = s.gui.agents_fingerprint();
        if agents_fp != s.gui.last_agents_fp {
            s.gui.last_agents_fp = agents_fp;
            changed = true;
        }
    }
    if should_track_process_network_fp(s.window_visible, s.gui.section, s.gui.monitor_subview) {
        let net_fp = s.gui.process_network_fingerprint();
        if net_fp != s.gui.last_network_fp {
            s.gui.last_network_fp = net_fp;
            changed = true;
        }
    }

    let now_ms = now_epoch_ms();
    if s.gui.prune_expired_completed_job(now_ms) {
        changed = true;
    }

    if s.window_visible {
        let has_active_work = s.gui.active_jobs_and_tasks_count() > 0 || s.gui.update_applying;
        if s.gui.jobs_drawer_open || has_active_work {
            let poll_interval = if s.tray_overlays.daemon_pubsub_active {
                JOBS_DRAWER_PUBSUB_POLL_INTERVAL
            } else {
                JOBS_DRAWER_POLL_INTERVAL
            };
            if now.duration_since(s.tasks.last_jobs_poll) >= poll_interval {
                s.tasks.last_jobs_poll = now;
                s.refresh_daemon_jobs_async();
            }
            if has_active_work {
                let elapsed_sec = now_ms / 1000;
                if elapsed_sec != s.gui.last_progress_elapsed_sec {
                    s.gui.last_progress_elapsed_sec = elapsed_sec;
                    changed = true;
                }
                tx.wake_after_key(WAKE_JOBS_DRAWER, JOBS_DRAWER_TICK_INTERVAL);
            } else if s.gui.jobs_drawer_open {
                let remaining = remaining_poll_delay(s.tasks.last_jobs_poll, poll_interval, now);
                tx.wake_after_key(WAKE_JOBS_DRAWER, remaining);
            }
        } else {
            tx.cancel_wake(WAKE_JOBS_DRAWER);
        }
        if let Some(notice) = &s.gui.last_completed_job {
            let remaining_ms = notice.expires_at_ms.saturating_sub(now_ms);
            if remaining_ms > 0 {
                tx.wake_after_key(WAKE_COMPLETED_NOTICE, Duration::from_millis(remaining_ms));
            } else {
                tx.cancel_wake(WAKE_COMPLETED_NOTICE);
            }
        } else {
            tx.cancel_wake(WAKE_COMPLETED_NOTICE);
        }
    } else {
        tx.cancel_wake(WAKE_JOBS_DRAWER);
        tx.cancel_wake(WAKE_COMPLETED_NOTICE);
    }

    changed
}

fn apply_daemon_push_to_app(s: &mut RuneAppState, tx: &mut Tx, event: DaemonEvent) {
    let is_toast_event = matches!(
        event,
        DaemonEvent::TriggerAlert { .. } | DaemonEvent::SmartHealthTransition { .. }
    );
    if !s.gui.apply_daemon_push_event(event) {
        return;
    }
    if is_toast_event {
        schedule_toast_prune(&s.gui, tx);
    }
    if s.tray_overlays.should_sync_in_poll(&s.gui) {
        s.tray_overlays.sync_from_gui(&s.gui);
    }
    s.sync_tray_menu();
}

pub(super) fn handle_pick_folder(s: &mut RuneAppState, tx: &mut Tx, target: FolderPickTarget) {
    let opts = FileDialogOptions {
        title: tr(s.gui.active_lang(), "picker.choose_folder").to_string(),
        directory: Some(s.home_dir.clone()),
        ..Default::default()
    };
    tx.open_folder(
        opts,
        move |app: &mut RuneAppState, res, inner_tx: &mut Tx| match res {
            Ok(Some(path)) => match target {
                FolderPickTarget::DiskRoot => {
                    dispatch_live(app, inner_tx, GuiAction::SetDiskRoot(path));
                    dispatch_live(app, inner_tx, GuiAction::ScanDiskRoot);
                }
                FolderPickTarget::ExternalVolume => {
                    dispatch_live(app, inner_tx, GuiAction::SetExternalVolumeRoot(path));
                    dispatch_live(app, inner_tx, GuiAction::ScanExternalVolume);
                }
                FolderPickTarget::SettingsExclude => {
                    dispatch_live(
                        app,
                        inner_tx,
                        GuiAction::AddExcludePattern(path.to_string_lossy().into_owned()),
                    );
                }
                FolderPickTarget::SlimRoot => {
                    dispatch_live(app, inner_tx, GuiAction::SetSlimRoot(path));
                    dispatch_live(app, inner_tx, GuiAction::ScanUniversalApps);
                }
                FolderPickTarget::RecoveryTrashDest => {
                    dispatch_live(
                        app,
                        inner_tx,
                        GuiAction::SetRecoveryTrashRestoreDest(Some(path)),
                    );
                }
                FolderPickTarget::RecoverySnapshotDest => {
                    dispatch_live(
                        app,
                        inner_tx,
                        GuiAction::SetRecoverySnapshotRestoreDest(Some(path)),
                    );
                }
                FolderPickTarget::RecoveryExportDest => {
                    dispatch_live(app, inner_tx, GuiAction::SetRecoveryExportDest(path));
                }
                FolderPickTarget::HygieneRoot => {
                    dispatch_live(app, inner_tx, GuiAction::SetHygieneScanRoot(path));
                }
                FolderPickTarget::WipeFreeDir => {
                    dispatch_live(app, inner_tx, GuiAction::SetWipeFreeTargetDir(path));
                }
                FolderPickTarget::RecoveryAcrOutputDir => {
                    dispatch_live(app, inner_tx, GuiAction::SetAcrOutputDir(Some(path)));
                }
                FolderPickTarget::EmergencyEvacuationDest => {
                    dispatch_live(app, inner_tx, GuiAction::SetEvacuationDestDir(Some(path)));
                }
                FolderPickTarget::SsdBenchmarkDir => {
                    dispatch_live(
                        app,
                        inner_tx,
                        GuiAction::ProbeSmartStoryAndBenchmark {
                            run_benchmark: true,
                            benchmark_dir: Some(path),
                        },
                    );
                }
            },
            Ok(None) => {}
            Err(err) => {
                let title = tr(app.gui.active_lang(), "gui_m.dialog.folder_picker_failed");
                surface_file_dialog_error(app, title, &err.to_string(), inner_tx);
            }
        },
    );
}

pub(super) fn handle_pick_file(s: &mut RuneAppState, tx: &mut Tx, target: FilePickTarget) {
    let lang = s.gui.active_lang();
    let mut opts = FileDialogOptions {
        title: tr(lang, "recovery.scan.choose_image").to_string(),
        directory: Some(s.home_dir.clone()),
        ..Default::default()
    };
    match target {
        FilePickTarget::RecoveryDiskImageSource => {
            opts = opts.filter(
                tr(lang, "gui_m.dialog.filter_disk_images"),
                &["img", "raw", "dd", "iso", "bin"],
            );
        }
        FilePickTarget::RecoveryDiskImageResumeMap => {
            opts = opts.filter(
                tr(lang, "gui_m.dialog.filter_recovery_map"),
                &["map", "mapfile", "json"],
            );
        }
        FilePickTarget::MetadataInspect => {
            opts.title = tr(lang, "privacy.scrub_metadata").to_string();
            opts = opts.filter(
                tr(lang, "gui_m.dialog.filter_images_pdf"),
                &["jpg", "jpeg", "png", "webp", "pdf"],
            );
        }
        FilePickTarget::MachineBundleBaseline => {
            opts.title = tr(lang, "upgrade.bundle_diff").to_string();
            opts = opts.filter(tr(lang, "gui_m.dialog.filter_bundle_json"), &["json"]);
        }
        FilePickTarget::VaultProtectFile => {
            opts.title = tr(lang, "vault.protect_file").to_string();
        }
        FilePickTarget::Mp4BrokenFile => {
            opts.title = tr(lang, "recovery.mp4_repair.broken").to_string();
            opts = opts.filter(
                tr(lang, "gui_m.dialog.filter_mp4_mov"),
                &["mp4", "mov", "m4v", "3gp"],
            );
        }
        FilePickTarget::Mp4ReferenceFile => {
            opts.title = tr(lang, "recovery.mp4_repair.reference").to_string();
            opts = opts.filter(
                tr(lang, "gui_m.dialog.filter_mp4_mov"),
                &["mp4", "mov", "m4v", "3gp"],
            );
        }
        FilePickTarget::CleanerMlXmlFile => {
            opts.title = tr(lang, "rules.import_cleanerml").to_string();
            opts = opts.filter(tr(lang, "gui_m.dialog.filter_cleanerml"), &["xml"]);
        }
        FilePickTarget::Winapp2IniFile => {
            opts.title = tr(lang, "winapp2.title").to_string();
            opts = opts.filter(tr(lang, "gui_m.dialog.filter_winapp2"), &["ini"]);
        }
        FilePickTarget::DatasetLocalPackFile => {
            opts.title = tr(lang, "datasets.local_path_label").to_string();
            opts = opts.filter(
                tr(lang, "gui_m.dialog.filter_dataset"),
                DATASET_PACK_EXTENSIONS,
            );
        }
        FilePickTarget::NetworkPcapInspectFile => {
            opts.title = tr(lang, "pcap.inspect_btn").to_string();
            opts = opts.filter(tr(lang, "gui_m.dialog.filter_pcap"), &["pcap"]);
        }
        FilePickTarget::MachineBundleVerifyFile => {
            opts.title = tr(lang, "upgrade.bundle_diff").to_string();
            opts = opts.filter(tr(lang, "gui_m.dialog.filter_bundle_json"), &["json"]);
        }
        FilePickTarget::RecoveryDomainMapfile => {
            opts.title = tr(lang, "ddrescue.domain_map_path").to_string();
            opts = opts.filter(
                tr(lang, "gui_m.dialog.filter_ddrescue_map"),
                &["map", "mapfile", "txt"],
            );
        }
        FilePickTarget::ExternalCarvingRulesToml => {
            opts.title = tr(lang, "carver_rules.external_rules_loaded").to_string();
            opts = opts.filter(tr(lang, "gui_m.dialog.filter_carver_rules"), &["toml"]);
        }
        FilePickTarget::VirtualRaidMemberFile => {
            opts.title = tr(lang, "raid.members").to_string();
            opts = opts.filter(
                tr(lang, "gui_m.dialog.filter_disk_images"),
                &["img", "raw", "dd", "bin"],
            );
        }
        FilePickTarget::RmaBundleSaveFile => {
            opts.title = tr(lang, "rma.export_btn").to_string();
            let ext = s.gui.rma_export_format.extension();
            opts = opts.filter(tr(lang, "gui_m.dialog.filter_rma_bundle"), &[ext]);
            opts.file_name = Some(format!("broomie-rma-diagnostic.{ext}"));
            tx.save_file(
                opts,
                move |app: &mut RuneAppState, res, inner_tx: &mut Tx| match res {
                    Ok(Some(path)) => {
                        dispatch_live(
                            app,
                            inner_tx,
                            GuiAction::ExportRmaDiagnosticBundle { out_path: path },
                        );
                    }
                    Ok(None) => {}
                    Err(err) => {
                        let title = tr(app.gui.active_lang(), "gui_m.dialog.rma_save_failed");
                        surface_file_dialog_error(app, title, &err.to_string(), inner_tx);
                    }
                },
            );
            return;
        }
        FilePickTarget::MacbCsvSaveFile => {
            opts.title = tr(lang, "forensics.macb_export_csv").to_string();
            opts = opts.filter(tr(lang, "gui_m.dialog.filter_macb_csv"), &["csv"]);
            opts.file_name = Some("broomie-macb-timeline.csv".to_string());
            tx.save_file(
                opts,
                move |app: &mut RuneAppState, res, inner_tx: &mut Tx| match res {
                    Ok(Some(path)) => {
                        dispatch_live(app, inner_tx, GuiAction::ExportMacbTimelineCsv(path));
                    }
                    Ok(None) => {}
                    Err(err) => {
                        let title = tr(app.gui.active_lang(), "gui_m.dialog.macb_save_failed");
                        surface_file_dialog_error(app, title, &err.to_string(), inner_tx);
                    }
                },
            );
            return;
        }
    }
    tx.open_file(
        opts,
        move |app: &mut RuneAppState, res, inner_tx: &mut Tx| match res {
            Ok(Some(path)) => match target {
                FilePickTarget::RecoveryDiskImageSource => {
                    dispatch_live(app, inner_tx, GuiAction::SelectRecoverySource(path));
                }
                FilePickTarget::RecoveryDiskImageResumeMap => {
                    dispatch_live(
                        app,
                        inner_tx,
                        GuiAction::SetRecoveryImageMapPath(Some(path)),
                    );
                }
                FilePickTarget::MetadataInspect => {
                    dispatch_live(app, inner_tx, GuiAction::InspectFileMetadata(path));
                }
                FilePickTarget::MachineBundleBaseline => {
                    dispatch_live(
                        app,
                        inner_tx,
                        GuiAction::DiffMachineBundles {
                            baseline_path: path,
                        },
                    );
                }
                FilePickTarget::VaultProtectFile => {
                    dispatch_live(app, inner_tx, GuiAction::SetVaultProtectPath(path));
                }
                FilePickTarget::Mp4BrokenFile => {
                    dispatch_live(app, inner_tx, GuiAction::SetMp4BrokenPath(path));
                }
                FilePickTarget::Mp4ReferenceFile => {
                    dispatch_live(app, inner_tx, GuiAction::SetMp4ReferencePath(path));
                }
                FilePickTarget::CleanerMlXmlFile => {
                    let handle = app.app_handle.clone();
                    app.rt_handle.spawn_blocking(move || {
                        let label = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("cleanerml.xml")
                            .to_string();
                        let read_res = std::fs::read_to_string(&path).map_err(|e| e.to_string());
                        handle.update(move |state: &mut RuneAppState, tx_upd: &mut Tx| {
                            match read_res {
                                Ok(xml) => {
                                    dispatch_live(
                                        state,
                                        tx_upd,
                                        GuiAction::SetCleanerMlXml(xml.clone()),
                                    );
                                    dispatch_live(
                                        state,
                                        tx_upd,
                                        GuiAction::ImportCleanerMlXml {
                                            source_label: label,
                                            xml,
                                        },
                                    );
                                }
                                Err(err) => {
                                    let title = tr(
                                        state.gui.active_lang(),
                                        "gui_m.dialog.cleanerml_read_failed",
                                    );
                                    surface_file_dialog_error(state, title, &err, tx_upd);
                                }
                            }
                        });
                    });
                }
                FilePickTarget::Winapp2IniFile => {
                    let handle = app.app_handle.clone();
                    app.rt_handle.spawn_blocking(move || {
                        let label = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("Winapp2.ini")
                            .to_string();
                        let read_res = std::fs::read_to_string(&path).map_err(|e| e.to_string());
                        handle.update(move |state: &mut RuneAppState, tx_upd: &mut Tx| {
                            match read_res {
                                Ok(ini) => {
                                    dispatch_live(
                                        state,
                                        tx_upd,
                                        GuiAction::SetWinapp2IniDraft(ini.clone()),
                                    );
                                    dispatch_live(
                                        state,
                                        tx_upd,
                                        GuiAction::ImportWinapp2Ini {
                                            source_label: label,
                                            ini_content: ini,
                                            expected_sha256: None,
                                            dry_run: true,
                                        },
                                    );
                                }
                                Err(err) => {
                                    let title = tr(
                                        state.gui.active_lang(),
                                        "gui_m.dialog.winapp2_read_failed",
                                    );
                                    surface_file_dialog_error(state, title, &err, tx_upd);
                                }
                            }
                        });
                    });
                }
                FilePickTarget::DatasetLocalPackFile => {
                    dispatch_live(
                        app,
                        inner_tx,
                        GuiAction::SetDatasetLocalPathDraft(path.display().to_string()),
                    );
                }
                FilePickTarget::NetworkPcapInspectFile => {
                    dispatch_live(
                        app,
                        inner_tx,
                        GuiAction::InspectNetworkPcap { path, limit: 200 },
                    );
                }
                FilePickTarget::MachineBundleVerifyFile => {
                    dispatch_live(
                        app,
                        inner_tx,
                        GuiAction::VerifyMachineBundle {
                            baseline_path: path,
                        },
                    );
                }
                FilePickTarget::RecoveryDomainMapfile => {
                    dispatch_live(
                        app,
                        inner_tx,
                        GuiAction::SetDdrescueDomainMapfilePath(Some(path)),
                    );
                }
                FilePickTarget::ExternalCarvingRulesToml => {
                    app.gui.recovery.external_carving_rules_path = Some(path);
                    dispatch_live(app, inner_tx, GuiAction::ReloadExternalCarvingRules);
                }
                FilePickTarget::VirtualRaidMemberFile => {
                    dispatch_live(app, inner_tx, GuiAction::AddRaidMemberPath(Some(path)));
                }
                FilePickTarget::RmaBundleSaveFile | FilePickTarget::MacbCsvSaveFile => {}
            },
            Ok(None) => {}
            Err(err) => {
                let title = tr(app.gui.active_lang(), "gui_m.dialog.file_picker_failed");
                surface_file_dialog_error(app, title, &err.to_string(), inner_tx);
            }
        },
    );
}

pub(super) fn handle_pick_save_disk_image(s: &mut RuneAppState, tx: &mut Tx) {
    let lang = s.gui.active_lang();
    let mut opts = FileDialogOptions::default()
        .filter(tr(lang, "gui_m.dialog.filter_disk_images"), &["img", "raw"]);
    opts.title = tr(lang, "recovery.imaging.create").to_string();
    opts.directory = Some(s.home_dir.clone());
    opts.file_name = Some("broomie-recovery.img".to_string());
    tx.save_file(
        opts,
        move |app: &mut RuneAppState, res, inner_tx: &mut Tx| match res {
            Ok(Some(path)) => {
                dispatch_live(app, inner_tx, GuiAction::SetRecoveryImageDest(path));
            }
            Ok(None) => {}
            Err(err) => {
                let title = tr(app.gui.active_lang(), "gui_m.dialog.save_failed");
                surface_file_dialog_error(app, title, &err.to_string(), inner_tx);
            }
        },
    );
}

pub(super) fn handle_pick_export_report_path(s: &mut RuneAppState, tx: &mut Tx) {
    let clean_summary = s.gui.clean_summary.clone().or_else(|| {
        s.gui
            .last_smart_care_result
            .as_ref()
            .map(|res| res.clean_summary.clone())
    });
    let Some(summary) = clean_summary.map(Arc::new) else {
        let lang = s.gui.active_lang();
        s.gui.push_toast(
            GuiToastLevel::Warn,
            tr(lang, "toast.source.report"),
            tr(lang, "report.no_records"),
            None,
        );
        schedule_toast_prune(&s.gui, tx);
        return;
    };
    let selected_items = Arc::new(
        s.gui
            .scan_summary
            .as_ref()
            .map(|scan| scan.items.clone())
            .unwrap_or_default(),
    );
    let lang = s.gui.active_lang();
    let mut opts = FileDialogOptions::default().filter(
        tr(lang, "gui_m.dialog.filter_markdown_json"),
        &["md", "txt"],
    );
    opts.title = tr(lang, "report.export_ledger").to_string();
    opts.file_name = Some("broomie-clean-report.md".to_string());
    tx.save_file(
        opts,
        move |app: &mut RuneAppState, res, inner_tx: &mut Tx| match res {
            Ok(Some(path)) => {
                let handle = app.app_handle.clone();
                let summary_bg = Arc::clone(&summary);
                let items_bg = Arc::clone(&selected_items);
                let path_bg = path.clone();
                app.rt_handle.spawn(async move {
                    let write_res = tokio::task::spawn_blocking(move || {
                        write_clean_report_ledger(&path_bg, &summary_bg, &items_bg)
                    })
                    .await;
                    handle.update(move |state: &mut RuneAppState, tx_upd: &mut Tx| {
                        let lang = state.gui.active_lang();
                        match write_res {
                            Ok(Ok(())) => state.gui.push_toast(
                                GuiToastLevel::Success,
                                tr(lang, "toast.source.report"),
                                tr(lang, "report.export_success"),
                                Some(path.display().to_string()),
                            ),
                            Ok(Err(err)) => {
                                let detail = err.to_string();
                                let entry = state.gui.make_diagnostic(
                                    DiagnosticLevel::Error,
                                    "broomie_gui::report",
                                    format!("Report export failed: {detail}"),
                                    Some(path.display().to_string()),
                                );
                                state.gui.push_diagnostic(entry, true);
                                state.gui.push_toast(
                                    GuiToastLevel::Error,
                                    tr(lang, "toast.source.report"),
                                    tr(lang, "report.export_failed"),
                                    Some(detail),
                                );
                            }
                            Err(join_err) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Error,
                                    tr(lang, "toast.source.report"),
                                    tr(lang, "report.export_failed"),
                                    Some(join_err.to_string()),
                                );
                            }
                        }
                        schedule_toast_prune(&state.gui, tx_upd);
                    });
                });
            }
            Ok(None) => {}
            Err(err) => {
                let title = tr(app.gui.active_lang(), "gui_m.dialog.export_failed");
                surface_file_dialog_error(app, title, &err.to_string(), inner_tx);
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use broomie_core::platform::PlatformProfile;
    use broomie_core::{BroomieConfig, DiagnosticLevel, DiagnosticLogStore};
    use chrono::{Duration as ChronoDuration, Utc};

    use super::drain_live_diagnostics_from_store;
    use crate::state::GuiState;

    #[test]
    fn live_diagnostic_drain_fast_paths_when_idle_and_surfaces_new_entries() {
        let store = DiagnosticLogStore::new(32);
        let watermark = AtomicU64::new(0);
        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());

        // Empty store -> zero-alloc fast path returns false.
        assert!(!drain_live_diagnostics_from_store(
            &mut gui, &store, &watermark
        ));
        assert!(gui.diagnostic_logs.is_empty());

        // New live error recorded while a task is still running -> surfaced immediately.
        let recorded = store.record(
            DiagnosticLevel::Error,
            "broomie_core::daemon::server",
            "daemon command task panicked",
            Some("error_code=DAEMON_CMD_PANIC".to_string()),
        );
        assert!(drain_live_diagnostics_from_store(
            &mut gui, &store, &watermark
        ));
        assert_eq!(watermark.load(Ordering::Acquire), recorded.id);
        assert_eq!(gui.diagnostic_logs.len(), 1);
        assert_eq!(
            gui.diagnostic_logs[0].message,
            "daemon command task panicked"
        );

        // Next idle poll -> returns false without duplicating entries.
        assert!(!drain_live_diagnostics_from_store(
            &mut gui, &store, &watermark
        ));
        assert_eq!(gui.diagnostic_logs.len(), 1);

        // Cleared-after watermark skips older entries while still advancing cursor.
        gui.logs_cleared_after = Some(Utc::now() + ChronoDuration::seconds(60));
        let skipped = store.record(
            DiagnosticLevel::Warn,
            "broomie_core::daemon::client",
            "stale warning before clear watermark",
            None,
        );
        assert!(!drain_live_diagnostics_from_store(
            &mut gui, &store, &watermark
        ));
        assert_eq!(watermark.load(Ordering::Acquire), skipped.id);
        assert_eq!(gui.diagnostic_logs.len(), 1);
    }

    #[test]
    fn live_diagnostic_drain_skips_prelaunch_entries_shares_cursor_and_respects_clear_watermark() {
        use std::sync::Arc;

        use broomie_core::{CoreBackend, MockCoreBackend};
        use rune::{App, AppSpec};

        use super::super::tasks::{
            GuiTaskManager, drain_live_diagnostics_from, push_live_diagnostics,
        };
        use super::super::view_app_state;

        let store = DiagnosticLogStore::new(32);
        // Pre-launch boot diagnostic recorded before GUI startup.
        let prelaunch = store.record(
            DiagnosticLevel::Warn,
            "broomie_core::boot",
            "pre-launch warning must not replay as live toast",
            None,
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let _guard = rt.enter();
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let spec = AppSpec::new(
            "test-live-diag-shared-cursor",
            (800.0, 600.0),
            || unreachable!(),
            view_app_state,
        );
        let app = App::new(spec);
        let handle = app.handle();
        let seeded_cursor = Arc::new(AtomicU64::new(store.latest_id()));
        let tasks = GuiTaskManager::new(rt.handle().clone(), backend, handle, seeded_cursor);

        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());

        // 1. First poll with cursor seeded to store.latest_id() does NOT replay pre-launch entries.
        assert!(!drain_live_diagnostics_from_store(
            &mut gui,
            &store,
            tasks.last_diag_id(),
        ));
        assert!(gui.diagnostic_logs.is_empty());
        assert!(gui.toasts.is_empty());
        assert_eq!(tasks.last_diag_id().load(Ordering::Acquire), prelaunch.id);

        // 2. Live diagnostic drained on tray_poll is NOT drained a second time by task completion.
        let live_err = store.record(
            DiagnosticLevel::Error,
            "broomie_core::scan",
            "live scan failure",
            None,
        );
        assert!(drain_live_diagnostics_from_store(
            &mut gui,
            &store,
            tasks.last_diag_id(),
        ));
        assert_eq!(gui.diagnostic_logs.len(), 1);
        assert_eq!(gui.toasts.len(), 1);
        assert_eq!(tasks.last_diag_id().load(Ordering::Acquire), live_err.id);

        let task_drained = drain_live_diagnostics_from(&store, tasks.last_diag_id());
        assert!(task_drained.is_empty());
        assert!(!push_live_diagnostics(&mut gui, task_drained));
        assert_eq!(gui.diagnostic_logs.len(), 1);
        assert_eq!(gui.toasts.len(), 1);

        // 3. Monotonic fetch_max prevents a racing/stale cursor update from rolling back.
        let earlier = store.record(
            DiagnosticLevel::Warn,
            "broomie_core::net",
            "second live warning",
            None,
        );
        let task_batch = drain_live_diagnostics_from(&store, tasks.last_diag_id());
        assert_eq!(task_batch.len(), 1);
        assert_eq!(tasks.last_diag_id().load(Ordering::Acquire), earlier.id);

        // User clears logs before task handle.update applies `task_batch` via `push_live_diagnostics`.
        gui.diagnostic_logs.clear();
        gui.toasts.clear();
        gui.logs_cleared_after = Some(Utc::now() + ChronoDuration::seconds(60));
        assert!(!push_live_diagnostics(&mut gui, task_batch));
        assert!(gui.diagnostic_logs.is_empty());
        assert!(gui.toasts.is_empty());

        // Subsequent poll also sees nothing new because shared cursor already advanced to `earlier.id`.
        assert!(!drain_live_diagnostics_from_store(
            &mut gui,
            &store,
            tasks.last_diag_id(),
        ));
    }

    #[test]
    fn daemon_pubsub_suppresses_redundant_overlay_polling_and_falls_back_in_standalone() {
        use super::{DaemonEvent, overlay_poll_plan_with_pubsub};
        use broomie_core::{BroomieConfig, platform::PlatformProfile};

        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        gui.tray_popover_open = true;
        gui.config.tray_floating_widget_enabled = true;
        gui.monitor_live = true;

        // Standalone mode (daemon_pubsub_active == false) polls as expected.
        assert!(overlay_poll_plan_with_pubsub(&gui, false).is_some());
        // Daemon Pub/Sub mode (daemon_pubsub_active == true) suppresses redundant background polling.
        assert!(overlay_poll_plan_with_pubsub(&gui, true).is_none());

        // Pushing a ResourceTick hydrates resources & sparkline history directly.
        assert!(gui.apply_daemon_push_event(DaemonEvent::ResourceTick {
            cpu_percent: 33.5,
            mem_used_bytes: 4_000_000_000,
            mem_total_bytes: 16_000_000_000,
            net_rx_bps: 2048.0,
            net_tx_bps: 512.0,
        }));
        let res = gui.resources.as_ref().expect("pushed resources");
        assert!((res.cpu_total_percent - 33.5).abs() < 0.01);
        assert_eq!(gui.cpu_history.back().copied(), Some(33.5));
        assert_eq!(gui.net_rx_history.back().copied(), Some(2048.0));
    }

    #[tokio::test]
    async fn f06_daemon_pubsub_reconnects_with_bounded_exponential_backoff_and_clean_cancel() {
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use broomie_core::{BroomieError, DaemonEvent, DaemonPushEvent};
        use tokio::sync::{Notify, broadcast, mpsc};
        use tokio_util::sync::CancellationToken;

        use super::run_daemon_pubsub_reconnect_loop;

        let cancel = CancellationToken::new();
        let attempt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let active_states = Arc::new(Mutex::new(Vec::<bool>::new()));
        let recorded_delays = Arc::new(Mutex::new(Vec::<Duration>::new()));
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<DaemonEvent>();
        let (tx1, rx1) = broadcast::channel::<DaemonPushEvent>(8);
        let (tx2, rx2) = broadcast::channel::<DaemonPushEvent>(8);
        let rx_slots = Arc::new(Mutex::new(vec![Some(rx1), Some(rx2)]));

        let delay_gate = Arc::new(Notify::new());
        let delay_observed = Arc::new(Notify::new());

        let attempt_c = Arc::clone(&attempt);
        let rx_slots_c = Arc::clone(&rx_slots);
        let active_c = Arc::clone(&active_states);
        let delays_c = Arc::clone(&recorded_delays);
        let gate_c = Arc::clone(&delay_gate);
        let obs_c = Arc::clone(&delay_observed);
        let cancel_c = cancel.clone();

        let task = tokio::spawn(async move {
            run_daemon_pubsub_reconnect_loop(
                cancel_c,
                Duration::from_secs(1),
                Duration::from_secs(30),
                move || {
                    let n = attempt_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let rx_slots = Arc::clone(&rx_slots_c);
                    async move {
                        match n {
                            // Initial connection succeeds.
                            0 => Ok(rx_slots.lock().expect("lock")[0].take().expect("rx1")),
                            // Next 6 attempts fail to exercise exponential backoff + 30s cap.
                            1..=6 => Err(BroomieError::Other("daemon restarting".to_string())),
                            // 7th attempt reconnects cleanly.
                            _ => Ok(rx_slots.lock().expect("lock")[1].take().expect("rx2")),
                        }
                    }
                },
                move |active| {
                    active_c.lock().expect("lock").push(active);
                },
                move |ev| {
                    drop(ev_tx.send(ev));
                },
                move |delay, token| {
                    let delays = Arc::clone(&delays_c);
                    let gate = Arc::clone(&gate_c);
                    let obs = Arc::clone(&obs_c);
                    async move {
                        delays.lock().expect("lock").push(delay);
                        obs.notify_one();
                        tokio::select! {
                            biased;
                            () = token.cancelled() => {}
                            () = gate.notified() => {}
                        }
                    }
                },
            )
            .await;
        });

        // 1. Deliver initial event on first stream, then drop sender to simulate daemon restart.
        tx1.send(DaemonPushEvent {
            seq: 1,
            dropped: 0,
            event: DaemonEvent::TriggerAlert {
                rule_id: "r1".to_string(),
                title: "before-restart".to_string(),
                detail: "d1".to_string(),
                triggered_at_ms: 1,
            },
        })
        .expect("send tx1");
        let first = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
            .await
            .expect("first timeout")
            .expect("first ev");
        assert!(matches!(first, DaemonEvent::TriggerAlert { rule_id, .. } if rule_id == "r1"));
        drop(tx1);

        // 2. Step through 7 backoff waits (1s after drop + 2s, 4s, 8s, 16s, 30s, 30s after 6 errors).
        for _ in 0..7 {
            tokio::time::timeout(Duration::from_secs(2), delay_observed.notified())
                .await
                .expect("wait backoff notification");
            delay_gate.notify_one();
        }

        // 3. Deliver post-reconnect event on second stream.
        tx2.send(DaemonPushEvent {
            seq: 2,
            dropped: 0,
            event: DaemonEvent::TriggerAlert {
                rule_id: "r2".to_string(),
                title: "after-reconnect".to_string(),
                detail: "d2".to_string(),
                triggered_at_ms: 2,
            },
        })
        .expect("send tx2");
        let second = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
            .await
            .expect("second timeout")
            .expect("second ev");
        assert!(matches!(second, DaemonEvent::TriggerAlert { rule_id, .. } if rule_id == "r2"));

        // 4. Verify bounded exponential backoff schedule & active transitions.
        let delays = recorded_delays.lock().expect("lock").clone();
        assert_eq!(
            delays,
            vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
                Duration::from_secs(8),
                Duration::from_secs(16),
                Duration::from_secs(30),
                Duration::from_secs(30),
            ]
        );
        let states = active_states.lock().expect("lock").clone();
        assert_eq!(states, vec![true, false, true]);

        // 5. Cancel cleanly while active; task exits promptly and marks inactive.
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("cancel exit timeout")
            .expect("task join");
        assert_eq!(
            active_states.lock().expect("lock").last().copied(),
            Some(false)
        );
    }

    #[test]
    fn menubar_sample_picks_boot_or_lowest_free_disk_and_lowest_bluetooth_battery() {
        use std::path::PathBuf;
        use std::time::{Duration, Instant};

        use broomie_core::monitor::{
            BluetoothBatteryDevice, DiskStats, HardwareHealthSnapshot, ResourceSnapshot,
        };
        use broomie_core::{MenuBarModule, platform::PlatformProfile};
        use chrono::Utc;

        use super::{
            TRAY_EXTRA_POLL_INTERVAL, build_menubar_live_sample, menubar_extra_refresh_commands,
        };

        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        gui.resources = Some(ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent: 0.0,
            cpu_per_core: Vec::new(),
            load_avg: [0.0; 3],
            mem_total_bytes: 0,
            mem_used_bytes: 0,
            mem_available_bytes: 0,
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            net_rx_bytes_per_sec: 0.0,
            net_tx_bytes_per_sec: 0.0,
            net_total_rx_bytes: 0,
            net_total_tx_bytes: 0,
            disks: vec![
                DiskStats {
                    name: "ext".to_string(),
                    mount_point: PathBuf::from("/mnt/backup"),
                    total_bytes: 1000,
                    available_bytes: 900,
                    read_bytes_per_sec: 0.0,
                    write_bytes_per_sec: 0.0,
                },
                DiskStats {
                    name: "root".to_string(),
                    mount_point: PathBuf::from("/"),
                    total_bytes: 1000,
                    available_bytes: 200,
                    read_bytes_per_sec: 0.0,
                    write_bytes_per_sec: 0.0,
                },
            ],
            top_processes: Vec::new(),
            cpu_temp_celsius: None,
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
            process_energy: Vec::new(),
            memory_composition: None,
            cpu_core_clusters: Vec::new(),
            hardware_spec: None,
        });
        gui.hardware_health = Some(HardwareHealthSnapshot {
            battery: None,
            smart_disks: Vec::new(),
            bluetooth_batteries: vec![
                BluetoothBatteryDevice {
                    name: "Keyboard".to_string(),
                    battery_percent: Some(100),
                    charging: Some(false),
                    ..Default::default()
                },
                BluetoothBatteryDevice {
                    name: "AirPods".to_string(),
                    battery_percent: Some(10),
                    charging: Some(false),
                    ..Default::default()
                },
            ],
        });

        let sample = build_menubar_live_sample(&gui, true);
        assert_eq!(sample.disk_used_percent.map(|v| v.round() as i32), Some(80));
        assert_eq!(sample.bluetooth_avg_percent, Some(10));

        // Windows root path case also preferred over first volume.
        gui.resources.as_mut().expect("res").disks[1].mount_point = PathBuf::from("C:\\");
        let sample_win = build_menubar_live_sample(&gui, true);
        assert_eq!(
            sample_win.disk_used_percent.map(|v| v.round() as i32),
            Some(80)
        );

        // Without root/boot mount, lowest free space volume wins.
        gui.resources.as_mut().expect("res").disks[1].mount_point = PathBuf::from("/Volumes/Data");
        let sample_low = build_menubar_live_sample(&gui, true);
        assert_eq!(
            sample_low.disk_used_percent.map(|v| v.round() as i32),
            Some(80)
        );

        // Extra slow refresh commands trigger for Battery/Bluetooth/Sensors when enabled.
        gui.config.menubar_stats.show_in_menu_bar = true;
        gui.config.menubar_stats.paused = false;
        gui.config.menubar_stats.enabled_modules =
            vec![MenuBarModule::Battery, MenuBarModule::Sensors];
        let now = Instant::now();
        let cmds = menubar_extra_refresh_commands(&gui, None, now);
        assert_eq!(cmds.len(), 2);
        assert!(
            menubar_extra_refresh_commands(&gui, Some(now), now + Duration::from_secs(10))
                .is_empty()
        );
        assert_eq!(
            menubar_extra_refresh_commands(&gui, Some(now), now + TRAY_EXTRA_POLL_INTERVAL).len(),
            2
        );
    }

    #[test]
    fn effective_live_poll_plan_merges_overlay_on_agents_and_dashboard() {
        use std::time::Duration;

        use super::{AGENTS_IDLE_POLL_INTERVAL, effective_live_poll_plan};
        use crate::state::GuiSection;
        use broomie_core::CoreCommand;

        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        gui.monitor_live = true;
        gui.section = GuiSection::Agents;
        gui.config.menubar_stats.show_in_menu_bar = true;
        gui.config.menubar_stats.paused = false;
        gui.config.menubar_stats.update_interval_secs = 2;

        // Visible on Agents with active menu bar: merges SampleResourcesLite at min interval.
        let (int_agents, cmds_agents) =
            effective_live_poll_plan(&gui, true, false).expect("agents merged plan");
        assert!(int_agents <= Duration::from_secs(2));
        assert!(int_agents < AGENTS_IDLE_POLL_INTERVAL);
        assert!(
            cmds_agents
                .iter()
                .any(|c| matches!(c, CoreCommand::ScanAgents))
        );
        assert!(
            cmds_agents
                .iter()
                .any(|c| matches!(c, CoreCommand::SampleResourcesLite))
        );

        // Popover open on Dashboard upgrades SampleResourcesLite -> SampleResources.
        gui.section = GuiSection::Dashboard;
        gui.tray_popover_open = true;
        let (_int_dash, cmds_dash) =
            effective_live_poll_plan(&gui, true, false).expect("dashboard merged plan");
        assert!(
            cmds_dash
                .iter()
                .any(|c| matches!(c, CoreCommand::SampleResources))
        );
        assert!(
            !cmds_dash
                .iter()
                .any(|c| matches!(c, CoreCommand::SampleResourcesLite))
        );

        // Daemon pub/sub suppresses overlay polling while Agents keeps its own ScanAgents poll.
        gui.section = GuiSection::Agents;
        let (int_ps, cmds_ps) =
            effective_live_poll_plan(&gui, true, true).expect("agents pubsub plan");
        assert_eq!(int_ps, AGENTS_IDLE_POLL_INTERVAL);
        assert!(cmds_ps.iter().all(|c| !matches!(
            c,
            CoreCommand::SampleResources | CoreCommand::SampleResourcesLite
        )));
    }
}
