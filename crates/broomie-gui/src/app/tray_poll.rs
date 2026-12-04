use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use broomie_core::{
    BackendMode, BroomieError, CoreBackend, CoreCommand, DiagnosticLevel, Language,
    RealCoreBackend, write_clean_report_ledger,
};
use broomie_i18n::tr;
use rune::{
    AppHandle, Chord, FieldMenuRequest, FileDialogOptions, KeyEvent, PopupMenuRequest, Tray,
    TrayEvent, TrayIcon, TrayItem, TraySpec, Tx,
};
use tokio::sync::mpsc;

use super::dispatch::dispatch_live;
use super::tasks::{GuiTaskManager, TaskSlot, on_slot_cancelled, sync_task_state};
use crate::components::modals::filtered_palette_entries;
use crate::state::{
    FilePickTarget, FolderPickTarget, GuiAction, GuiSection, GuiState, GuiToastLevel,
    format_tray_menu_summary, format_tray_tooltip, now_epoch_ms,
};
use crate::widgets::GuiHost;

const EMBEDDED_TRAY_PNG: &[u8] = include_bytes!("../../../../assets/icons/broomie-128.png");
pub(super) const LIVE_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub(super) const TRAY_POLL_INTERVAL: Duration = Duration::from_secs(15);
const JOBS_DRAWER_POLL_INTERVAL: Duration = Duration::from_secs(2);
const JOBS_DRAWER_TICK_INTERVAL: Duration = Duration::from_secs(1);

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
        gui.push_toast(toast_level, "Daemon", msg, None);
    }
    true
}

pub(crate) fn should_hide_to_tray(minimize_to_tray: bool, has_tray: bool) -> bool {
    minimize_to_tray && has_tray
}

pub(super) fn schedule_toast_prune(gui: &GuiState, tx: &mut Tx) {
    if let Some(ms) = gui.next_toast_expiry_ms(now_epoch_ms()) {
        tx.wake_after(Duration::from_millis(ms));
    }
}

/// Compact fingerprint of tray-visible state used to skip redundant OS tray IPC calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrayFingerprint {
    pub lang: Language,
    pub health_score: Option<u8>,
    pub is_daemon: bool,
    pub sentinel_installed: bool,
    pub window_visible: bool,
    pub update_available: bool,
    pub reclaimed_30d_bytes: Option<u64>,
    pub low_disk_alert_count: usize,
}

impl TrayFingerprint {
    pub(crate) fn from_gui(gui: &GuiState, window_visible: bool) -> Self {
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
            reclaimed_30d_bytes: gui
                .space_reclaimed_analytics
                .as_ref()
                .map(|a| a.total_bytes),
            low_disk_alert_count: gui
                .smart_care_context
                .as_ref()
                .map_or(0, |ctx| ctx.low_disk_alerts.len()),
        }
    }
}

pub(crate) fn should_sync_tray(
    last_fingerprint: &mut Option<TrayFingerprint>,
    next: TrayFingerprint,
) -> bool {
    if *last_fingerprint == Some(next) {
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
    pub(super) tray_rx: Option<mpsc::UnboundedReceiver<TrayEvent>>,
    pub(super) last_tray_fingerprint: Option<TrayFingerprint>,
    pub(super) window_visible: bool,
    pub(super) popup_menu: Option<PopupMenuRequest>,
    pub(super) field_menu: Option<FieldMenuRequest>,
    pub(super) last_live_poll: Instant,
    pub(super) last_tray_poll: Instant,
    pub(super) last_auto_fetched_snapshot: Option<String>,
    pub(super) last_auto_fetched_source: Option<PathBuf>,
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
}

impl RuneAppState {
    pub(super) fn sync_task_state(&mut self) {
        sync_task_state(&mut self.gui, &self.tasks);
    }

    pub(super) fn cancel_slot(&mut self, slot: TaskSlot) {
        self.tasks.cancel_slot(slot);
        on_slot_cancelled(&mut self.gui, slot);
        self.sync_task_state();
        self.gui.busy = !self.gui.running_tasks.is_empty();
    }

    pub(super) fn spawn_command(&mut self, slot: TaskSlot, cmd: CoreCommand) {
        self.spawn_commands(slot, vec![cmd]);
    }

    pub(super) fn spawn_commands(&mut self, slot: TaskSlot, cmds: Vec<CoreCommand>) {
        if self.tasks.cancel_slot(slot) {
            on_slot_cancelled(&mut self.gui, slot);
        }
        self.tasks.spawn_commands(slot, cmds);
        self.sync_task_state();
    }

    /// Spawns `cmd` on an in-process backend (bypassing the daemon); see
    /// [`super::tasks::GuiTaskManager::spawn_local_command`].
    pub(super) fn spawn_local_command(&mut self, slot: TaskSlot, cmd: CoreCommand) {
        if self.tasks.cancel_slot(slot) {
            on_slot_cancelled(&mut self.gui, slot);
        }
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
        let standalone: Arc<dyn CoreBackend> = match RealCoreBackend::new() {
            Ok(local) => Arc::new(local),
            Err(err) => {
                tracing::error!(%err, "failed to create local RealCoreBackend fallback");
                self.gui.push_toast(
                    GuiToastLevel::Error,
                    "Daemon",
                    format!("Daemon disconnected and local fallback failed: {err}"),
                    None,
                );
                schedule_toast_prune(&self.gui, tx);
                return;
            }
        };
        if fallback_to_standalone_with(
            &mut self.gui,
            &mut self.backend,
            &mut self.tasks,
            standalone,
            toast_msg,
            toast_level,
        ) {
            self.sync_tray_menu();
            schedule_toast_prune(&self.gui, tx);
        }
    }

    pub(super) fn maybe_auto_fetch_recovery_details(&mut self) {
        let mut cmds = Vec::new();
        if let Some(sid) = self.gui.recovery.selected_snapshot_id.clone()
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

    pub(super) fn refresh_disk_insights_and_usage(&mut self) {
        let root = if self.gui.disk_root.as_os_str().is_empty() {
            self.home_dir.clone()
        } else {
            self.gui.disk_root.clone()
        };
        self.spawn_commands(
            TaskSlot::DiskTree,
            vec![
                CoreCommand::ListHiddenSpaceInsights,
                CoreCommand::ScanDisk {
                    root: root.clone(),
                    max_depth: Some(3),
                },
                CoreCommand::InspectVolumeSpaceBreakdown {
                    root,
                    scanned_bytes: 0,
                    cloud_apparent_bytes: 0,
                },
            ],
        );
        self.sync_task_state();
        self.gui.busy = !self.gui.running_tasks.is_empty();
    }

    pub(super) fn ensure_tray(&mut self) {
        if !self.gui.active_minimize_to_tray() {
            self.tray = None;
            self.tray_rx = None;
            self.last_tray_fingerprint = None;
            return;
        }
        if self.tray.is_some() {
            self.sync_tray_menu();
            return;
        }

        let icon = load_tray_icon();
        let menu = build_tray_menu(&self.gui);
        let tooltip = build_tray_tooltip(&self.gui);
        let spec = TraySpec::new("dev.broomie.app", "Broomie", icon)
            .tooltip(tooltip)
            .icon_name("broomie")
            .menu(menu);

        let (tx, rx) = mpsc::unbounded_channel();
        let wake_handle = self.app_handle.clone();
        match Tray::new(spec, move |ev: TrayEvent| {
            if tx.send(ev).is_err() {
                tracing::trace!("tray event receiver dropped");
            }
            wake_handle.wake();
        }) {
            Ok(tray) => {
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

    pub(super) fn sync_tray_menu(&mut self) {
        let Some(tray) = &self.tray else {
            self.last_tray_fingerprint = None;
            return;
        };
        let next = TrayFingerprint::from_gui(&self.gui, self.window_visible);
        if !should_sync_tray(&mut self.last_tray_fingerprint, next) {
            return;
        }
        tray.set_menu(build_tray_menu(&self.gui));
        tray.set_tooltip(build_tray_tooltip(&self.gui));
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
                    self.app_handle.open();
                    self.app_handle.focus();
                    self.window_visible = true;
                }
                TrayEvent::Menu(id) => match id.as_str() {
                    "open" => {
                        self.app_handle.open();
                        self.app_handle.focus();
                        self.window_visible = true;
                    }
                    "smart_care" => {
                        self.app_handle.open();
                        self.app_handle.focus();
                        self.window_visible = true;
                        dispatch_live(self, tx, GuiAction::SmartCareScan);
                    }
                    "quit" => {
                        self.tray = None;
                        self.last_tray_fingerprint = None;
                        tx.quit();
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

    pub(super) fn refresh_daemon_jobs_async(&self) {
        let Some(ctrl) = self.backend.daemon_control() else {
            return;
        };
        let handle = self.app_handle.clone();
        self.rt_handle.spawn(async move {
            let status_res = ctrl.daemon_status().await;
            if let Err(err) = &status_res
                && is_daemon_ipc_disconnect_error(err)
            {
                let msg = err.to_string();
                handle.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                    s.fallback_to_standalone(
                        Some(format!(
                            "Disconnected from daemon ({msg}); switched to standalone mode."
                        )),
                        GuiToastLevel::Warn,
                        tx,
                    );
                });
                return;
            }
            let status = status_res.ok();
            let jobs = ctrl.list_background_jobs().await.unwrap_or_default();
            handle.update(move |s: &mut RuneAppState, _tx: &mut Tx| {
                s.gui.daemon_status = status;
                s.gui.background_jobs = jobs;
                s.gui.runtime_info = s.tasks.backend.runtime_info();
                s.sync_tray_menu();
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

fn build_tray_tooltip(gui: &GuiState) -> String {
    format_tray_tooltip(gui)
}

fn build_tray_menu(gui: &GuiState) -> Vec<TrayItem> {
    let summary = format_tray_menu_summary(gui);
    let mut items = vec![
        TrayItem::action("status_health", summary.health_text).enabled(false),
        TrayItem::action("status_reclaimed_30d", summary.reclaimed_30d_text).enabled(false),
    ];
    if let Some(low_disk) = summary.low_disk_text {
        items.push(TrayItem::action("status_low_disk", low_disk).enabled(false));
    }
    items.extend([
        TrayItem::action("status_daemon", summary.daemon_text).enabled(false),
        TrayItem::action("status_sentinel", summary.sentinel_text).enabled(false),
        TrayItem::Separator,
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

pub(super) fn handle_global_key_capture(s: &mut RuneAppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if Chord::parse("mod+p").is_ok_and(|c| c.matches_tx(ev, tx))
        || Chord::parse("mod+k").is_ok_and(|c| c.matches_tx(ev, tx))
    {
        dispatch_live(s, tx, GuiAction::ToggleCommandPalette);
        return true;
    }
    if rune_kit::shell::is_sidebar_toggle(ev) {
        s.gui.widgets.sidebar_pane.toggle();
        return true;
    }
    if ev.is_command('i') && ev.mods.alt {
        dispatch_live(s, tx, GuiAction::ToggleInspector);
        return true;
    }
    if Chord::parse("mod+f").is_ok_and(|c| c.matches_tx(ev, tx)) {
        tx.focus("apps-search-input", true);
        return true;
    }
    if Chord::parse("mod+shift+r").is_ok_and(|c| c.matches_tx(ev, tx)) {
        dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Recovery));
        return true;
    }
    if Chord::parse("mod+r").is_ok_and(|c| c.matches_tx(ev, tx)) {
        dispatch_live(s, tx, GuiAction::RefreshActiveSection);
        return true;
    }
    if s.gui.command_palette.open {
        let entries = filtered_palette_entries(s.gui.active_lang(), &s.gui.command_palette.query);
        if Chord::parse("up").is_ok_and(|c| c.matches_tx(ev, tx)) {
            if !entries.is_empty() {
                let len = entries.len();
                let cur = s.gui.command_palette.active_index.min(len - 1);
                s.gui.command_palette.active_index = if cur == 0 { len - 1 } else { cur - 1 };
            }
            return true;
        }
        if Chord::parse("down").is_ok_and(|c| c.matches_tx(ev, tx)) {
            if !entries.is_empty() {
                let len = entries.len();
                let cur = s.gui.command_palette.active_index.min(len - 1);
                s.gui.command_palette.active_index = (cur + 1) % len;
            }
            return true;
        }
        if Chord::parse("enter").is_ok_and(|c| c.matches_tx(ev, tx)) {
            if !entries.is_empty() {
                let idx = s.gui.command_palette.active_index.min(entries.len() - 1);
                let act = entries[idx].action.clone();
                dispatch_live(s, tx, GuiAction::ExecutePaletteAction(act));
            }
            return true;
        }
    }
    if Chord::parse("escape").is_ok_and(|c| c.matches_tx(ev, tx)) {
        if s.gui.confirm_modal.is_some() {
            dispatch_live(s, tx, GuiAction::ConfirmModalCancel);
            return true;
        }
        if let Some(prompt) = &s.gui.elevation_prompt {
            if !prompt.submitting {
                dispatch_live(s, tx, GuiAction::CancelElevation);
            }
            return true;
        }
        if s.gui.command_palette.open {
            dispatch_live(s, tx, GuiAction::CloseCommandPalette);
            return true;
        }
        if s.gui.jobs_drawer_open {
            dispatch_live(s, tx, GuiAction::CloseJobsDrawer);
            return true;
        }
        if s.gui.log_detail_modal_open {
            dispatch_live(s, tx, GuiAction::CloseLogDetailModal);
            return true;
        }
    }
    false
}

pub(super) fn poll_app_state(s: &mut RuneAppState, _elapsed_secs: f64, tx: &mut Tx) -> bool {
    let mut changed = false;
    s.drain_tray_events(tx);

    let now_ms = now_epoch_ms();
    if s.gui.prune_expired_toasts(now_ms) {
        changed = true;
    }
    schedule_toast_prune(&s.gui, tx);

    let now = Instant::now();
    let is_live_section = matches!(
        s.gui.section,
        GuiSection::Dashboard | GuiSection::Monitor | GuiSection::Agents
    );
    if s.window_visible && s.gui.monitor_live && is_live_section {
        if now.duration_since(s.last_live_poll) >= LIVE_POLL_INTERVAL {
            s.last_live_poll = now;
            let cmds = match s.gui.section {
                GuiSection::Monitor => vec![
                    CoreCommand::SampleResources,
                    CoreCommand::SampleProcessNetwork { top: 10 },
                ],
                GuiSection::Agents => vec![CoreCommand::ScanAgents],
                _ => vec![CoreCommand::SampleResources],
            };
            s.tasks.spawn_commands(TaskSlot::MonitorTick, cmds);
            s.sync_task_state();
        }
        tx.wake_after(LIVE_POLL_INTERVAL);
    } else if !s.window_visible && s.tray.is_some() {
        if now.duration_since(s.last_tray_poll) >= TRAY_POLL_INTERVAL {
            s.last_tray_poll = now;
            s.tasks.spawn_commands(
                TaskSlot::MonitorTick,
                vec![
                    CoreCommand::SampleResources,
                    CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
                    CoreCommand::EvaluateSmartCareContext {
                        policy_override: None,
                    },
                ],
            );
            s.sync_task_state();
        }
        tx.wake_after(TRAY_POLL_INTERVAL);
    }

    if s.window_visible && s.gui.jobs_drawer_open {
        if now.duration_since(s.tasks.last_jobs_poll) >= JOBS_DRAWER_POLL_INTERVAL {
            s.tasks.last_jobs_poll = now;
            s.refresh_daemon_jobs_async();
        }
        changed = true;
        tx.wake_after(JOBS_DRAWER_TICK_INTERVAL);
    }

    changed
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
            },
            Ok(None) => {}
            Err(err) => {
                surface_file_dialog_error(app, "Folder picker failed", &err.to_string(), inner_tx);
            }
        },
    );
}

pub(super) fn handle_pick_file(s: &mut RuneAppState, tx: &mut Tx, target: FilePickTarget) {
    let mut opts = FileDialogOptions {
        title: tr(s.gui.active_lang(), "recovery.scan.choose_image").to_string(),
        directory: Some(s.home_dir.clone()),
        ..Default::default()
    };
    match target {
        FilePickTarget::RecoveryDiskImageSource => {
            opts = opts.filter("Disk Images", &["img", "raw", "dd", "iso", "bin"]);
        }
        FilePickTarget::RecoveryDiskImageResumeMap => {
            opts = opts.filter("Recovery Map", &["map", "mapfile", "json"]);
        }
        FilePickTarget::MetadataInspect => {
            opts.title = tr(s.gui.active_lang(), "privacy.scrub_metadata").to_string();
            opts = opts.filter("Images & PDF", &["jpg", "jpeg", "png", "webp", "pdf"]);
        }
        FilePickTarget::MachineBundleBaseline => {
            opts.title = tr(s.gui.active_lang(), "upgrade.bundle_diff").to_string();
            opts = opts.filter("Machine Bundle JSON", &["json"]);
        }
        FilePickTarget::VaultProtectFile => {
            opts.title = tr(s.gui.active_lang(), "vault.protect_file").to_string();
        }
        FilePickTarget::Mp4BrokenFile => {
            opts.title = tr(s.gui.active_lang(), "recovery.mp4_repair.broken").to_string();
            opts = opts.filter("MP4 / MOV Video", &["mp4", "mov", "m4v", "3gp"]);
        }
        FilePickTarget::Mp4ReferenceFile => {
            opts.title = tr(s.gui.active_lang(), "recovery.mp4_repair.reference").to_string();
            opts = opts.filter("MP4 / MOV Video", &["mp4", "mov", "m4v", "3gp"]);
        }
        FilePickTarget::CleanerMlXmlFile => {
            opts.title = tr(s.gui.active_lang(), "rules.import_cleanerml").to_string();
            opts = opts.filter("CleanerML XML", &["xml"]);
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
                FilePickTarget::CleanerMlXmlFile => match std::fs::read_to_string(&path) {
                    Ok(xml) => {
                        let label = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("cleanerml.xml")
                            .to_string();
                        dispatch_live(app, inner_tx, GuiAction::SetCleanerMlXml(xml.clone()));
                        dispatch_live(
                            app,
                            inner_tx,
                            GuiAction::ImportCleanerMlXml {
                                source_label: label,
                                xml,
                            },
                        );
                    }
                    Err(err) => {
                        surface_file_dialog_error(
                            app,
                            "CleanerML read failed",
                            &err.to_string(),
                            inner_tx,
                        );
                    }
                },
            },
            Ok(None) => {}
            Err(err) => {
                surface_file_dialog_error(app, "File picker failed", &err.to_string(), inner_tx);
            }
        },
    );
}

pub(super) fn handle_pick_save_disk_image(s: &mut RuneAppState, tx: &mut Tx) {
    let mut opts = FileDialogOptions::default().filter("Disk Image", &["img", "raw"]);
    opts.title = tr(s.gui.active_lang(), "recovery.imaging.create").to_string();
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
                surface_file_dialog_error(app, "Save dialog failed", &err.to_string(), inner_tx);
            }
        },
    );
}

pub(super) fn handle_pick_export_report_path(s: &mut RuneAppState, tx: &mut Tx) {
    let Some(summary) = s.gui.clean_summary.clone() else {
        s.gui.push_toast(
            GuiToastLevel::Warn,
            "Report",
            tr(s.gui.active_lang(), "report.no_records"),
            None,
        );
        return;
    };
    let selected_items = s
        .gui
        .scan_summary
        .as_ref()
        .map(|scan| scan.items.clone())
        .unwrap_or_default();
    let mut opts = FileDialogOptions::default().filter("Markdown / JSON", &["md", "txt"]);
    opts.title = tr(s.gui.active_lang(), "report.export_ledger").to_string();
    opts.file_name = Some("broomie-clean-report.md".to_string());
    tx.save_file(
        opts,
        move |app: &mut RuneAppState, res, inner_tx: &mut Tx| match res {
            Ok(Some(path)) => {
                let handle = app.app_handle.clone();
                let summary_bg = summary.clone();
                let items_bg = selected_items.clone();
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
                                "Report",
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
                                    "Report",
                                    tr(lang, "report.export_failed"),
                                    Some(detail),
                                );
                            }
                            Err(join_err) => {
                                state.gui.push_toast(
                                    GuiToastLevel::Error,
                                    "Report",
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
                surface_file_dialog_error(app, "Export dialog failed", &err.to_string(), inner_tx);
            }
        },
    );
}
