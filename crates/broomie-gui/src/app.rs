//! Native GPU desktop application shell, multi-slot [`GuiTaskManager`], shared [`GuiAction`]
//! dispatcher, system tray integration, and headless test runtime.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use broomie_core::analyzer::LargeOldFilter;
use broomie_core::cleaners::CleanItem;
use broomie_core::platform::{ElevationCredential, ElevationPassword, PrivilegeLevel};
use broomie_core::recovery::{MediaCategory, RecoveryCandidate};
use broomie_core::{
    BackendMode, BroomieError, CoreBackend, CoreCommand, CoreEvent, DEFAULT_UPDATE_REPO,
    DeletionMode, DiagnosticEntry, DiagnosticLevel, InstallPackaging, Language, RealCoreBackend,
    ScanProfile, ThemeKind, UpdatePackage, format_bug_report, global_diagnostics,
    read_recent_log_file, write_clean_report_ledger,
};
use broomie_i18n::{next_language, tr};
use rune::{
    App, AppHandle, AppSpec, Chord, CloseResponse, Cx, El, Env, FieldMenuRequest,
    FileDialogOptions, KeyEvent, PopupMenuRequest, Runtime, ScrollSpec, Titlebar, Tray, TrayEvent,
    TrayIcon, TrayItem, TraySpec, Tx, col, el, row, spacer, text,
};
use rune_kit::shell::SplitView;
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::adapter::GuiAdapter;
use crate::components::header::render_header;
use crate::components::modals::{
    OverlayMenuState, filtered_palette_entries, mount_global_overlays,
};
use crate::components::sidebar::render_sidebar;
use crate::components::toasts::render_toast_region;
use crate::state::{
    ALL_MEDIA_CATEGORIES, CommandPaletteAction, ElevationTarget, FilePickTarget, FolderPickTarget,
    GuiAction, GuiCleanAction, GuiConfirmAction, GuiConfirmModal, GuiElevationPrompt, GuiListKind,
    GuiOptimizeAction, GuiOptimizeConfirmOutcome, GuiSection, GuiState, GuiToastLevel,
    RecoverySubTab, format_bytes, format_deletion_mode, next_autostart_toggle_target, now_epoch_ms,
};
use crate::theme::BroomieTheme;
use crate::views;
use crate::widgets::GuiHost;

const EMBEDDED_TRAY_PNG: &[u8] = include_bytes!("../../../assets/icons/broomie-128.png");
const EMBEDDED_APP_PNG: &[u8] = include_bytes!("../../../assets/icons/broomie-256.png");
const PROGRESS_BATCH_INTERVAL: Duration = Duration::from_millis(60);
const LIVE_POLL_INTERVAL: Duration = Duration::from_secs(2);
const TRAY_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// Independent concurrent execution slots managed by [`GuiTaskManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskSlot {
    DashboardInit,
    MonitorInit,
    MonitorTick,
    CleanerScan,
    DevScan,
    DiskTree,
    LargeFiles,
    Dupes,
    MediaDupes,
    BrokenFiles,
    ExternalScan,
    RecoveryMeta,
    RecoveryScan,
    RecoveryImage,
    RecoveryPreview,
    RecoveryExport,
    Agents,
    Radar,
    Apps,
    Startup,
    Optimize,
    Hygiene,
    Update,
    DaemonJobs,
    Mutation,
}

#[derive(Debug)]
struct ActiveSlot {
    gen_id: u64,
    cancel: CancellationToken,
}

/// Multi-slot concurrent task coordinator replacing sequential worker queues and `shadow_state`.
///
/// Each [`TaskSlot`] maintains its own monotonic generation ID and [`CancellationToken`],
/// streaming [`CoreEvent`]s directly into live UI state via [`AppHandle::update`] with 60ms
/// batching for high-frequency progress updates.
pub struct GuiTaskManager {
    rt: tokio::runtime::Handle,
    backend: Arc<dyn CoreBackend>,
    handle: AppHandle<RuneAppState>,
    slots: HashMap<TaskSlot, ActiveSlot>,
    next_gen: u64,
    last_diag_id: Arc<AtomicU64>,
}

impl GuiTaskManager {
    fn new(
        rt: tokio::runtime::Handle,
        backend: Arc<dyn CoreBackend>,
        handle: AppHandle<RuneAppState>,
        last_diag_id: Arc<AtomicU64>,
    ) -> Self {
        Self {
            rt,
            backend,
            handle,
            slots: HashMap::new(),
            next_gen: 1,
            last_diag_id,
        }
    }

    fn active_count(&self) -> usize {
        self.slots.len()
    }

    fn cancel_slot(&mut self, slot: TaskSlot) -> bool {
        if let Some(prev) = self.slots.remove(&slot) {
            prev.cancel.cancel();
            true
        } else {
            false
        }
    }

    fn cancel_all(&mut self) -> Vec<TaskSlot> {
        let mut cancelled = Vec::with_capacity(self.slots.len());
        for (slot, active) in self.slots.drain() {
            active.cancel.cancel();
            cancelled.push(slot);
        }
        cancelled
    }

    fn spawn_command(&mut self, slot: TaskSlot, cmd: CoreCommand) {
        self.spawn_commands(slot, vec![cmd]);
    }

    fn spawn_commands(&mut self, slot: TaskSlot, cmds: Vec<CoreCommand>) {
        self.cancel_slot(slot);
        let gen_id = self.next_gen;
        self.next_gen = self.next_gen.saturating_add(1);
        let cancel = CancellationToken::new();
        self.slots.insert(
            slot,
            ActiveSlot {
                gen_id,
                cancel: cancel.clone(),
            },
        );

        let backend = Arc::clone(&self.backend);
        let handle = self.handle.clone();
        let last_diag_id = Arc::clone(&self.last_diag_id);

        self.rt.spawn(async move {
            let mut failed_disconnect = false;
            for cmd in cmds {
                if cancel.is_cancelled() {
                    break;
                }
                let (ev_tx, ev_rx) = mpsc::channel::<CoreEvent>(128);
                let backend_exec = Arc::clone(&backend);
                let cancel_exec = cancel.clone();
                let exec_fut = tokio::spawn(async move {
                    backend_exec.execute(cmd, ev_tx, cancel_exec).await
                });

                let handle_ref = handle.clone();
                drain_batched_events(ev_rx, move |prog, candidates, ev| {
                    let has_ev = ev.is_some();
                    handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                        if s.tasks.is_current(slot, gen_id) {
                            if let Some(p) = prog {
                                s.gui.apply_event(p);
                            }
                            if !candidates.is_empty() {
                                s.gui.apply_recovery_candidate_batch(candidates);
                            }
                            if let Some(ev) = ev {
                                s.gui.apply_event(ev);
                            }
                            if has_ev {
                                schedule_toast_prune(&s.gui, tx);
                            }
                        }
                    });
                })
                .await;

                match exec_fut.await {
                    Ok(Ok(())) => {}
                    Ok(Err(BroomieError::Cancelled)) => {
                        let handle_ref = handle.clone();
                        handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                            if s.tasks.is_same_or_unreplaced(slot, gen_id) {
                                on_slot_cancelled(&mut s.gui, slot);
                                schedule_toast_prune(&s.gui, tx);
                            }
                        });
                        break;
                    }
                    Ok(Err(BroomieError::ElevationAuthFailed(msg))) => {
                        let handle_ref = handle.clone();
                        handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                            if s.tasks.is_current(slot, gen_id) {
                                s.gui.apply_event(CoreEvent::ElevationAuthFailed(msg));
                                schedule_toast_prune(&s.gui, tx);
                            }
                        });
                        break;
                    }
                    Ok(Err(err)) => {
                        let is_disconnect =
                            backend.daemon_control().is_some() && is_daemon_ipc_disconnect_error(&err);
                        let msg = err.to_string();
                        if is_disconnect {
                            failed_disconnect = true;
                        }
                        let handle_ref = handle.clone();
                        handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                            if s.tasks.is_same_or_unreplaced(slot, gen_id) {
                                on_slot_cancelled(&mut s.gui, slot);
                            }
                            if is_disconnect {
                                s.fallback_to_standalone(
                                    Some(format!(
                                        "Disconnected from daemon ({msg}); switched to standalone mode."
                                    )),
                                    GuiToastLevel::Warn,
                                    tx,
                                );
                            } else if s.tasks.is_current(slot, gen_id) {
                                s.gui.apply_event(CoreEvent::Error(msg));
                                schedule_toast_prune(&s.gui, tx);
                            }
                        });
                        break;
                    }
                    Err(join_err) => {
                        let msg = format!("Background task join error: {join_err}");
                        let handle_ref = handle.clone();
                        handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                            if s.tasks.is_current(slot, gen_id) {
                                on_slot_cancelled(&mut s.gui, slot);
                                s.gui.apply_event(CoreEvent::Error(msg));
                                schedule_toast_prune(&s.gui, tx);
                            }
                        });
                        break;
                    }
                }
            }

            let diags = drain_live_diagnostics(&last_diag_id);
            let was_cancelled = cancel.is_cancelled();
            handle.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                s.tasks.finish_slot(slot, gen_id);
                s.gui.active_slot_count = s.tasks.active_count();
                s.gui.busy = s.gui.active_slot_count > 0;
                s.gui.runtime_info = s.tasks.backend.runtime_info();
                for entry in diags {
                    s.gui.push_diagnostic(entry, true);
                }
                if slot == TaskSlot::RecoveryMeta && !was_cancelled && !failed_disconnect {
                    s.maybe_auto_fetch_recovery_details();
                }
                s.sync_tray_menu();
                schedule_toast_prune(&s.gui, tx);
            });
        });
    }

    fn is_current(&self, slot: TaskSlot, gen_id: u64) -> bool {
        self.slots
            .get(&slot)
            .is_some_and(|active| active.gen_id == gen_id && !active.cancel.is_cancelled())
    }

    fn is_same_or_unreplaced(&self, slot: TaskSlot, gen_id: u64) -> bool {
        self.slots
            .get(&slot)
            .is_none_or(|active| active.gen_id == gen_id)
    }

    fn finish_slot(&mut self, slot: TaskSlot, gen_id: u64) {
        if self.slots.get(&slot).is_some_and(|a| a.gen_id == gen_id) {
            self.slots.remove(&slot);
        }
    }
}

async fn drain_batched_events<F>(mut ev_rx: mpsc::Receiver<CoreEvent>, mut on_flush: F)
where
    F: FnMut(Option<CoreEvent>, Vec<(String, RecoveryCandidate)>, Option<CoreEvent>),
{
    let mut pending_progress: Option<CoreEvent> = None;
    let mut pending_candidates: Vec<(String, RecoveryCandidate)> = Vec::new();
    let mut flush_tick = tokio::time::interval(PROGRESS_BATCH_INTERVAL);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            maybe_ev = ev_rx.recv() => {
                match maybe_ev {
                    Some(
                        ev @ (CoreEvent::ScanProgress { .. }
                        | CoreEvent::CleanProgress { .. }
                        | CoreEvent::RecoveryScanProgress { .. }
                        | CoreEvent::DiskImageProgress(_)),
                    ) => {
                        pending_progress = Some(ev);
                    }
                    Some(CoreEvent::RecoveryCandidateFound {
                        session_id,
                        candidate,
                    }) => {
                        pending_candidates.push((session_id, candidate));
                    }
                    Some(ev) => {
                        let prog = pending_progress.take();
                        let candidates = std::mem::take(&mut pending_candidates);
                        on_flush(prog, candidates, Some(ev));
                    }
                    None => {
                        if pending_progress.is_some() || !pending_candidates.is_empty() {
                            let prog = pending_progress.take();
                            let candidates = std::mem::take(&mut pending_candidates);
                            on_flush(prog, candidates, None);
                        }
                        break;
                    }
                }
            }
            _ = flush_tick.tick(), if pending_progress.is_some() || !pending_candidates.is_empty() => {
                let prog = pending_progress.take();
                let candidates = std::mem::take(&mut pending_candidates);
                on_flush(prog, candidates, None);
            }
        }
    }
}

/// Resets slot-owned busy flags in [`GuiState`] when a task slot is cancelled, replaced, or fails.
pub(crate) fn on_slot_cancelled(gui: &mut GuiState, slot: TaskSlot) {
    match slot {
        TaskSlot::Update => {
            gui.update_checking = false;
            gui.update_applying = false;
        }
        TaskSlot::RecoveryScan => {
            gui.recovery.scanning = false;
        }
        TaskSlot::RecoveryImage => {
            gui.recovery.imaging = false;
        }
        TaskSlot::RecoveryExport => {
            gui.recovery.exporting = false;
        }
        TaskSlot::Mutation => {
            if let Some(prompt) = &mut gui.elevation_prompt {
                prompt.submitting = false;
            }
        }
        _ => {}
    }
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
    gui.active_slot_count = tasks.active_count();
    gui.busy = gui.active_slot_count > 0;
    if let Some(msg) = toast_msg {
        gui.push_toast(toast_level, "Daemon", msg, None);
    }
    true
}

pub(crate) fn should_hide_to_tray(minimize_to_tray: bool, has_tray: bool) -> bool {
    minimize_to_tray && has_tray
}

fn drain_live_diagnostics(last_diag_id: &AtomicU64) -> Vec<DiagnosticEntry> {
    let since = last_diag_id.load(Ordering::Acquire);
    let entries = global_diagnostics().entries_since(since);
    if let Some(max_id) = entries.iter().map(|e| e.id).max() {
        last_diag_id.store(max_id, Ordering::Release);
    }
    entries
}

fn schedule_toast_prune(gui: &GuiState, tx: &mut Tx) {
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
    backend: Arc<dyn CoreBackend>,
    rt_handle: tokio::runtime::Handle,
    tasks: GuiTaskManager,
    home_dir: PathBuf,
    tray: Option<Tray>,
    tray_rx: Option<mpsc::UnboundedReceiver<TrayEvent>>,
    last_tray_fingerprint: Option<TrayFingerprint>,
    window_visible: bool,
    popup_menu: Option<PopupMenuRequest>,
    field_menu: Option<FieldMenuRequest>,
    last_live_poll: Instant,
    last_tray_poll: Instant,
    last_auto_fetched_snapshot: Option<String>,
    last_auto_fetched_source: Option<PathBuf>,
    app_handle: AppHandle<RuneAppState>,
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
    fn cancel_slot(&mut self, slot: TaskSlot) {
        self.tasks.cancel_slot(slot);
        on_slot_cancelled(&mut self.gui, slot);
    }

    fn spawn_command(&mut self, slot: TaskSlot, cmd: CoreCommand) {
        self.spawn_commands(slot, vec![cmd]);
    }

    fn spawn_commands(&mut self, slot: TaskSlot, cmds: Vec<CoreCommand>) {
        if self.tasks.cancel_slot(slot) {
            on_slot_cancelled(&mut self.gui, slot);
        }
        self.tasks.spawn_commands(slot, cmds);
    }

    fn fallback_to_standalone(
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

    fn maybe_auto_fetch_recovery_details(&mut self) {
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
        if let Some(src) = self.gui.recovery.selected_source_path.clone()
            && self.last_auto_fetched_source.as_ref() != Some(&src)
        {
            self.last_auto_fetched_source = Some(src.clone());
            if self.gui.recovery.inspection.is_none() {
                cmds.push(CoreCommand::InspectRecoverySource {
                    source_path: src.clone(),
                });
            }
            if self.gui.recovery.sector_hex_bytes.is_empty() {
                cmds.push(CoreCommand::ReadRecoverySourceHex {
                    source_path: src,
                    offset: self.gui.recovery.sector_hex_offset,
                    length: 512,
                });
            }
        }
        if !cmds.is_empty() {
            self.spawn_commands(TaskSlot::RecoveryMeta, cmds);
            self.gui.active_slot_count = self.tasks.active_count();
        }
    }

    fn ensure_tray(&mut self) {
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

    fn sync_tray_menu(&mut self) {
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

    fn refresh_daemon_jobs_async(&self) {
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
    let lang = gui.active_lang();
    let health = gui
        .health_score()
        .map(|h| format!(" • {}: {}/100", tr(lang, "tray.health_label"), h.score))
        .unwrap_or_default();
    format!("{}{health}", tr(lang, "tray.tooltip"))
}

fn build_tray_menu(gui: &GuiState) -> Vec<TrayItem> {
    let lang = gui.active_lang();
    let health_text = gui
        .health_score()
        .map(|h| format!("{}: {}/100", tr(lang, "tray.health_label"), h.score))
        .unwrap_or_else(|| format!("{}: —", tr(lang, "tray.health_label")));
    let daemon_text = match &gui.runtime_info.mode {
        BackendMode::Daemon { .. } => tr(lang, "tray.status_daemon"),
        BackendMode::Standalone => tr(lang, "tray.status_standalone"),
    };
    let sentinel_text = if gui
        .sentinel_status
        .as_ref()
        .is_some_and(|s| s.service_installed)
    {
        tr(lang, "tray.sentinel_active")
    } else {
        tr(lang, "tray.sentinel_off")
    };

    vec![
        TrayItem::action("status_health", health_text).enabled(false),
        TrayItem::action("status_daemon", daemon_text).enabled(false),
        TrayItem::action("status_sentinel", sentinel_text).enabled(false),
        TrayItem::Separator,
        TrayItem::action("open", tr(lang, "tray.open")),
        TrayItem::action("smart_care", tr(lang, "tray.smart_care_scan")),
        TrayItem::Separator,
        TrayItem::action("quit", tr(lang, "tray.quit")),
    ]
}

fn build_section_commands(
    gui: &GuiState,
    home_dir: &Path,
    section: GuiSection,
) -> (TaskSlot, Vec<CoreCommand>) {
    match section {
        GuiSection::Dashboard => (
            TaskSlot::DashboardInit,
            vec![
                CoreCommand::DetectPlatform,
                CoreCommand::ScanCleaners {
                    profile: gui.config.default_profile,
                    filter: None,
                    idle_days_override: None,
                    include_recent_projects: false,
                    sweep_days: None,
                },
                CoreCommand::SampleResources,
                CoreCommand::SampleHardwareHealth,
                CoreCommand::ScanAgents,
                CoreCommand::GetAutoStartStatus,
            ],
        ),
        GuiSection::Cleaner => (
            TaskSlot::CleanerScan,
            vec![CoreCommand::ScanCleaners {
                profile: ScanProfile::Quick,
                filter: None,
                idle_days_override: None,
                include_recent_projects: false,
                sweep_days: None,
            }],
        ),
        GuiSection::DevCaches => (
            TaskSlot::DevScan,
            vec![CoreCommand::ScanCleaners {
                profile: ScanProfile::Dev,
                filter: None,
                idle_days_override: Some(gui.dev_idle_days),
                include_recent_projects: gui.dev_include_recent,
                sweep_days: gui.dev_sweep_days.days(),
            }],
        ),
        GuiSection::Disk => {
            let root = if gui.disk_root.as_os_str().is_empty() {
                home_dir.to_path_buf()
            } else {
                gui.disk_root.clone()
            };
            (
                TaskSlot::DiskTree,
                vec![
                    CoreCommand::ScanDisk {
                        root: root.clone(),
                        max_depth: Some(3),
                    },
                    CoreCommand::FindLargeOld {
                        root,
                        filter: LargeOldFilter {
                            min_size_bytes: gui.large_min_size_mb.saturating_mul(1024 * 1024),
                            min_age_days: gui.large_age_filter.min_age_days(),
                            top: 50,
                        },
                    },
                    CoreCommand::ListHiddenSpaceInsights,
                ],
            )
        }
        GuiSection::Recovery => (
            TaskSlot::RecoveryMeta,
            vec![
                CoreCommand::ScanTrashAndAuditUndo,
                CoreCommand::ListSnapshots,
                CoreCommand::ListRecoveryDrives,
                CoreCommand::ListRecoverySessions { limit: 30 },
            ],
        ),
        GuiSection::Monitor => (
            TaskSlot::MonitorInit,
            vec![
                CoreCommand::SampleResources,
                CoreCommand::SampleHardwareHealth,
                CoreCommand::SampleProcessNetwork { top: 10 },
            ],
        ),
        GuiSection::Agents => (TaskSlot::Agents, vec![CoreCommand::ScanAgents]),
        GuiSection::JunkRadar => (
            TaskSlot::Radar,
            vec![
                CoreCommand::GenerateJunkReport {
                    since_hours: gui.radar_since_hours,
                },
                CoreCommand::RadarTimerStatus,
                CoreCommand::SentinelStatus,
                CoreCommand::ListSentinelEvents { limit: 50 },
                CoreCommand::ListAuditLogs { limit: 100 },
            ],
        ),
        GuiSection::AppsStartup => (
            TaskSlot::Apps,
            vec![
                CoreCommand::ListInstalledApps,
                CoreCommand::FindAppRemnants { app_filter: None },
                CoreCommand::ScanOrphanedAppData,
                CoreCommand::ScanOutdatedPackages,
                CoreCommand::ListStartup,
            ],
        ),
        GuiSection::Optimize => {
            let mut cmds = vec![
                CoreCommand::ScanOptimizations,
                CoreCommand::GetTouchIdStatus,
            ];
            for profile in &gui.config.hygiene_profiles {
                cmds.push(CoreCommand::HygieneTimerStatus {
                    profile_name: profile.name.clone(),
                });
            }
            (TaskSlot::Optimize, cmds)
        }
        GuiSection::Settings => (TaskSlot::Startup, vec![CoreCommand::GetAutoStartStatus]),
        GuiSection::Update => (
            TaskSlot::Update,
            vec![CoreCommand::CheckUpdate {
                repo: DEFAULT_UPDATE_REPO.to_string(),
                target_package: UpdatePackage::Gui,
                force: false,
            }],
        ),
        GuiSection::Logs => (
            TaskSlot::DaemonJobs,
            vec![CoreCommand::ListDiagnosticLogs { limit: 200 }],
        ),
    }
}

fn confirm_modal_for_clean(
    gui: &GuiState,
    items: Vec<CleanItem>,
    mode: DeletionMode,
    action: GuiConfirmAction,
) -> GuiConfirmModal {
    let lang = gui.config.lang;
    let total_bytes: u64 = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let is_danger = matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
    GuiConfirmModal {
        title: tr(lang, "gui.modal.confirm_clean_title").to_string(),
        message: format!(
            "Execute {} on {} selected item(s) ({})?",
            format_deletion_mode(mode),
            items.len(),
            format_bytes(total_bytes)
        ),
        is_danger,
        requires_checkbox: is_danger,
        danger_acknowledged: false,
        item_count: items.len(),
        total_bytes,
        mode: Some(mode),
        action,
    }
}

fn build_apply_update_confirm_modal(
    lang: broomie_core::Language,
    upd: &broomie_core::UpdateCheckResult,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "update.apply_confirm_title").to_string(),
        message: format!(
            "Download and apply verified update v{} -> v{}?\n{}",
            upd.current_version,
            upd.latest_version,
            tr(lang, "update.sha256_verified_note")
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::ApplyUpdate,
    }
}

fn build_recovery_undo_audit_modal(gui: &GuiState, session_id: &str) -> Option<GuiConfirmModal> {
    let session = gui
        .recovery
        .audit_undo_sessions
        .iter()
        .find(|s| s.session_id == session_id)?;
    if session.matched_items.is_empty() {
        return None;
    }
    let item_ids: Vec<String> = session.matched_items.iter().map(|i| i.id.clone()).collect();
    let dry_run = gui.recovery.dry_run;
    let lang = gui.config.lang;
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.restore_title").to_string(),
        message: format!(
            "1-Click Undo session {}: restore {} item(s) ({}) to original paths{}?",
            session.session_id,
            item_ids.len(),
            format_bytes(session.total_bytes),
            if dry_run { " [Dry-Run]" } else { "" }
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: item_ids.len(),
        total_bytes: session.total_bytes,
        mode: None,
        action: GuiConfirmAction::RestoreTrashItems {
            item_ids,
            dest_dir: None,
            conflict_policy: gui.recovery.conflict_policy,
            dry_run,
        },
    })
}

fn build_recovery_restore_trash_modal(gui: &GuiState) -> Option<GuiConfirmModal> {
    if gui.recovery.selected_trash_ids.is_empty() {
        return None;
    }
    let item_ids: Vec<String> = gui.recovery.selected_trash_ids.iter().cloned().collect();
    let total_bytes: u64 = gui
        .recovery
        .trash_items
        .iter()
        .filter(|i| gui.recovery.selected_trash_ids.contains(&i.id))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let dest_label = gui
        .recovery
        .trash_restore_dest
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "original paths".to_string());
    let dry_run = gui.recovery.dry_run;
    let lang = gui.config.lang;
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.restore_title").to_string(),
        message: format!(
            "Restore {} selected Trash item(s) ({}) to {}{}?",
            item_ids.len(),
            format_bytes(total_bytes),
            dest_label,
            if dry_run { " [Dry-Run]" } else { "" }
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: item_ids.len(),
        total_bytes,
        mode: None,
        action: GuiConfirmAction::RestoreTrashItems {
            item_ids,
            dest_dir: gui.recovery.trash_restore_dest.clone(),
            conflict_policy: gui.recovery.conflict_policy,
            dry_run,
        },
    })
}

fn build_recovery_restore_snapshot_modal(gui: &GuiState) -> Option<GuiConfirmModal> {
    let snapshot_id = gui.recovery.selected_snapshot_id.clone()?;
    let dest_dir = gui.recovery.snapshot_restore_dest.clone()?;
    if gui.recovery.selected_snapshot_paths.is_empty() {
        return None;
    }
    let rel_paths: Vec<PathBuf> = gui
        .recovery
        .selected_snapshot_paths
        .iter()
        .cloned()
        .collect();
    let dry_run = gui.recovery.dry_run;
    let lang = gui.config.lang;
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.restore_title").to_string(),
        message: format!(
            "Copy {} snapshot item(s) from {} to {}{}?",
            rel_paths.len(),
            snapshot_id,
            dest_dir.display(),
            if dry_run { " [Dry-Run]" } else { "" }
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: rel_paths.len(),
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::RestoreSnapshotItems {
            snapshot_id,
            rel_paths,
            dest_dir,
            conflict_policy: gui.recovery.conflict_policy,
            dry_run,
        },
    })
}

fn build_recovery_export_modal(gui: &GuiState) -> Option<GuiConfirmModal> {
    if !gui.recovery.can_export_candidates() {
        return None;
    }
    let session_id = gui.recovery.active_session_id.clone()?;
    let dest_dir = gui.recovery.export_dest_dir.clone()?;
    let candidate_ids: Vec<u64> = gui
        .recovery
        .selected_candidate_ids
        .iter()
        .copied()
        .collect();
    let total_bytes: u64 = gui
        .recovery
        .candidates
        .iter()
        .filter(|c| gui.recovery.selected_candidate_ids.contains(&c.id))
        .fold(0u64, |acc, c| acc.saturating_add(c.size_bytes));
    let dry_run = gui.recovery.dry_run;
    let lang = gui.config.lang;
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.export_title").to_string(),
        message: format!(
            "Export {} recovered file(s) ({}) to {}{}?",
            candidate_ids.len(),
            format_bytes(total_bytes),
            dest_dir.display(),
            if dry_run { " [Dry-Run]" } else { "" }
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: candidate_ids.len(),
        total_bytes,
        mode: None,
        action: GuiConfirmAction::ExportRecoveryCandidates {
            session_id,
            candidate_ids,
            dest_dir,
            conflict_policy: gui.recovery.conflict_policy,
            allow_unknown_destination: gui.recovery.allow_unknown_destination,
            dry_run,
        },
    })
}

fn build_delete_recovery_session_modal(
    lang: broomie_core::Language,
    session_id: String,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "recovery.sessions.delete").to_string(),
        message: format!("Delete saved recovery session {session_id} and its candidate index?"),
        is_danger: true,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::DeleteRecoverySession { session_id },
    }
}

fn recovery_scan_categories(
    selected: &std::collections::BTreeSet<MediaCategory>,
) -> Vec<MediaCategory> {
    if selected.is_empty() {
        ALL_MEDIA_CATEGORIES.to_vec()
    } else {
        selected.iter().copied().collect()
    }
}

fn apply_shared_sync_action(gui: &mut GuiState, action: &GuiAction) {
    match action {
        GuiAction::Navigate(section) => {
            gui.section = *section;
            if *section == GuiSection::Logs {
                gui.mark_logs_read();
            }
            gui.status_message = format!("Loading {}...", section.label());
        }
        GuiAction::ToggleNavGroup(group) => {
            if !gui.collapsed_nav_groups.remove(group) {
                gui.collapsed_nav_groups.insert(*group);
            }
        }
        GuiAction::SetSearchQuery(q) => {
            gui.search_query = q.clone();
            gui.list_pages.clear();
            gui.rebuild_filtered_agent_cache();
        }
        GuiAction::ToggleCommandPalette => {
            gui.command_palette.open = !gui.command_palette.open;
            gui.command_palette.active_index = 0;
            if !gui.command_palette.open {
                gui.command_palette.query.clear();
                gui.widgets.palette_edit.clear();
            }
        }
        GuiAction::CloseCommandPalette => {
            gui.command_palette.open = false;
            gui.command_palette.query.clear();
            gui.widgets.palette_edit.clear();
        }
        GuiAction::SetCommandPaletteQuery(q) => {
            gui.command_palette.query = q.clone();
            gui.command_palette.active_index = 0;
        }
        GuiAction::ToggleJobsDrawer => {
            gui.jobs_drawer_open = !gui.jobs_drawer_open;
        }
        GuiAction::CloseJobsDrawer => {
            gui.jobs_drawer_open = false;
        }
        GuiAction::SetListPage { kind, page } => {
            gui.list_pages.insert(*kind, *page);
        }
        GuiAction::SetDeletionMode(mode) => {
            gui.deletion_mode = *mode;
        }
        GuiAction::SetConfirmDangerAck(ack) => {
            if let Some(m) = &mut gui.confirm_modal {
                m.danger_acknowledged = *ack;
            }
        }
        GuiAction::ConfirmModalCancel => {
            gui.confirm_modal = None;
            gui.status_message = "Action cancelled".to_string();
        }
        GuiAction::RequestElevateItem(item_id) => {
            let mode = gui.deletion_mode;
            if gui.request_elevate_item(item_id, mode) {
                gui.widgets.clear_password();
                gui.status_message = "Administrator elevation required".to_string();
            }
        }
        GuiAction::CancelElevation => {
            gui.widgets.clear_password();
            gui.cancel_elevation_prompt();
            gui.status_message = "Elevation cancelled".to_string();
        }
        GuiAction::DismissToast(id) => {
            gui.dismiss_toast(*id);
        }
        GuiAction::OpenLogsFromToast(id) => {
            gui.dismiss_toast(*id);
            gui.section = GuiSection::Logs;
            gui.mark_logs_read();
        }
        GuiAction::DismissUpdateBanner => {
            gui.update_banner_dismissed = true;
        }
        GuiAction::SetCleanerCategoryFilter(cat) => {
            gui.cleaner_category_filter = *cat;
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::SetCleanerRiskFilter(rf) => {
            gui.cleaner_risk_filter = *rf;
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::ToggleCleanerAdminOnly => {
            gui.cleaner_admin_only = !gui.cleaner_admin_only;
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::ToggleCleanItem(id) => {
            gui.toggle_item_selection(id);
        }
        GuiAction::SelectSafeCleanerItems => {
            gui.select_safe_cleaner_items();
        }
        GuiAction::SelectAllCleanerItems => {
            gui.select_all_cleaner_items();
        }
        GuiAction::ClearCleanerSelection => {
            gui.clear_cleaner_selection();
        }
        GuiAction::SetExternalVolumeRoot(root) => {
            gui.external_volume_root = Some(root.clone());
        }
        GuiAction::ToggleExternalItem(id) => {
            gui.toggle_external_item_selection(id);
        }
        GuiAction::SetDevIdleDays(days) => {
            gui.dev_idle_days = (*days).max(1);
        }
        GuiAction::ToggleDevIncludeRecent => {
            gui.dev_include_recent = !gui.dev_include_recent;
        }
        GuiAction::SetDevSweepOption(opt) => {
            gui.dev_sweep_days = *opt;
        }
        GuiAction::SelectSafeStaleDevItems => {
            gui.select_safe_stale_dev_items();
        }
        GuiAction::SetDiskSubView(sv) => {
            gui.disk_subview = *sv;
        }
        GuiAction::SetDiskRoot(root) => {
            gui.disk_root = root.clone();
            gui.disk_breadcrumb.clear();
        }
        GuiAction::DrillIntoDiskPath(path) => {
            gui.drill_into_disk_path(path);
        }
        GuiAction::NavigateDiskBreadcrumb(depth) => {
            gui.navigate_disk_breadcrumb(*depth);
        }
        GuiAction::SetDiskTreemapHover(hovered) => {
            gui.treemap_hovered_path = hovered.clone();
        }
        GuiAction::SetLargeMinSizeMb(mb) => {
            gui.set_large_min_size_mb(*mb);
        }
        GuiAction::SetLargeAgeFilter(af) => {
            gui.large_age_filter = *af;
        }
        GuiAction::ToggleLargeFile(path) => {
            gui.toggle_large_file_selection(path);
        }
        GuiAction::SetDupesMode(mode) => {
            gui.dupes_mode = *mode;
        }
        GuiAction::ToggleExactDuplicate(path) => {
            if !gui.toggle_exact_duplicate_selection(path) {
                gui.status_message =
                    "At least one copy in each duplicate group must be kept".to_string();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "Duplicates",
                    gui.status_message.clone(),
                    None,
                );
            }
        }
        GuiAction::ToggleHygienePath(path) => {
            gui.toggle_hygiene_selection(path);
        }
        GuiAction::SetMediaMaxDistance(d) => {
            gui.media_max_distance = (*d).min(16);
        }
        GuiAction::ToggleMediaIncludeVideo => {
            gui.media_include_video = !gui.media_include_video;
        }
        GuiAction::ToggleMediaDuplicate(path) => {
            if !gui.toggle_media_duplicate_selection(path) {
                gui.status_message =
                    "At least one copy in each duplicate group must be kept".to_string();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "Media Duplicates",
                    "At least one copy in each duplicate group must be kept",
                    None,
                );
            }
        }
        GuiAction::ToggleBrokenFile(path) => {
            gui.toggle_broken_file_selection(path);
        }
        GuiAction::ToggleMonitorLive => {
            gui.monitor_live = !gui.monitor_live;
        }
        GuiAction::SetProcessSort(ps) => {
            gui.process_sort = *ps;
        }
        GuiAction::ToggleAgentsAnomaliesOnly => {
            gui.agents_anomalies_only = !gui.agents_anomalies_only;
            gui.reset_list_page(GuiListKind::Agents);
            gui.rebuild_filtered_agent_cache();
        }
        GuiAction::SelectAgentPid(pid) => {
            gui.selected_agent_pid = *pid;
        }
        GuiAction::SetRadarSubView(sv) => {
            gui.radar_subview = *sv;
        }
        GuiAction::SetRadarWindow(win) => {
            gui.radar_window = *win;
            gui.radar_since_hours = win.since_hours();
        }
        GuiAction::SetAuditModeFilter(f) => {
            gui.audit_mode_filter = f.clone();
        }
        GuiAction::SetAuditOutcomeFilter(f) => {
            gui.audit_outcome_filter = f.clone();
        }
        GuiAction::SelectAuditRecord(id) => {
            gui.selected_audit_id = *id;
        }
        GuiAction::SetAppsSubView(sv) => {
            gui.apps_subview = *sv;
        }
        GuiAction::SelectInstalledApp(id) => {
            gui.selected_app_id = id.clone();
        }
        GuiAction::SetAppsSourceFilter(src) => {
            gui.apps_source_filter = src.clone();
            gui.reset_list_page(GuiListKind::AppsInstalled);
        }
        GuiAction::ToggleUninstallKeepData => {
            gui.uninstall_keep_data = !gui.uninstall_keep_data;
        }
        GuiAction::ToggleUninstallRemnantsOnly => {
            gui.uninstall_remnants_only = !gui.uninstall_remnants_only;
        }
        GuiAction::SetOrphanConfidenceFilter(f) => {
            gui.orphan_confidence_filter = *f;
            gui.reset_list_page(GuiListKind::AppsOrphans);
        }
        GuiAction::ToggleOrphanEntry(id) => {
            gui.toggle_orphan_selection(id);
        }
        GuiAction::SetOutdatedManagerFilter(mgr) => {
            gui.outdated_manager_filter = mgr.clone();
            gui.reset_list_page(GuiListKind::AppsOutdated);
        }
        GuiAction::SetOptimizeSubView(sv) => {
            gui.optimize_subview = *sv;
        }
        GuiAction::SetOptCategoryFilter(c) => {
            gui.opt_category_filter = *c;
        }
        GuiAction::SetOptSeverityFilter(sev) => {
            gui.opt_severity_filter = *sev;
        }
        GuiAction::ToggleOptActionableOnly => {
            gui.opt_actionable_only = !gui.opt_actionable_only;
        }
        GuiAction::SelectOptimization(id) => {
            gui.select_optimization(id);
        }
        GuiAction::RequestApplyOptimization(id) => match gui.request_apply_optimization(id) {
            GuiOptimizeAction::NotFound => {
                gui.status_message = "Optimization not found".to_string();
            }
            GuiOptimizeAction::AdvisoryOnly => {
                gui.status_message = "Advisory optimization requires manual steps".to_string();
            }
            GuiOptimizeAction::NeedsConfirmation => {
                gui.status_message = "Review optimization command and confirm to apply".to_string();
            }
        },
        GuiAction::CancelPendingOptimization => {
            gui.cancel_pending_optimization();
            gui.status_message = "Optimization apply cancelled".to_string();
        }
        GuiAction::ToggleHygieneProfileEnabled(name) => {
            for p in &mut gui.settings_draft.hygiene_profiles {
                if &p.name == name {
                    p.enabled = !p.enabled;
                    gui.settings_dirty = true;
                }
            }
        }
        GuiAction::SetHygieneProfileInterval {
            profile_name,
            interval_hours,
        } => {
            for p in &mut gui.settings_draft.hygiene_profiles {
                if &p.name == profile_name {
                    p.interval_hours = (*interval_hours).max(1);
                    gui.settings_dirty = true;
                }
            }
        }
        GuiAction::SetSlimRoot(root) => {
            gui.slim_root = Some(root.clone());
        }
        GuiAction::ToggleSlimCandidate(path) => {
            gui.toggle_slim_selection(path);
        }
        GuiAction::SetThemePreview(theme) => {
            gui.settings_draft.theme = *theme;
            gui.settings_dirty = true;
        }
        GuiAction::SetLanguagePreview(lang) => {
            gui.settings_draft.lang = *lang;
            gui.settings_dirty = true;
        }
        GuiAction::SetDefaultScanProfile(prof) => {
            gui.settings_draft.default_profile = *prof;
            gui.settings_dirty = true;
        }
        GuiAction::SetSettingsIdleDays(days) => {
            gui.settings_draft.idle_days = (*days).max(1);
            gui.settings_dirty = true;
        }
        GuiAction::AddExcludePattern(pat) => {
            if !pat.trim().is_empty() && !gui.settings_draft.excludes.contains(pat) {
                gui.settings_draft.excludes.push(pat.clone());
                gui.settings_dirty = true;
            }
        }
        GuiAction::RemoveExcludePattern(idx) => {
            if *idx < gui.settings_draft.excludes.len() {
                gui.settings_draft.excludes.remove(*idx);
                gui.settings_dirty = true;
            }
        }
        GuiAction::AddWhitelistDomain(dom) => {
            if !dom.trim().is_empty() && !gui.settings_draft.whitelist_domains.contains(dom) {
                gui.settings_draft.whitelist_domains.push(dom.clone());
                gui.settings_dirty = true;
            }
        }
        GuiAction::RemoveWhitelistDomain(idx) => {
            if *idx < gui.settings_draft.whitelist_domains.len() {
                gui.settings_draft.whitelist_domains.remove(*idx);
                gui.settings_dirty = true;
            }
        }
        GuiAction::SetRunawayCpuPercent(pct) => {
            gui.settings_draft.runaway_cpu_percent = pct.clamp(1.0, 100.0);
            gui.settings_dirty = true;
        }
        GuiAction::SetRunawayRssMb(mb) => {
            gui.settings_draft.runaway_rss_mb = (*mb).max(64);
            gui.settings_dirty = true;
        }
        GuiAction::SetRadarIntervalMinutes(mins) => {
            gui.settings_draft.radar_interval_minutes = (*mins).max(5);
            gui.settings_dirty = true;
        }
        GuiAction::ToggleDaemonAutoStart => {
            gui.settings_draft.daemon_auto_start = !gui.settings_draft.daemon_auto_start;
            gui.settings_dirty = true;
        }
        GuiAction::SetDaemonIdleTimeoutSecs(secs) => {
            gui.settings_draft.daemon_idle_timeout_secs = *secs;
            gui.settings_dirty = true;
        }
        GuiAction::ToggleDaemonEmbedSentinel => {
            gui.settings_draft.daemon_embed_sentinel = !gui.settings_draft.daemon_embed_sentinel;
            gui.settings_dirty = true;
        }
        GuiAction::ToggleMinimizeToTray => {
            gui.settings_draft.minimize_to_tray = !gui.settings_draft.minimize_to_tray;
            gui.settings_dirty = true;
        }
        GuiAction::ResetSettingsDraft => {
            gui.settings_draft = gui.config.clone();
            gui.settings_dirty = false;
        }
        GuiAction::SetAutoStartMode(mode) => {
            gui.selected_autostart_mode = *mode;
        }
        GuiAction::SetLogFilter(filter) => {
            gui.set_log_filter(*filter);
            gui.reset_list_page(GuiListKind::Logs);
        }
        GuiAction::SelectLog(id) => {
            gui.select_log(*id);
        }
        GuiAction::ClearLogs => {
            gui.clear_diagnostics();
            gui.status_message = "Diagnostic logs cleared".to_string();
        }
        GuiAction::SetRecoverySubTab(tab) => {
            gui.recovery.sub_tab = *tab;
        }
        GuiAction::SetRecoveryViewMode(mode) => {
            gui.recovery.view_mode = *mode;
        }
        GuiAction::ToggleRecoveryDryRun => {
            gui.recovery.dry_run = !gui.recovery.dry_run;
        }
        GuiAction::SetRecoveryConflictPolicy(policy) => {
            gui.recovery.conflict_policy = *policy;
        }
        GuiAction::SetRecoveryTrashSearch(q) => {
            gui.recovery.trash_search = q.clone();
        }
        GuiAction::ToggleTrashItem(id) => {
            if !gui.recovery.selected_trash_ids.remove(id) {
                gui.recovery.selected_trash_ids.insert(id.clone());
            }
        }
        GuiAction::SelectAllTrashItems => {
            let visible_ids: Vec<String> = gui
                .recovery
                .filtered_trash_items(&gui.search_query)
                .into_iter()
                .map(|i| i.id.clone())
                .collect();
            for id in visible_ids {
                gui.recovery.selected_trash_ids.insert(id);
            }
        }
        GuiAction::ClearTrashSelection => {
            gui.recovery.selected_trash_ids.clear();
        }
        GuiAction::SetRecoveryTrashRestoreDest(dest) => {
            gui.recovery.trash_restore_dest = dest.clone();
        }
        GuiAction::SelectRecoverySnapshot(id) => {
            gui.recovery.selected_snapshot_id = Some(id.clone());
            gui.recovery.snapshot_rel_path = PathBuf::new();
            gui.recovery.selected_snapshot_paths.clear();
        }
        GuiAction::ToggleSnapshotEntry(rel) => {
            if !gui.recovery.selected_snapshot_paths.remove(rel) {
                gui.recovery.selected_snapshot_paths.insert(rel.clone());
            }
        }
        GuiAction::SetRecoverySnapshotRestoreDest(dest) => {
            gui.recovery.snapshot_restore_dest = dest.clone();
        }
        GuiAction::SelectRecoverySource(path) => {
            gui.recovery.selected_source_path = Some(path.clone());
            gui.recovery.inspection = None;
            gui.recovery.dest_check = None;
            gui.recovery.image_dest_check = None;
            gui.recovery.allow_unknown_destination = false;
            gui.recovery.image_allow_unknown_dest = false;
        }
        GuiAction::SetRecoveryScanMode(mode) => {
            gui.recovery.scan_mode = *mode;
        }
        GuiAction::ToggleRecoveryCategory(cat) => {
            if !gui.recovery.selected_categories.remove(cat) {
                gui.recovery.selected_categories.insert(*cat);
            }
        }
        GuiAction::ClearRecoveryCategories => {
            gui.recovery.selected_categories.clear();
        }
        GuiAction::SetRecoveryCandidateSearch(q) => {
            gui.recovery.candidate_search = q.clone();
        }
        GuiAction::SetRecoveryRecoverabilityFilter(f) => {
            gui.recovery.recoverability_filter = f.clone();
        }
        GuiAction::ToggleRecoveryCandidate(id) => {
            if !gui.recovery.selected_candidate_ids.remove(id) {
                gui.recovery.selected_candidate_ids.insert(*id);
            }
        }
        GuiAction::SelectAllRecoveryCandidates => {
            let visible: Vec<u64> = gui
                .recovery
                .filtered_candidates(&gui.search_query)
                .into_iter()
                .map(|c| c.id)
                .collect();
            for id in visible {
                gui.recovery.selected_candidate_ids.insert(id);
            }
        }
        GuiAction::ClearRecoveryCandidates => {
            gui.recovery.selected_candidate_ids.clear();
        }
        GuiAction::FocusRecoveryCandidate(id) => {
            gui.recovery.focused_candidate_id = Some(*id);
        }
        GuiAction::SetRecoveryExportDest(dest) => {
            gui.recovery.export_dest_dir = Some(dest.clone());
            gui.recovery.allow_unknown_destination = false;
            #[cfg(feature = "rune-ui")]
            {
                gui.widgets.recovery_export_dest_edit.text = dest.display().to_string();
            }
        }
        GuiAction::ToggleRecoveryAllowUnknownDest => {
            gui.recovery.allow_unknown_destination = !gui.recovery.allow_unknown_destination;
        }
        GuiAction::SetRecoveryImageDest(dest) => {
            gui.recovery.image_dest_path = Some(dest.clone());
            gui.recovery.image_allow_unknown_dest = false;
            #[cfg(feature = "rune-ui")]
            {
                gui.widgets.recovery_image_dest_edit.text = dest.display().to_string();
            }
        }
        GuiAction::SetRecoveryImageMapPath(map_path) => {
            gui.recovery.image_resume_map_path = map_path.clone();
        }
        GuiAction::ToggleRecoveryImageAllowUnknownDest => {
            gui.recovery.image_allow_unknown_dest = !gui.recovery.image_allow_unknown_dest;
        }
        GuiAction::StepRecoveryHexSector(delta) => {
            if *delta == 0 {
                gui.recovery.sector_hex_offset = 0;
            } else if *delta < 0 {
                let step = delta.unsigned_abs().saturating_mul(512);
                gui.recovery.sector_hex_offset =
                    gui.recovery.sector_hex_offset.saturating_sub(step);
            } else {
                let step = (*delta as u64).saturating_mul(512);
                gui.recovery.sector_hex_offset =
                    gui.recovery.sector_hex_offset.saturating_add(step);
            }
            #[cfg(feature = "rune-ui")]
            {
                gui.widgets.recovery_hex_offset_edit.text =
                    gui.recovery.sector_hex_offset.to_string();
            }
        }
        GuiAction::SetRecoveryHexOffset(off) => {
            gui.recovery.sector_hex_offset = *off;
            #[cfg(feature = "rune-ui")]
            {
                gui.widgets.recovery_hex_offset_edit.text = off.to_string();
            }
        }
        _ => {}
    }
}

fn handle_request_clean_media_duplicates(gui: &mut GuiState) {
    let mode = DeletionMode::Trash;
    match gui.begin_clean_media_duplicates(mode) {
        GuiCleanAction::NothingSelected => {
            gui.status_message = "No media duplicates selected".to_string();
        }
        GuiCleanAction::NeedsElevation => {
            gui.status_message = "Administrator elevation required".to_string();
        }
        GuiCleanAction::Ready(items) => {
            gui.status_message = format!("Ready to trash {} media duplicate(s)", items.len());
            gui.confirm_modal = Some(confirm_modal_for_clean(
                gui,
                items.clone(),
                mode,
                GuiConfirmAction::CleanMediaDuplicates { items, mode },
            ));
        }
    }
}

fn selected_orphan_clean_items(gui: &GuiState) -> Vec<CleanItem> {
    gui.orphaned_app_data
        .iter()
        .filter(|o| gui.selected_orphan_ids.contains(&o.id))
        .map(|o| broomie_core::cleaners::CleanItem {
            id: format!("orphan:{}", o.id),
            cleaner_id: "uninstaller.orphan".to_string(),
            label: format!("Orphan ({}): {}", o.app_guess, o.path.display()),
            path: o.path.clone(),
            allowed_root: o.path.parent().map(std::path::Path::to_path_buf),
            size_bytes: o.size_bytes,
            file_count: 1,
            category: broomie_core::cleaners::CleanerCategory::Remnant,
            risk: broomie_core::cleaners::RiskLevel::Moderate,
            method: broomie_core::cleaners::CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            notes: Some(o.reason.clone()),
        })
        .collect()
}

fn handle_request_clean_orphans(gui: &mut GuiState) {
    let items = selected_orphan_clean_items(gui);
    let mode = DeletionMode::Trash;
    if !items.is_empty() {
        gui.confirm_modal = Some(confirm_modal_for_clean(
            gui,
            items.clone(),
            mode,
            GuiConfirmAction::CleanOrphans { items, mode },
        ));
    }
}

pub(crate) fn dispatch_headless(gui: &mut GuiState, tx: &mut Tx, action: GuiAction) {
    apply_shared_sync_action(gui, &action);
    match action {
        GuiAction::RefreshActiveSection => {
            gui.status_message = format!("Refreshing {}...", gui.section.label());
        }
        GuiAction::ToggleAutoStart => {
            let (next_enabled, _) = next_autostart_toggle_target(gui);
            gui.status_message = if next_enabled {
                "Enabling Start with System...".to_string()
            } else {
                "Disabling Start with System...".to_string()
            };
        }
        GuiAction::ToggleSentinelService => {
            let installed = gui
                .sentinel_status
                .as_ref()
                .is_some_and(|st| st.service_installed);
            gui.status_message = if installed {
                "Uninstalling Sentinel service...".to_string()
            } else {
                "Installing opt-in Sentinel service...".to_string()
            };
        }
        GuiAction::RequestCleanCleaner => {
            let mode = gui.deletion_mode;
            match gui.begin_clean_section(GuiSection::Cleaner, mode) {
                GuiCleanAction::NothingSelected => {
                    gui.status_message = "No items selected in Cleaner".to_string();
                }
                GuiCleanAction::NeedsElevation => {
                    gui.status_message = "Administrator elevation required".to_string();
                }
                GuiCleanAction::Ready(items) => {
                    gui.confirm_modal = Some(confirm_modal_for_clean(
                        gui,
                        items.clone(),
                        mode,
                        GuiConfirmAction::CleanItems {
                            section: GuiSection::Cleaner,
                            items,
                            mode,
                        },
                    ));
                }
            }
        }
        GuiAction::RequestCleanMediaDuplicates => {
            handle_request_clean_media_duplicates(gui);
        }
        GuiAction::RequestCleanOrphans => {
            handle_request_clean_orphans(gui);
        }
        GuiAction::ConfirmPendingOptimization => match gui.confirm_pending_optimization() {
            GuiOptimizeConfirmOutcome::NonePending => {
                gui.status_message = "No pending optimization to apply".to_string();
            }
            GuiOptimizeConfirmOutcome::NeedsElevation => {
                gui.status_message = "Administrator elevation required".to_string();
            }
            GuiOptimizeConfirmOutcome::Ready(rec) => {
                gui.status_message = format!("Applying optimization: {}...", rec.title);
            }
        },
        GuiAction::CopyText {
            text: payload,
            toast_message,
        } => {
            tx.copy(payload);
            gui.status_message = toast_message;
        }
        GuiAction::ScanDiskRoot => {
            gui.status_message = "Scanning disk usage...".to_string();
        }
        GuiAction::ScanExactDuplicates => {
            gui.status_message = "Scanning duplicates & hygiene...".to_string();
        }
        GuiAction::SmartCareScan => {
            gui.status_message = "Running Smart Care scan...".to_string();
        }
        GuiAction::SmartCareRunSafeFixes => {
            gui.status_message = "Running Smart Care safe fixes...".to_string();
        }
        GuiAction::CopyBugReport => {
            if let Some(entry) = gui
                .selected_log_id
                .and_then(|id| gui.diagnostic_logs.iter().find(|e| e.id == id))
                .or_else(|| gui.diagnostic_logs.first())
            {
                let report = format_bug_report(entry, &gui.profile);
                tx.copy(report);
                gui.status_message = tr(gui.config.lang, "gui.logs.copied_toast").to_string();
            }
        }
        GuiAction::CheckForUpdates => {
            gui.update_checking = true;
            gui.status_message = tr(gui.config.lang, "update.checking").to_string();
        }
        GuiAction::ApplyVerifiedUpdate => {
            if gui.update_packaging == InstallPackaging::PackagedBundle {
                if let Some(upd) = &gui.update_check {
                    tx.copy(upd.release_url.clone());
                    gui.push_toast(
                        GuiToastLevel::Info,
                        "Update",
                        format!("Copied release URL: {}", upd.release_url),
                        None,
                    );
                }
            } else if let Some(upd) = &gui.update_check
                && upd.update_available
            {
                gui.confirm_modal = Some(build_apply_update_confirm_modal(gui.config.lang, upd));
            }
        }
        GuiAction::ConfirmModalExecute => {
            if let Some(modal) = gui.confirm_modal.take() {
                match modal.action {
                    GuiConfirmAction::ApplyUpdate => {
                        gui.update_applying = true;
                        gui.status_message = "Applying verified update...".to_string();
                    }
                    GuiConfirmAction::RestoreTrashItems { .. }
                    | GuiConfirmAction::RestoreSnapshotItems { .. } => {
                        gui.status_message =
                            tr(gui.config.lang, "recovery.status.restored").to_string();
                    }
                    GuiConfirmAction::ExportRecoveryCandidates { .. } => {
                        gui.recovery.exporting = true;
                        gui.status_message =
                            tr(gui.config.lang, "recovery.status.exporting").to_string();
                    }
                    GuiConfirmAction::DeleteRecoverySession { session_id } => {
                        gui.recovery.sessions.retain(|s| s.id != session_id);
                    }
                    _ => {}
                }
            }
        }
        GuiAction::RequestUndoAuditSession(session_id) => {
            if let Some(modal) = build_recovery_undo_audit_modal(gui, &session_id) {
                gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestRestoreSelectedTrash => {
            if let Some(modal) = build_recovery_restore_trash_modal(gui) {
                gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestRestoreSelectedSnapshot => {
            if let Some(modal) = build_recovery_restore_snapshot_modal(gui) {
                gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestExportRecoveryCandidates => {
            if let Some(modal) = build_recovery_export_modal(gui) {
                gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestDeleteRecoverySession(session_id) => {
            gui.confirm_modal = Some(build_delete_recovery_session_modal(
                gui.config.lang,
                session_id,
            ));
        }
        GuiAction::StartRecoveryScan => {
            if !gui.recovery.is_source_locked_encrypted()
                && gui.recovery.selected_source_path.is_some()
            {
                gui.recovery.scanning = true;
                gui.status_message = tr(gui.config.lang, "recovery.status.scanning").to_string();
            }
        }
        GuiAction::CancelRecoveryScan => {
            gui.recovery.scanning = false;
            gui.status_message = "Recovery scan cancelled".to_string();
        }
        GuiAction::StartRecoveryDiskImage => {
            if gui.recovery.can_start_imaging() {
                gui.recovery.imaging = true;
                gui.status_message = tr(gui.config.lang, "recovery.status.imaging").to_string();
            }
        }
        GuiAction::CancelRecoveryDiskImage => {
            gui.recovery.imaging = false;
            gui.status_message = "Disk imaging cancelled".to_string();
        }
        _ => {}
    }
    schedule_toast_prune(gui, tx);
}

fn dispatch_live(s: &mut RuneAppState, tx: &mut Tx, action: GuiAction) {
    apply_shared_sync_action(&mut s.gui, &action);

    match action {
        GuiAction::Navigate(section) => {
            if section == GuiSection::Recovery && s.gui.recovery.loaded_once {
                s.gui.active_slot_count = s.tasks.active_count();
                s.sync_tray_menu();
                schedule_toast_prune(&s.gui, tx);
                return;
            }
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, section);
            s.gui.busy = true;
            s.spawn_commands(slot, cmds);
            if section == GuiSection::Update {
                s.gui.update_checking = true;
            }
            if section == GuiSection::Settings {
                s.refresh_daemon_jobs_async();
            }
            s.gui.active_slot_count = s.tasks.active_count();
        }
        GuiAction::RefreshActiveSection => {
            let section = s.gui.section;
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, section);
            s.gui.busy = true;
            s.gui.status_message = format!("Refreshing {}...", section.label());
            s.spawn_commands(slot, cmds);
            if section == GuiSection::Update {
                s.gui.update_checking = true;
            }
            if section == GuiSection::Settings {
                s.refresh_daemon_jobs_async();
            }
            s.gui.active_slot_count = s.tasks.active_count();
        }
        GuiAction::CancelActiveSlot => {
            for slot in s.tasks.cancel_all() {
                on_slot_cancelled(&mut s.gui, slot);
            }
            for slot in [
                TaskSlot::Update,
                TaskSlot::RecoveryScan,
                TaskSlot::RecoveryImage,
                TaskSlot::RecoveryExport,
                TaskSlot::Mutation,
            ] {
                on_slot_cancelled(&mut s.gui, slot);
            }
            s.gui.active_slot_count = 0;
            s.gui.busy = false;
            s.gui.status_message = "Cancelled active tasks".to_string();
        }
        GuiAction::ToggleJobsDrawer => {
            if s.gui.jobs_drawer_open {
                s.refresh_daemon_jobs_async();
            }
        }
        GuiAction::ExecutePaletteAction(act) => {
            s.gui.command_palette.open = false;
            s.gui.command_palette.query.clear();
            s.gui.widgets.palette_edit.clear();
            match act {
                CommandPaletteAction::Navigate(sec) => {
                    dispatch_live(s, tx, GuiAction::Navigate(sec))
                }
                CommandPaletteAction::RefreshCurrentSection => {
                    dispatch_live(s, tx, GuiAction::RefreshActiveSection)
                }
                CommandPaletteAction::SmartCareScan => {
                    dispatch_live(s, tx, GuiAction::SmartCareScan)
                }
                CommandPaletteAction::TakeJunkSnapshot => {
                    dispatch_live(s, tx, GuiAction::TakeJunkSnapshot)
                }
                CommandPaletteAction::OpenJobsDrawer => {
                    s.gui.jobs_drawer_open = true;
                    s.refresh_daemon_jobs_async();
                }
                CommandPaletteAction::CheckForUpdates => {
                    dispatch_live(s, tx, GuiAction::CheckForUpdates);
                }
                CommandPaletteAction::ExportCleanReport => {
                    dispatch_live(s, tx, GuiAction::PickExportReportPath);
                }
                CommandPaletteAction::CycleTheme => {
                    let all = [
                        ThemeKind::Adaptive,
                        ThemeKind::Catppuccin,
                        ThemeKind::TokyoNight,
                        ThemeKind::Gruvbox,
                        ThemeKind::Dracula,
                        ThemeKind::Nord,
                        ThemeKind::HighContrast,
                    ];
                    let current = s.gui.active_theme();
                    let idx = all.iter().position(|&t| t == current).unwrap_or(0);
                    let next = all[(idx + 1) % all.len()];
                    dispatch_live(s, tx, GuiAction::SetThemePreview(next));
                }
                CommandPaletteAction::ToggleLanguage => {
                    let next = next_language(s.gui.active_lang());
                    dispatch_live(s, tx, GuiAction::SetLanguagePreview(next));
                }
            }
        }
        GuiAction::SetThemePreview(tk) => {
            let resolved = BroomieTheme::resolve(tk, false);
            tx.set_color_scheme(resolved.color_scheme());
        }
        GuiAction::ResetSettingsDraft => {
            let resolved = BroomieTheme::resolve(s.gui.config.theme, false);
            tx.set_color_scheme(resolved.color_scheme());
            s.ensure_tray();
        }
        GuiAction::SetAutoStartMode(mode) => {
            if s.gui
                .auto_start_status
                .as_ref()
                .is_some_and(|st| st.enabled && st.mode != mode)
            {
                s.spawn_command(
                    TaskSlot::Startup,
                    CoreCommand::SetAutoStart {
                        enabled: true,
                        mode,
                    },
                );
            }
        }
        GuiAction::ToggleMinimizeToTray => {
            s.ensure_tray();
            if s.gui.active_minimize_to_tray() && s.tray.is_none() {
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    "System Tray",
                    "System tray is unavailable in this desktop session; closing the window will quit normally.",
                    None,
                );
            }
        }
        GuiAction::RequestConfirm {
            title,
            message,
            is_danger,
            requires_checkbox,
            item_count,
            total_bytes,
            mode,
            action,
        } => {
            s.gui.confirm_modal = Some(GuiConfirmModal {
                title,
                message,
                is_danger,
                requires_checkbox,
                danger_acknowledged: false,
                item_count,
                total_bytes,
                mode,
                action: *action,
            });
        }
        GuiAction::ConfirmModalExecute => {
            let Some(modal) = s.gui.confirm_modal.take() else {
                return;
            };
            execute_confirmed_action(s, modal.action);
        }
        GuiAction::SubmitPasswordElevation => {
            submit_password_elevation(s);
        }
        GuiAction::SubmitNativeElevation => {
            submit_native_elevation(s);
        }
        GuiAction::CopyElevationCommand => {
            if let Some(prompt) = &s.gui.elevation_prompt
                && let Some((_, plan)) = prompt.elevated_items.first()
            {
                tx.copy(plan.command.clone());
                s.gui.push_toast(
                    GuiToastLevel::Info,
                    "Elevation",
                    tr(s.gui.config.lang, "gui.elevate.copied"),
                    None,
                );
            }
        }
        GuiAction::CopyText {
            text: payload,
            toast_message,
        } => {
            tx.copy(payload);
            s.gui
                .push_toast(GuiToastLevel::Info, "Clipboard", toast_message, None);
        }
        GuiAction::CopyBugReport => {
            if let Some(entry) = s
                .gui
                .selected_log_id
                .and_then(|id| s.gui.diagnostic_logs.iter().find(|e| e.id == id))
                .or_else(|| s.gui.diagnostic_logs.first())
            {
                let report = format_bug_report(entry, &s.gui.profile);
                tx.copy(report);
                s.gui.push_toast(
                    GuiToastLevel::Success,
                    "Logs",
                    tr(s.gui.config.lang, "gui.logs.copied_toast"),
                    None,
                );
            }
        }
        GuiAction::PickFolder(target) => {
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
                        surface_file_dialog_error(
                            app,
                            "Folder picker failed",
                            &err.to_string(),
                            inner_tx,
                        );
                    }
                },
            );
        }
        GuiAction::PickFile(target) => {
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
                    opts = opts.filter("Recovery Map", &["map", "json"]);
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
                    },
                    Ok(None) => {}
                    Err(err) => {
                        surface_file_dialog_error(
                            app,
                            "File picker failed",
                            &err.to_string(),
                            inner_tx,
                        );
                    }
                },
            );
        }
        GuiAction::PickSaveDiskImage => {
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
                        surface_file_dialog_error(
                            app,
                            "Save dialog failed",
                            &err.to_string(),
                            inner_tx,
                        );
                    }
                },
            );
        }
        GuiAction::PickExportReportPath => {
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
                        surface_file_dialog_error(
                            app,
                            "Export dialog failed",
                            &err.to_string(),
                            inner_tx,
                        );
                    }
                },
            );
        }
        GuiAction::SmartCareScan => {
            s.gui.busy = true;
            s.tasks
                .spawn_command(TaskSlot::CleanerScan, CoreCommand::RunSmartCareScan);
        }
        GuiAction::SmartCarePreviewDryRun => {
            if let Some(report) = &s.gui.smart_care_report {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ApplySmartCareSafe {
                        items: report.safe_clean_items.clone(),
                        dry_run: true,
                    },
                );
            }
        }
        GuiAction::SmartCareRunSafeFixes => {
            let Some(report) = &s.gui.smart_care_report else {
                s.gui.status_message = "Run Smart Care scan first".to_string();
                return;
            };
            let items = report.safe_clean_items.clone();
            if items.is_empty() {
                s.gui.status_message = "No safe Smart Care items to fix".to_string();
                return;
            }
            let total_bytes = report.safe_reclaimable_bytes;
            s.gui.confirm_modal = Some(GuiConfirmModal {
                title: tr(s.gui.config.lang, "modal.confirm_smart_care_title").to_string(),
                message: format!(
                    "Move {} safe item(s) ({}) to Trash?",
                    items.len(),
                    format_bytes(total_bytes)
                ),
                is_danger: false,
                requires_checkbox: false,
                danger_acknowledged: false,
                item_count: items.len(),
                total_bytes,
                mode: Some(DeletionMode::Trash),
                action: GuiConfirmAction::SmartCareApply {
                    items,
                    dry_run: false,
                },
            });
        }
        GuiAction::ToggleAutoStart => {
            let (enabled, mode) = next_autostart_toggle_target(&s.gui);
            s.tasks.spawn_command(
                TaskSlot::Startup,
                CoreCommand::SetAutoStart { enabled, mode },
            );
        }
        GuiAction::RequestCleanCleaner => {
            let mode = s.gui.deletion_mode;
            if let GuiCleanAction::Ready(items) =
                s.gui.begin_clean_section(GuiSection::Cleaner, mode)
            {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::Cleaner,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::ScanExternalVolume => {
            if let Some(root) = s.gui.external_volume_root.clone() {
                s.tasks.spawn_command(
                    TaskSlot::ExternalScan,
                    CoreCommand::ScanExternalVolume { root },
                );
            }
        }
        GuiAction::RequestCleanExternalVolume => {
            let items = s.gui.selected_external_clean_items();
            let mode = s.gui.deletion_mode;
            if !items.is_empty() {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanExternalVolume { items, mode },
                ));
            }
        }
        GuiAction::ScanDevCaches => {
            s.tasks.spawn_command(
                TaskSlot::DevScan,
                CoreCommand::ScanCleaners {
                    profile: ScanProfile::Dev,
                    filter: None,
                    idle_days_override: Some(s.gui.dev_idle_days),
                    include_recent_projects: s.gui.dev_include_recent,
                    sweep_days: s.gui.dev_sweep_days.days(),
                },
            );
        }
        GuiAction::RequestCleanDevCaches => {
            let mode = s.gui.deletion_mode;
            if let GuiCleanAction::Ready(items) =
                s.gui.begin_clean_section(GuiSection::DevCaches, mode)
            {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::DevCaches,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::ScanDiskRoot => {
            let (_, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::Disk);
            s.tasks.spawn_commands(TaskSlot::DiskTree, cmds);
        }
        GuiAction::SubmitDiskBackgroundJob => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            submit_daemon_job_helper(
                s,
                format!("Disk scan: {}", root.display()),
                CoreCommand::ScanDisk {
                    root,
                    max_depth: Some(4),
                },
            );
        }
        GuiAction::SetLargeMinSizeMb(mb) => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            s.tasks.spawn_command(
                TaskSlot::LargeFiles,
                CoreCommand::FindLargeOld {
                    root,
                    filter: LargeOldFilter {
                        min_size_bytes: mb.saturating_mul(1024 * 1024),
                        min_age_days: s.gui.large_age_filter.min_age_days(),
                        top: 50,
                    },
                },
            );
        }
        GuiAction::SetLargeAgeFilter(af) => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            s.tasks.spawn_command(
                TaskSlot::LargeFiles,
                CoreCommand::FindLargeOld {
                    root,
                    filter: LargeOldFilter {
                        min_size_bytes: s.gui.large_min_size_mb.saturating_mul(1024 * 1024),
                        min_age_days: af.min_age_days(),
                        top: 50,
                    },
                },
            );
        }
        GuiAction::RequestCleanLargeFiles => {
            let mode = s.gui.deletion_mode;
            let items = s.gui.selected_large_file_clean_items();
            if !items.is_empty() {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::Disk,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::ScanExactDuplicates => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            s.tasks.spawn_command(
                TaskSlot::Dupes,
                CoreCommand::FindDuplicates {
                    root,
                    min_size_bytes: 1024,
                    include_empty_broken: true,
                },
            );
        }
        GuiAction::SubmitDupesBackgroundJob => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            submit_daemon_job_helper(
                s,
                format!("Duplicates scan: {}", root.display()),
                CoreCommand::FindDuplicates {
                    root,
                    min_size_bytes: 1024,
                    include_empty_broken: true,
                },
            );
        }
        GuiAction::RequestCleanExactDuplicates => {
            let items = s.gui.selected_exact_duplicate_clean_items();
            let mode = s.gui.deletion_mode;
            if !items.is_empty() {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanExactDuplicates { items, mode },
                ));
            }
        }
        GuiAction::RequestCleanHygiene => {
            let items = s.gui.selected_hygiene_clean_items();
            let mode = s.gui.deletion_mode;
            if !items.is_empty() {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanHygiene { items, mode },
                ));
            }
        }
        GuiAction::ScanMediaDuplicates => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            s.tasks.spawn_command(
                TaskSlot::MediaDupes,
                CoreCommand::FindMediaDuplicates {
                    root,
                    max_hamming_distance: s.gui.media_max_distance,
                    include_video: s.gui.media_include_video,
                },
            );
        }
        GuiAction::RequestCleanMediaDuplicates => {
            handle_request_clean_media_duplicates(&mut s.gui);
        }
        GuiAction::ScanBrokenFiles => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            s.tasks.spawn_command(
                TaskSlot::BrokenFiles,
                CoreCommand::ScanBrokenFiles {
                    root,
                    check_bad_extensions: true,
                },
            );
        }
        GuiAction::RequestCleanBrokenFiles => {
            let items = s.gui.selected_broken_clean_items();
            let mode = s.gui.deletion_mode;
            if !items.is_empty() {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanBrokenFiles { items, mode },
                ));
            }
        }
        GuiAction::RefreshMonitorNow => {
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::Monitor);
            s.spawn_commands(slot, cmds);
        }
        GuiAction::RequestReapAgents { action, dry_run } => {
            if dry_run {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ReapAgents {
                        action,
                        dry_run: true,
                    },
                );
            } else {
                s.gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(s.gui.config.lang, "gui.modal.confirm_reap_title").to_string(),
                    message: format!("Execute agent signal action ({action:?})?"),
                    is_danger: true,
                    requires_checkbox: false,
                    danger_acknowledged: false,
                    item_count: 1,
                    total_bytes: 0,
                    mode: None,
                    action: GuiConfirmAction::ReapAgents { action, dry_run },
                });
            }
        }
        GuiAction::SetRadarWindow(win) => {
            s.tasks.spawn_command(
                TaskSlot::Radar,
                CoreCommand::GenerateJunkReport {
                    since_hours: win.since_hours(),
                },
            );
        }
        GuiAction::TakeJunkSnapshot => {
            s.tasks.spawn_commands(
                TaskSlot::Radar,
                vec![
                    CoreCommand::TakeJunkSnapshot,
                    CoreCommand::GenerateJunkReport {
                        since_hours: s.gui.radar_since_hours,
                    },
                ],
            );
        }
        GuiAction::InstallRadarTimer => {
            let interval = s.gui.config.radar_interval_minutes.max(5);
            s.tasks.spawn_command(
                TaskSlot::Radar,
                CoreCommand::InstallRadarTimer {
                    interval_minutes: interval,
                },
            );
        }
        GuiAction::UninstallRadarTimer => {
            s.tasks
                .spawn_command(TaskSlot::Radar, CoreCommand::UninstallRadarTimer);
        }
        GuiAction::ToggleSentinelService => {
            let installed = s
                .gui
                .sentinel_status
                .as_ref()
                .is_some_and(|st| st.service_installed);
            let cmd = if installed {
                CoreCommand::UninstallSentinelService
            } else {
                CoreCommand::InstallSentinelService
            };
            s.tasks.spawn_command(TaskSlot::Radar, cmd);
        }
        GuiAction::AcknowledgeSentinelEvent(id) => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::AcknowledgeSentinelEvent { id },
            );
        }
        GuiAction::InspectSentinelAppInUninstaller(app_name) => {
            s.gui.section = GuiSection::AppsStartup;
            s.gui.apps_subview = crate::state::AppsSubView::Uninstaller;
            s.gui.search_query = app_name.clone();
            s.gui.list_pages.clear();
            s.gui.rebuild_filtered_agent_cache();
            s.gui.widgets.search_edit.text = app_name;
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::AppsStartup);
            s.tasks.spawn_commands(slot, cmds);
        }
        GuiAction::RefreshAuditLogs => {
            s.tasks
                .spawn_command(TaskSlot::Radar, CoreCommand::ListAuditLogs { limit: 100 });
        }
        GuiAction::RequestUninstallApp => {
            if let Some(app) = s.gui.selected_installed_app() {
                let app_id = app.identifier.clone();
                let app_name = app.name.clone();
                let remnants_only = s.gui.uninstall_remnants_only;
                let keep_data = s.gui.uninstall_keep_data;
                let mode = s.gui.deletion_mode;
                let is_danger = matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
                s.gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(s.gui.config.lang, "gui.modal.confirm_uninstall_title").to_string(),
                    message: format!(
                        "{} '{app_name}' ({app_id})?",
                        if remnants_only {
                            "Remove remnants for"
                        } else {
                            "Uninstall and remove remnants for"
                        }
                    ),
                    is_danger,
                    requires_checkbox: is_danger,
                    danger_acknowledged: false,
                    item_count: 1,
                    total_bytes: 0,
                    mode: Some(mode),
                    action: GuiConfirmAction::UninstallApp {
                        app_identifier: app_id,
                        remnants_only,
                        mode,
                        keep_data,
                    },
                });
            }
        }
        GuiAction::ScanOrphansAndOutdated => {
            s.tasks.spawn_commands(
                TaskSlot::Apps,
                vec![
                    CoreCommand::ScanOrphanedAppData,
                    CoreCommand::ScanOutdatedPackages,
                ],
            );
        }
        GuiAction::RequestCleanOrphans => {
            handle_request_clean_orphans(&mut s.gui);
        }
        GuiAction::SetStartupEnabled { id, enabled } => {
            if let Some(entry) = s.gui.startup_entries.iter().find(|e| e.id == id).cloned() {
                s.tasks.spawn_command(
                    TaskSlot::Startup,
                    CoreCommand::SetStartupEnabled { entry, enabled },
                );
            }
        }
        GuiAction::DryRunOptimization(id) => {
            if let Some(rec) = s
                .gui
                .optimizations
                .as_ref()
                .and_then(|r| r.recommendations.iter().find(|x| x.id == id))
                .cloned()
            {
                s.tasks.spawn_command(
                    TaskSlot::Optimize,
                    CoreCommand::ApplyOptimization {
                        recommendation: rec,
                        dry_run: true,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
            }
        }
        GuiAction::ConfirmPendingOptimization => match s.gui.confirm_pending_optimization() {
            GuiOptimizeConfirmOutcome::NonePending => {
                s.gui.status_message = "No pending optimization to apply".to_string();
            }
            GuiOptimizeConfirmOutcome::NeedsElevation => {
                s.gui.widgets.clear_password();
                s.gui.status_message = "Administrator elevation required".to_string();
            }
            GuiOptimizeConfirmOutcome::Ready(rec) => {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ApplyOptimization {
                        recommendation: rec,
                        dry_run: false,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
            }
        },
        GuiAction::RunHygieneProfile {
            profile_name,
            dry_run,
        } => {
            if dry_run {
                s.tasks.spawn_command(
                    TaskSlot::Hygiene,
                    CoreCommand::RunHygieneProfile {
                        profile_name,
                        dry_run: true,
                    },
                );
            } else {
                s.gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(s.gui.config.lang, "gui.modal.confirm_clean_title").to_string(),
                    message: format!("Run Auto-Hygiene profile '{profile_name}' now?"),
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
                });
            }
        }
        GuiAction::InstallHygieneTimer {
            profile_name,
            interval_hours,
        } => {
            s.tasks.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::InstallHygieneTimer {
                    profile_name,
                    interval_hours,
                },
            );
        }
        GuiAction::UninstallHygieneTimer(profile_name) => {
            s.tasks.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::UninstallHygieneTimer { profile_name },
            );
        }
        GuiAction::RefreshDoctor => {
            s.tasks
                .spawn_command(TaskSlot::Optimize, CoreCommand::DetectPlatform);
        }
        GuiAction::RefreshTouchIdStatus => {
            s.tasks
                .spawn_command(TaskSlot::Optimize, CoreCommand::GetTouchIdStatus);
        }
        GuiAction::RunTouchId { enabled, dry_run } => {
            if dry_run || s.gui.profile.privilege != PrivilegeLevel::User {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::SetTouchId {
                        enabled,
                        dry_run,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
            } else {
                s.gui.widgets.clear_password();
                s.gui.elevation_prompt = Some(GuiElevationPrompt {
                    target: ElevationTarget::TouchId { enabled, dry_run },
                    items: Vec::new(),
                    elevated_items: Vec::new(),
                    optimization: None,
                    mode: None,
                    password_supported: s.gui.profile.supports_password_elevation(),
                    error: None,
                    attempts: 0,
                    submitting: false,
                });
            }
        }
        GuiAction::ScanUniversalApps => {
            s.tasks.spawn_command(
                TaskSlot::Optimize,
                CoreCommand::ScanUniversalApps {
                    root: s.gui.slim_root.clone(),
                },
            );
        }
        GuiAction::DryRunSlimSelected => {
            let paths: Vec<PathBuf> = s.gui.selected_slim_paths.iter().cloned().collect();
            if !paths.is_empty() {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::SlimUniversalApps {
                        paths,
                        dry_run: true,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
            }
        }
        GuiAction::RequestApplySlimSelected => {
            let paths: Vec<PathBuf> = s.gui.selected_slim_paths.iter().cloned().collect();
            if !paths.is_empty() {
                s.gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(s.gui.config.lang, "macos.slimmer_title").to_string(),
                    message: format!(
                        "Strip unused x86_64 architecture slices from {} .app bundle(s)?",
                        paths.len()
                    ),
                    is_danger: false,
                    requires_checkbox: false,
                    danger_acknowledged: false,
                    item_count: paths.len(),
                    total_bytes: 0,
                    mode: None,
                    action: GuiConfirmAction::SlimUniversalApps {
                        paths,
                        dry_run: false,
                    },
                });
            }
        }
        GuiAction::SaveSettings => {
            let cfg = s.gui.settings_draft.clone();
            s.tasks
                .spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::CheckForUpdates => {
            s.spawn_command(
                TaskSlot::Update,
                CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Gui,
                    force: false,
                },
            );
            s.gui.update_checking = true;
        }
        GuiAction::ApplyVerifiedUpdate => {
            if s.gui.update_packaging == InstallPackaging::PackagedBundle {
                if let Some(upd) = &s.gui.update_check {
                    tx.copy(upd.release_url.clone());
                    s.gui.push_toast(
                        GuiToastLevel::Info,
                        "Update",
                        format!("Copied release URL: {}", upd.release_url),
                        None,
                    );
                }
            } else if let Some(upd) = &s.gui.update_check
                && upd.update_available
            {
                s.gui.confirm_modal =
                    Some(build_apply_update_confirm_modal(s.gui.config.lang, upd));
            }
        }
        GuiAction::RefreshDaemonJobs => {
            s.refresh_daemon_jobs_async();
        }
        GuiAction::AttachBackgroundJob(job_id) => {
            let Some(ctrl) = s.backend.daemon_control() else {
                return;
            };
            let handle = s.app_handle.clone();
            let cancel = CancellationToken::new();
            s.rt_handle.spawn(async move {
                let (ev_tx, ev_rx) = mpsc::channel(64);
                let attach_fut = ctrl.attach_background_job(job_id, ev_tx, cancel);
                let drain_fut = async {
                    let h = handle.clone();
                    drain_batched_events(ev_rx, move |prog, candidates, ev| {
                        let has_ev = ev.is_some();
                        h.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                            if let Some(p) = prog {
                                app.gui.apply_event(p);
                            }
                            if !candidates.is_empty() {
                                app.gui.apply_recovery_candidate_batch(candidates);
                            }
                            if let Some(ev) = ev {
                                app.gui.apply_event(ev);
                            }
                            if has_ev {
                                schedule_toast_prune(&app.gui, tx);
                            }
                        });
                    })
                    .await;
                };
                let (res, ()) = tokio::join!(attach_fut, drain_fut);
                if let Err(err) = res {
                    let is_disconnect = is_daemon_ipc_disconnect_error(&err);
                    let msg = err.to_string();
                    handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                        if is_disconnect {
                            app.fallback_to_standalone(
                                Some(format!(
                                    "Disconnected from daemon ({msg}); switched to standalone mode."
                                )),
                                GuiToastLevel::Warn,
                                tx,
                            );
                        } else {
                            app.gui.apply_event(CoreEvent::Error(msg));
                        }
                        schedule_toast_prune(&app.gui, tx);
                    });
                }
            });
        }
        GuiAction::CancelBackgroundJob(job_id) => {
            let Some(ctrl) = s.backend.daemon_control() else {
                return;
            };
            let handle = s.app_handle.clone();
            s.rt_handle.spawn(async move {
                if let Err(err) = ctrl.cancel_background_job(job_id).await {
                    tracing::warn!(%err, "failed to cancel background job");
                }
                let jobs = ctrl.list_background_jobs().await.unwrap_or_default();
                handle.update(move |app: &mut RuneAppState, _tx: &mut Tx| {
                    app.gui.background_jobs = jobs;
                });
            });
        }
        GuiAction::RequestStopDaemon => {
            s.gui.confirm_modal = Some(GuiConfirmModal {
                title: tr(s.gui.config.lang, "jobs.stop_daemon").to_string(),
                message: "Stop the shared background Broomie daemon?".to_string(),
                is_danger: true,
                requires_checkbox: false,
                danger_acknowledged: false,
                item_count: 0,
                total_bytes: 0,
                mode: None,
                action: GuiConfirmAction::StopDaemon,
            });
        }
        GuiAction::ReloadFileLogs => {
            let log_path = s.backend.paths().broomie_log_file();
            let handle = s.app_handle.clone();
            s.rt_handle.spawn(async move {
                let entries =
                    tokio::task::spawn_blocking(move || read_recent_log_file(&log_path, 200))
                        .await
                        .unwrap_or_default();
                handle.update(move |app: &mut RuneAppState, _tx: &mut Tx| {
                    app.gui.merge_diagnostic_logs(entries);
                });
            });
        }
        GuiAction::RefreshRecoveryTrash => {
            s.tasks
                .spawn_command(TaskSlot::RecoveryMeta, CoreCommand::ScanTrashAndAuditUndo);
        }
        GuiAction::RequestUndoAuditSession(session_id) => {
            if let Some(modal) = build_recovery_undo_audit_modal(&s.gui, &session_id) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestRestoreSelectedTrash => {
            if let Some(modal) = build_recovery_restore_trash_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::SetRecoverySubTab(RecoverySubTab::Snapshots | RecoverySubTab::Imaging) => {
            s.maybe_auto_fetch_recovery_details();
        }
        GuiAction::RefreshRecoverySnapshots => {
            s.spawn_command(TaskSlot::RecoveryMeta, CoreCommand::ListSnapshots);
        }
        GuiAction::SelectRecoverySnapshot(snapshot_id) => {
            s.last_auto_fetched_snapshot = Some(snapshot_id.clone());
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::BrowseSnapshotDir {
                    snapshot_id,
                    rel_path: PathBuf::new(),
                },
            );
        }
        GuiAction::BrowseSnapshotPath(rel_path) => {
            if let Some(snapshot_id) = s.gui.recovery.selected_snapshot_id.clone() {
                s.tasks.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::BrowseSnapshotDir {
                        snapshot_id,
                        rel_path,
                    },
                );
            }
        }
        GuiAction::NavigateSnapshotParent => {
            if let Some(snapshot_id) = s.gui.recovery.selected_snapshot_id.clone() {
                let mut next_rel = s.gui.recovery.snapshot_rel_path.clone();
                next_rel.pop();
                s.tasks.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::BrowseSnapshotDir {
                        snapshot_id,
                        rel_path: next_rel,
                    },
                );
            }
        }
        GuiAction::RequestRestoreSelectedSnapshot => {
            if let Some(modal) = build_recovery_restore_snapshot_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RefreshRecoveryDrives => {
            s.tasks
                .spawn_command(TaskSlot::RecoveryMeta, CoreCommand::ListRecoveryDrives);
        }
        GuiAction::SelectRecoverySource(source_path) => {
            s.last_auto_fetched_source = Some(source_path.clone());
            let mut cmds = vec![
                CoreCommand::InspectRecoverySource {
                    source_path: source_path.clone(),
                },
                CoreCommand::ReadRecoverySourceHex {
                    source_path: source_path.clone(),
                    offset: s.gui.recovery.sector_hex_offset,
                    length: 512,
                },
            ];
            if let Some(dest_dir) = s.gui.recovery.export_dest_dir.clone() {
                cmds.push(CoreCommand::CheckRecoveryDestination {
                    source_path: source_path.clone(),
                    dest_dir,
                });
            }
            if let Some(img_dest) = s.gui.recovery.image_dest_path.clone() {
                cmds.push(CoreCommand::CheckRecoveryDestination {
                    source_path,
                    dest_dir: img_dest,
                });
            }
            s.spawn_commands(TaskSlot::RecoveryMeta, cmds);
        }
        GuiAction::StartRecoveryScan => {
            if !s.gui.recovery.is_source_locked_encrypted()
                && let Some(source_path) = s.gui.recovery.selected_source_path.clone()
            {
                s.gui.recovery.clear_candidates();
                s.gui.recovery.virtual_tree.clear();
                #[cfg(feature = "rune-ui")]
                {
                    s.gui.widgets.sync_recovery_tree(&[]);
                    s.gui.widgets.recovery_preview_pixels = None;
                }
                s.gui.recovery.selected_candidate_ids.clear();
                s.gui.recovery.focused_candidate_id = None;
                s.gui.recovery.preview = None;
                s.gui.status_message =
                    tr(s.gui.active_lang(), "recovery.status.scanning").to_string();
                let categories = recovery_scan_categories(&s.gui.recovery.selected_categories);
                s.spawn_command(
                    TaskSlot::RecoveryScan,
                    CoreCommand::StartRecoveryScan {
                        source_path,
                        mode: s.gui.recovery.scan_mode,
                        categories,
                        resume_session_id: None,
                    },
                );
                s.gui.recovery.scanning = true;
            }
        }
        GuiAction::SubmitRecoveryScanBackgroundJob => {
            if !s.gui.recovery.is_source_locked_encrypted()
                && let Some(source_path) = s.gui.recovery.selected_source_path.clone()
            {
                let categories = recovery_scan_categories(&s.gui.recovery.selected_categories);
                submit_daemon_job_helper(
                    s,
                    format!("Recovery scan: {}", source_path.display()),
                    CoreCommand::StartRecoveryScan {
                        source_path,
                        mode: s.gui.recovery.scan_mode,
                        categories,
                        resume_session_id: None,
                    },
                );
            }
        }
        GuiAction::CancelRecoveryScan => {
            s.cancel_slot(TaskSlot::RecoveryScan);
            s.gui.status_message = "Recovery scan cancelled".to_string();
        }
        GuiAction::FocusRecoveryCandidate(candidate_id) => {
            if let Some(session_id) = s.gui.recovery.active_session_id.clone() {
                s.tasks.spawn_command(
                    TaskSlot::RecoveryPreview,
                    CoreCommand::PreviewRecoveryCandidate {
                        session_id,
                        candidate_id,
                    },
                );
            }
        }
        GuiAction::SetRecoveryExportDest(dest_dir) => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                s.tasks.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::CheckRecoveryDestination {
                        source_path,
                        dest_dir,
                    },
                );
            }
        }
        GuiAction::RequestExportRecoveryCandidates => {
            if let Some(modal) = build_recovery_export_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::SetRecoveryImageDest(dest_dir) => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                s.tasks.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::CheckRecoveryDestination {
                        source_path,
                        dest_dir,
                    },
                );
            }
        }
        GuiAction::StartRecoveryDiskImage => {
            if s.gui.recovery.can_start_imaging()
                && let (Some(source_path), Some(dest_img_path)) = (
                    s.gui.recovery.selected_source_path.clone(),
                    s.gui.recovery.image_dest_path.clone(),
                )
            {
                s.gui.status_message =
                    tr(s.gui.active_lang(), "recovery.status.imaging").to_string();
                s.spawn_command(
                    TaskSlot::RecoveryImage,
                    CoreCommand::CreateDiskImage {
                        source_path,
                        dest_img_path,
                        resume_map_path: s.gui.recovery.image_resume_map_path.clone(),
                        allow_unknown_destination: s.gui.recovery.image_allow_unknown_dest,
                    },
                );
                s.gui.recovery.imaging = true;
            }
        }
        GuiAction::SubmitRecoveryImageBackgroundJob => {
            if s.gui.recovery.can_start_imaging()
                && let (Some(source_path), Some(dest_img_path)) = (
                    s.gui.recovery.selected_source_path.clone(),
                    s.gui.recovery.image_dest_path.clone(),
                )
            {
                submit_daemon_job_helper(
                    s,
                    format!("Disk image: {}", source_path.display()),
                    CoreCommand::CreateDiskImage {
                        source_path,
                        dest_img_path,
                        resume_map_path: s.gui.recovery.image_resume_map_path.clone(),
                        allow_unknown_destination: s.gui.recovery.image_allow_unknown_dest,
                    },
                );
            }
        }
        GuiAction::CancelRecoveryDiskImage => {
            s.cancel_slot(TaskSlot::RecoveryImage);
            s.gui.status_message = "Disk imaging cancelled".to_string();
        }
        GuiAction::RefreshRecoverySessions => {
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::ListRecoverySessions { limit: 30 },
            );
        }
        GuiAction::LoadRecoverySession(session_id) => {
            s.gui.recovery.sub_tab = crate::state::RecoverySubTab::DeepScan;
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::LoadRecoverySession {
                    session_id,
                    category: None,
                    recoverability: None,
                    search: None,
                    limit: 500,
                    offset: 0,
                },
            );
        }
        GuiAction::ResumeRecoverySession(session_id) => {
            if let Some(sess) = s
                .gui
                .recovery
                .sessions
                .iter()
                .find(|sess| sess.id == session_id)
                .cloned()
            {
                s.gui.recovery.sub_tab = crate::state::RecoverySubTab::DeepScan;
                s.gui.recovery.selected_source_path = Some(PathBuf::from(&sess.source_path));
                let categories = recovery_scan_categories(&s.gui.recovery.selected_categories);
                s.spawn_command(
                    TaskSlot::RecoveryScan,
                    CoreCommand::StartRecoveryScan {
                        source_path: PathBuf::from(sess.source_path),
                        mode: s.gui.recovery.scan_mode,
                        categories,
                        resume_session_id: Some(session_id),
                    },
                );
                s.gui.recovery.scanning = true;
            }
        }
        GuiAction::RequestDeleteRecoverySession(session_id) => {
            s.gui.confirm_modal = Some(build_delete_recovery_session_modal(
                s.gui.config.lang,
                session_id,
            ));
        }
        GuiAction::StepRecoveryHexSector(_) | GuiAction::SetRecoveryHexOffset(_) => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                s.tasks.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::ReadRecoverySourceHex {
                        source_path,
                        offset: s.gui.recovery.sector_hex_offset,
                        length: 512,
                    },
                );
            }
        }
        _ => {}
    }

    s.gui.active_slot_count = s.tasks.active_count();
    s.sync_tray_menu();
    schedule_toast_prune(&s.gui, tx);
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

fn submit_daemon_job_helper(s: &mut RuneAppState, label: String, cmd: CoreCommand) {
    let Some(ctrl) = s.backend.daemon_control() else {
        s.gui.push_toast(
            GuiToastLevel::Warn,
            "Jobs",
            tr(s.gui.active_lang(), "jobs.daemon_offline"),
            None,
        );
        return;
    };
    let handle = s.app_handle.clone();
    s.rt_handle.spawn(async move {
        match ctrl.submit_background_job(label, cmd).await {
            Ok(info) => {
                let jobs = ctrl.list_background_jobs().await.unwrap_or_default();
                handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                    app.gui.background_jobs = jobs;
                    app.gui.jobs_drawer_open = true;
                    app.gui.push_toast(
                        GuiToastLevel::Info,
                        "Jobs",
                        format!("Submitted job: {}", info.label),
                        None,
                    );
                    schedule_toast_prune(&app.gui, tx);
                });
            }
            Err(err) => {
                let is_disconnect = is_daemon_ipc_disconnect_error(&err);
                let msg = err.to_string();
                handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                    if is_disconnect {
                        app.fallback_to_standalone(
                            Some(format!(
                                "Disconnected from daemon ({msg}); switched to standalone mode."
                            )),
                            GuiToastLevel::Warn,
                            tx,
                        );
                    } else {
                        app.gui.apply_event(CoreEvent::Error(msg));
                    }
                    schedule_toast_prune(&app.gui, tx);
                });
            }
        }
    });
}

fn execute_confirmed_action(s: &mut RuneAppState, action: GuiConfirmAction) {
    match action {
        GuiConfirmAction::CleanItems { items, mode, .. }
        | GuiConfirmAction::CleanMediaDuplicates { items, mode }
        | GuiConfirmAction::CleanExactDuplicates { items, mode }
        | GuiConfirmAction::CleanHygiene { items, mode }
        | GuiConfirmAction::CleanBrokenFiles { items, mode }
        | GuiConfirmAction::CleanOrphans { items, mode }
        | GuiConfirmAction::CleanExternalVolume { items, mode } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::CleanItems {
                    items,
                    mode,
                    allow_active: false,
                },
            );
        }
        GuiConfirmAction::SmartCareApply { items, dry_run } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ApplySmartCareSafe { items, dry_run },
            );
        }
        GuiConfirmAction::ReapAgents { action, dry_run } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ReapAgents { action, dry_run },
            );
        }
        GuiConfirmAction::UninstallApp {
            app_identifier,
            remnants_only,
            mode,
            keep_data,
        } => {
            let reset_mode = matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::UninstallApp {
                    app_identifier,
                    remnants_only,
                    mode,
                    keep_data,
                },
            );
            if reset_mode {
                s.gui.deletion_mode = DeletionMode::Trash;
            }
        }
        GuiConfirmAction::ApplyOptimization {
            recommendation,
            dry_run,
        } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ApplyOptimization {
                    recommendation,
                    dry_run,
                    credential: ElevationCredential::NativePrompt,
                },
            );
        }
        GuiConfirmAction::RunHygieneProfile {
            profile_name,
            dry_run,
        } => {
            s.tasks.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::RunHygieneProfile {
                    profile_name,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::SlimUniversalApps { paths, dry_run } => {
            if dry_run || s.gui.profile.privilege != PrivilegeLevel::User {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::SlimUniversalApps {
                        paths,
                        dry_run,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
            } else {
                s.gui.widgets.clear_password();
                s.gui.elevation_prompt = Some(GuiElevationPrompt {
                    target: ElevationTarget::Slim { paths, dry_run },
                    items: Vec::new(),
                    elevated_items: Vec::new(),
                    optimization: None,
                    mode: None,
                    password_supported: s.gui.profile.supports_password_elevation(),
                    error: None,
                    attempts: 0,
                    submitting: false,
                });
            }
        }
        GuiConfirmAction::RestoreTrashItems {
            item_ids,
            dest_dir,
            conflict_policy,
            dry_run,
        } => {
            s.gui.busy = true;
            s.tasks.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::RestoreTrashItems {
                    item_ids,
                    dest_dir,
                    conflict_policy,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::RestoreSnapshotItems {
            snapshot_id,
            rel_paths,
            dest_dir,
            conflict_policy,
            dry_run,
        } => {
            s.gui.busy = true;
            s.tasks.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::RestoreSnapshotItems {
                    snapshot_id,
                    rel_paths,
                    dest_dir,
                    conflict_policy,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::ExportRecoveryCandidates {
            session_id,
            candidate_ids,
            dest_dir,
            conflict_policy,
            allow_unknown_destination,
            dry_run,
        } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::ExportRecoveryCandidates {
                    session_id,
                    candidate_ids,
                    dest_dir,
                    conflict_policy,
                    allow_unknown_destination,
                    dry_run,
                },
            );
            s.gui.recovery.exporting = true;
        }
        GuiConfirmAction::DeleteRecoverySession { session_id } => {
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::DeleteRecoverySession { session_id },
            );
        }
        GuiConfirmAction::ApplyUpdate => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Update,
                CoreCommand::ApplyUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Gui,
                },
            );
            s.gui.update_applying = true;
        }
        GuiConfirmAction::StopDaemon => {
            if let Some(ctrl) = s.backend.daemon_control() {
                let handle = s.app_handle.clone();
                s.rt_handle.spawn(async move {
                    let res = ctrl.request_shutdown(true, false).await;
                    handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                        match res {
                            Ok((true, msg)) => {
                                app.fallback_to_standalone(Some(msg), GuiToastLevel::Info, tx);
                            }
                            Ok((false, msg)) => {
                                app.gui.push_toast(GuiToastLevel::Warn, "Daemon", msg, None);
                            }
                            Err(err) if is_daemon_ipc_disconnect_error(&err) => {
                                app.fallback_to_standalone(
                                    Some(
                                        "Daemon stopped; switched to standalone mode.".to_string(),
                                    ),
                                    GuiToastLevel::Info,
                                    tx,
                                );
                            }
                            Err(err) => {
                                app.gui.apply_event(CoreEvent::Error(err.to_string()));
                            }
                        }
                        schedule_toast_prune(&app.gui, tx);
                    });
                });
            }
        }
    }
}

fn submit_password_elevation(s: &mut RuneAppState) {
    let Some(prompt) = &s.gui.elevation_prompt else {
        return;
    };
    if prompt.submitting || !prompt.password_supported {
        return;
    }
    if s.gui.widgets.password_edit.text.is_empty() {
        if let Some(p) = &mut s.gui.elevation_prompt {
            p.error = Some("Enter your administrator password".to_string());
        }
        return;
    }
    let password = std::mem::take(&mut s.gui.widgets.password_edit.text);
    s.gui.widgets.clear_password();
    let credential = ElevationCredential::Password(ElevationPassword::new(password));
    dispatch_elevation_command(s, credential);
}

fn submit_native_elevation(s: &mut RuneAppState) {
    let Some(prompt) = &s.gui.elevation_prompt else {
        return;
    };
    if prompt.submitting {
        return;
    }
    s.gui.widgets.clear_password();
    dispatch_elevation_command(s, ElevationCredential::NativePrompt);
}

fn dispatch_elevation_command(s: &mut RuneAppState, credential: ElevationCredential) {
    let target = {
        let Some(prompt) = &mut s.gui.elevation_prompt else {
            return;
        };
        prompt.error = None;
        prompt.target.clone()
    };

    let cmd = match target {
        ElevationTarget::CleanBatch { items, mode, .. } => CoreCommand::CleanItemsElevated {
            items,
            mode,
            allow_active: false,
            credential,
        },
        ElevationTarget::Optimize(recommendation) => CoreCommand::ApplyOptimization {
            recommendation,
            dry_run: false,
            credential,
        },
        ElevationTarget::TouchId { enabled, dry_run } => CoreCommand::SetTouchId {
            enabled,
            dry_run,
            credential,
        },
        ElevationTarget::Slim { paths, dry_run } => CoreCommand::SlimUniversalApps {
            paths,
            dry_run,
            credential,
        },
    };
    s.gui.busy = true;
    s.spawn_command(TaskSlot::Mutation, cmd);
    if let Some(prompt) = &mut s.gui.elevation_prompt {
        prompt.submitting = true;
    }
}

type ThemeCacheEntry = ((ThemeKind, bool), Arc<BroomieTheme>);

fn resolve_cached_theme(kind: ThemeKind, system_dark: bool) -> Arc<BroomieTheme> {
    thread_local! {
        static CACHE: std::cell::RefCell<Vec<ThemeCacheEntry>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some((_, theme)) = cache.iter().find(|(key, _)| *key == (kind, system_dark)) {
            return Arc::clone(theme);
        }
        let theme = Arc::new(BroomieTheme::resolve(kind, system_dark));
        if cache.len() >= 16 {
            cache.clear();
        }
        cache.push(((kind, system_dark), Arc::clone(&theme)));
        theme
    })
}

fn render_shell<S: GuiHost>(
    host: &S,
    cx: &mut Cx<S>,
    popup_menu: Option<&PopupMenuRequest>,
    field_menu: Option<&FieldMenuRequest>,
    on_close_popup: fn(&mut S, Option<&str>, &mut Tx),
    on_close_field: fn(&mut S, Option<&str>, &mut Tx),
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let gui = host.gui();
    let active_theme_kind = if gui.settings_dirty {
        gui.settings_draft.theme
    } else {
        gui.config.theme
    };
    let active_lang = if gui.settings_dirty {
        gui.settings_draft.lang
    } else {
        gui.config.lang
    };
    let theme_arc = resolve_cached_theme(active_theme_kind, cx.system_dark());
    let theme = &*theme_arc;
    let k = &theme.kit;

    let mut layer = Vec::new();
    let sidebar_el = render_sidebar(gui, theme, active_lang, dispatch);
    let header_el = render_header(gui, theme, active_lang, cx, dispatch);
    let content_el = views::render_active_section(host, gui, theme, cx, &mut layer, dispatch);

    let mut main_pane = col()
        .key("main-pane")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(header_el);

    if let Some(upd) = &gui.update_check
        && upd.update_available
        && !gui.update_banner_dismissed
        && gui.section != GuiSection::Update
    {
        let banner_text = format!(
            "{} — v{} ({} v{})",
            tr(active_lang, "update.banner_available"),
            upd.latest_version,
            tr(active_lang, "update.current_version"),
            upd.current_version
        );
        let banner = row()
            .key("update-available-banner")
            .role("status")
            .label(banner_text.clone())
            .w_full()
            .px(16.0)
            .py(8.0)
            .gap(10.0)
            .center_y()
            .fill(k.c.info.bg)
            .border(1.0, k.c.info.border)
            .child(
                text(banner_text)
                    .font(k.ty.small_medium)
                    .color(k.c.info.fg)
                    .a11y_hidden(),
            )
            .child(spacer())
            .child(
                Button::new(tr(active_lang, "update.banner_action"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::Navigate(GuiSection::Update));
                    })
                    .build(k)
                    .key("update-banner-open-btn"),
            )
            .child(
                Button::new("Dismiss")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .icon(&glyphs::CLOSE)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DismissUpdateBanner);
                    })
                    .build(k)
                    .key("update-banner-dismiss-btn"),
            );
        main_pane = main_pane.child(banner);
    }

    let main_pane = main_pane.child(
        col()
            .key("main-scroll")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .padding(16.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content_el),
    );

    let shell = SplitView::new(main_pane)
        .sidebar(
            &gui.widgets.sidebar_pane,
            |s: &mut S| &mut s.gui_mut().widgets.sidebar_pane,
            sidebar_el,
        )
        .titlebar_inset(cx.titlebar_inset())
        .flat_main(true)
        .reduced_motion(cx.is_reduced_motion())
        .build(k);

    mount_global_overlays(
        gui,
        theme,
        active_lang,
        OverlayMenuState {
            popup_menu,
            field_menu,
            on_close_popup,
            on_close_field,
        },
        &mut layer,
        dispatch,
    );

    if let Some(toast_overlay) = render_toast_region(gui, theme, active_lang, dispatch) {
        layer.push(toast_overlay);
    }

    rune_kit::root(el().w_full().h_full().fill(k.c.bg_base).child(shell), layer)
}

/// Pure Rune view function rendering [`GuiState`] directly (usable in headless [`Runtime`] tests).
pub fn view_gui(state: &GuiState, cx: &mut Cx<GuiState>) -> El {
    render_shell(
        state,
        cx,
        None,
        None,
        |_, _, _| {},
        |_, _, _| {},
        dispatch_headless,
    )
}

/// Creates a headless [`rune::Runtime`] for testing [`GuiState`] rendering without a window server.
pub fn new_headless_runtime(state: GuiState, viewport: (f32, f32)) -> Runtime<GuiState> {
    Runtime::new(state, view_gui, viewport, Env::new(true, 1.0))
}

fn view_app_state(state: &RuneAppState, cx: &mut Cx<RuneAppState>) -> El {
    render_shell(
        state,
        cx,
        state.popup_menu.as_ref(),
        state.field_menu.as_ref(),
        |s: &mut RuneAppState, picked, tx| {
            s.popup_menu = None;
            tx.resolve_popup_menu(picked);
        },
        |s: &mut RuneAppState, picked, tx| {
            s.field_menu = None;
            tx.resolve_field_menu(picked);
        },
        dispatch_live,
    )
}

fn handle_global_key_capture(s: &mut RuneAppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if Chord::parse("mod+p").is_ok_and(|c| c.matches_tx(ev, tx)) {
        dispatch_live(s, tx, GuiAction::ToggleCommandPalette);
        return true;
    }
    if Chord::parse("mod+f").is_ok_and(|c| c.matches_tx(ev, tx)) {
        tx.focus("header-search-input", true);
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
    }
    false
}

fn poll_app_state(s: &mut RuneAppState, _elapsed_secs: f64, tx: &mut Tx) -> bool {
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
            s.gui.active_slot_count = s.tasks.active_count();
        }
        tx.wake_after(LIVE_POLL_INTERVAL);
    } else if !s.window_visible && s.tray.is_some() {
        if now.duration_since(s.last_tray_poll) >= TRAY_POLL_INTERVAL {
            s.last_tray_poll = now;
            s.tasks
                .spawn_command(TaskSlot::MonitorTick, CoreCommand::SampleResources);
        }
        tx.wake_after(TRAY_POLL_INTERVAL);
    }

    changed
}

/// Launches the native GPU desktop UI wired to `backend` and a new multi-threaded Tokio runtime.
pub fn run_gui(backend: Arc<dyn CoreBackend>) -> ! {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("broomie-gui failed to initialize async runtime: {err}");
            std::process::exit(1);
        }
    };
    let handle = rt.handle().clone();
    let _rt = rt;
    run_gui_with_handle(backend, handle)
}

/// Launches the native GPU desktop UI wired to `backend` and an existing Tokio [`tokio::runtime::Handle`].
pub fn run_gui_with_handle(backend: Arc<dyn CoreBackend>, rt_handle: tokio::runtime::Handle) -> ! {
    if let Err(err) = rune::set_app_icon(EMBEDDED_APP_PNG.to_vec()) {
        tracing::debug!(%err, "unable to set runtime app icon");
    }

    let adapter = GuiAdapter::new(Arc::clone(&backend));
    let initial_gui = adapter.initial_state();
    let initial_theme = BroomieTheme::resolve(initial_gui.config.theme, true);
    let home_dir = backend.paths().home;
    let last_diag_id = Arc::new(AtomicU64::new(global_diagnostics().latest_id()));

    let mut spec = AppSpec::new(
        "broomie",
        (1240.0, 820.0),
        || unreachable!("overridden by App::init"),
        view_app_state,
    );
    spec.min_size = Some((960.0, 620.0));
    spec.poll = Some(poll_app_state);

    let app = App::new(spec)
        .app_id("dev.broomie.app")
        .titlebar(Titlebar::new(38.0))
        .tab_visits_controls(true)
        .color_scheme(initial_theme.color_scheme())
        .keep_running()
        .on_key_capture(handle_global_key_capture)
        .on_popup_menu(|s: &mut RuneAppState, req: PopupMenuRequest, _tx| {
            s.popup_menu = Some(req);
        })
        .on_field_menu(|s: &mut RuneAppState, req: FieldMenuRequest, _tx| {
            s.field_menu = Some(req);
        })
        .on_visibility(|s: &mut RuneAppState, visible: bool, tx: &mut Tx| {
            s.window_visible = visible;
            s.sync_tray_menu();
            if visible {
                tx.wake_after(LIVE_POLL_INTERVAL);
            }
        })
        .on_close_request(|s: &mut RuneAppState, tx: &mut Tx| {
            if s.gui.active_minimize_to_tray() {
                s.ensure_tray();
                if should_hide_to_tray(s.gui.active_minimize_to_tray(), s.tray.is_some()) {
                    s.window_visible = false;
                    s.sync_tray_menu();
                    tx.wake_after(TRAY_POLL_INTERVAL);
                    return CloseResponse::Close;
                }
                tracing::warn!(
                    "minimize_to_tray is enabled but system tray is unavailable; quitting normally"
                );
            }
            s.tray = None;
            s.last_tray_fingerprint = None;
            tx.quit();
            CloseResponse::Close
        });

    let handle = app.handle();
    let init_handle = handle.clone();
    let init_backend = Arc::clone(&backend);
    let init_rt = rt_handle.clone();
    let init_home = home_dir.clone();
    let init_diag = Arc::clone(&last_diag_id);

    let app = app.init(move || {
        let mut state = RuneAppState {
            gui: initial_gui,
            backend: Arc::clone(&init_backend),
            rt_handle: init_rt.clone(),
            tasks: GuiTaskManager::new(
                init_rt,
                Arc::clone(&init_backend),
                init_handle.clone(),
                init_diag,
            ),
            home_dir: init_home,
            tray: None,
            tray_rx: None,
            last_tray_fingerprint: None,
            window_visible: true,
            popup_menu: None,
            field_menu: None,
            last_live_poll: Instant::now(),
            last_tray_poll: Instant::now(),
            last_auto_fetched_snapshot: None,
            last_auto_fetched_source: None,
            app_handle: init_handle,
        };
        state.ensure_tray();
        let (slot, cmds) =
            build_section_commands(&state.gui, &state.home_dir, GuiSection::Dashboard);
        state.gui.busy = true;
        state.spawn_commands(slot, cmds);
        state.spawn_command(
            TaskSlot::Update,
            CoreCommand::CheckUpdate {
                repo: DEFAULT_UPDATE_REPO.to_string(),
                target_package: UpdatePackage::Gui,
                force: false,
            },
        );
        state.gui.update_checking = true;
        state.gui.active_slot_count = state.tasks.active_count();
        state
    });

    app.run();
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use broomie_core::MockCoreBackend;
    use broomie_core::analyzer::{
        MediaDuplicateGroup, MediaDuplicateReport, MediaItem, MediaKind, OrphanedAppEntry,
        RemnantConfidence, RemnantKind,
    };
    use broomie_core::platform::PrivilegeLevel;

    use super::*;
    use crate::state::DiskSubView;

    #[test]
    fn disk_hygiene_scan_button_dispatches_scan_exact_duplicates() {
        let backend = MockCoreBackend::new();
        let mut state = GuiState::new(backend.profile(), backend.config());
        state.section = GuiSection::Disk;
        state.disk_subview = DiskSubView::Duplicates;

        let mut rt = new_headless_runtime(state, (1280.0, 900.0));
        rt.frame(0.0);

        let (bx, by) = rt
            .find("disk-hygiene-scan-btn")
            .expect("disk-hygiene-scan-btn");
        rt.pointer_down(bx, by);
        rt.pointer_up(bx, by);
        rt.frame(0.0);

        assert_eq!(rt.state.status_message, "Scanning duplicates & hygiene...");
    }

    #[test]
    fn media_duplicates_and_orphans_strictly_enforce_trash_mode() {
        let backend = MockCoreBackend::new();
        let mut state = GuiState::new(backend.profile(), backend.config());
        state.deletion_mode = DeletionMode::Permanent;

        let media_keep = PathBuf::from("/tmp/photo_keep.jpg");
        let media_drop = PathBuf::from("/tmp/photo_drop.jpg");
        state.media_duplicates = Some(MediaDuplicateReport {
            scanned_images: 2,
            scanned_audio: 0,
            scanned_video: 0,
            cache_hits: 0,
            video_skipped_no_ffmpeg: false,
            groups: vec![MediaDuplicateGroup {
                group_key: "grp-1".to_string(),
                kind: MediaKind::Image,
                max_hamming_distance: 2,
                wasted_bytes: 1024,
                items: vec![
                    MediaItem {
                        path: media_keep,
                        kind: MediaKind::Image,
                        size_bytes: 1024,
                        width: Some(100),
                        height: Some(100),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: false,
                        dhash: Some(1),
                        audio_key: None,
                        is_recommended_keep: true,
                    },
                    MediaItem {
                        path: media_drop.clone(),
                        kind: MediaKind::Image,
                        size_bytes: 1024,
                        width: Some(100),
                        height: Some(100),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: false,
                        dhash: Some(3),
                        audio_key: None,
                        is_recommended_keep: false,
                    },
                ],
            }],
            total_wasted_bytes: 1024,
        });
        state.selected_media_paths.insert(media_drop);

        handle_request_clean_media_duplicates(&mut state);
        let media_modal = state.confirm_modal.take().expect("media confirm modal");
        assert_eq!(media_modal.mode, Some(DeletionMode::Trash));
        assert!(!media_modal.is_danger);
        assert!(matches!(
            media_modal.action,
            GuiConfirmAction::CleanMediaDuplicates {
                mode: DeletionMode::Trash,
                ..
            }
        ));

        state.deletion_mode = DeletionMode::Shred;
        state.orphaned_app_data = vec![OrphanedAppEntry {
            id: "orphan-1".to_string(),
            app_guess: "OldApp".to_string(),
            path: PathBuf::from("/tmp/OldApp"),
            size_bytes: 2048,
            kind: RemnantKind::Cache,
            confidence: RemnantConfidence::High,
            reason: "Stale app data".to_string(),
            selected_by_default: false,
        }];
        state.selected_orphan_ids.insert("orphan-1".to_string());

        handle_request_clean_orphans(&mut state);
        let orphan_modal = state.confirm_modal.take().expect("orphan confirm modal");
        assert_eq!(orphan_modal.mode, Some(DeletionMode::Trash));
        assert!(!orphan_modal.is_danger);
        assert!(matches!(
            orphan_modal.action,
            GuiConfirmAction::CleanOrphans {
                mode: DeletionMode::Trash,
                ..
            }
        ));

        // Verify media clean still respects PrivilegeLevel::User elevation routing
        state.profile.privilege = PrivilegeLevel::User;
        assert!(state.elevation_prompt.is_none());
        handle_request_clean_media_duplicates(&mut state);
        assert!(state.confirm_modal.is_some());
    }

    #[test]
    fn dashboard_init_and_monitor_init_are_separate_from_monitor_tick() {
        let backend = MockCoreBackend::new();
        let gui = GuiState::new(backend.profile(), backend.config());
        let home = PathBuf::from("/tmp");

        let (dash_slot, dash_cmds) = build_section_commands(&gui, &home, GuiSection::Dashboard);
        assert_eq!(dash_slot, TaskSlot::DashboardInit);
        assert_ne!(dash_slot, TaskSlot::MonitorTick);
        assert!(
            dash_cmds
                .iter()
                .any(|c| matches!(c, CoreCommand::ScanCleaners { .. }))
        );
        assert!(
            dash_cmds
                .iter()
                .any(|c| matches!(c, CoreCommand::SampleHardwareHealth))
        );

        let (mon_slot, mon_cmds) = build_section_commands(&gui, &home, GuiSection::Monitor);
        assert_eq!(mon_slot, TaskSlot::MonitorInit);
        assert_ne!(mon_slot, TaskSlot::MonitorTick);
        assert!(
            mon_cmds
                .iter()
                .any(|c| matches!(c, CoreCommand::SampleHardwareHealth))
        );
    }

    #[test]
    fn on_slot_cancelled_resets_all_slot_owned_busy_flags() {
        let backend = MockCoreBackend::new();
        let mut gui = GuiState::new(backend.profile(), backend.config());

        gui.update_checking = true;
        gui.update_applying = true;
        on_slot_cancelled(&mut gui, TaskSlot::Update);
        assert!(!gui.update_checking);
        assert!(!gui.update_applying);

        gui.recovery.scanning = true;
        on_slot_cancelled(&mut gui, TaskSlot::RecoveryScan);
        assert!(!gui.recovery.scanning);

        gui.recovery.imaging = true;
        on_slot_cancelled(&mut gui, TaskSlot::RecoveryImage);
        assert!(!gui.recovery.imaging);

        gui.recovery.exporting = true;
        on_slot_cancelled(&mut gui, TaskSlot::RecoveryExport);
        assert!(!gui.recovery.exporting);

        gui.elevation_prompt = Some(GuiElevationPrompt {
            target: ElevationTarget::TouchId {
                enabled: true,
                dry_run: false,
            },
            items: Vec::new(),
            elevated_items: Vec::new(),
            optimization: None,
            mode: None,
            password_supported: true,
            error: None,
            attempts: 0,
            submitting: true,
        });
        on_slot_cancelled(&mut gui, TaskSlot::Mutation);
        assert!(!gui.elevation_prompt.as_ref().expect("prompt").submitting);
    }

    #[test]
    fn should_hide_to_tray_requires_active_tray() {
        assert!(!should_hide_to_tray(true, false));
        assert!(!should_hide_to_tray(false, true));
        assert!(!should_hide_to_tray(false, false));
        assert!(should_hide_to_tray(true, true));
    }

    struct FakeDaemonControl;
    impl broomie_core::DaemonControl for FakeDaemonControl {
        fn daemon_status<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<broomie_core::DaemonStatusInfo, BroomieError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("daemon IPC connection closed".into())) })
        }
        fn list_background_jobs<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Vec<broomie_core::BackgroundJobInfo>, BroomieError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn submit_background_job<'life0, 'async_trait>(
            &'life0 self,
            _label: String,
            _cmd: CoreCommand,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<broomie_core::BackgroundJobInfo, BroomieError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("daemon IPC connection closed".into())) })
        }
        fn attach_background_job<'life0, 'async_trait>(
            &'life0 self,
            _job_id: String,
            _events: mpsc::Sender<CoreEvent>,
            _cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<broomie_core::BackgroundJobInfo, BroomieError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("daemon IPC connection closed".into())) })
        }
        fn cancel_background_job<'life0, 'async_trait>(
            &'life0 self,
            _job_id: String,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<bool, BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(false) })
        }
        fn request_shutdown<'life0, 'async_trait>(
            &'life0 self,
            _graceful: bool,
            _force: bool,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(bool, String), BroomieError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok((true, "Daemon stopped".into())) })
        }
    }

    struct FakeDaemonBackend {
        inner: MockCoreBackend,
    }
    impl CoreBackend for FakeDaemonBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.execute(cmd, events, cancel)
        }
        fn profile(&self) -> broomie_core::platform::PlatformProfile {
            self.inner.profile()
        }
        fn config(&self) -> broomie_core::BroomieConfig {
            self.inner.config()
        }
        fn paths(&self) -> broomie_core::platform::StandardPaths {
            self.inner.paths()
        }
        fn runtime_info(&self) -> broomie_core::BackendRuntimeInfo {
            broomie_core::BackendRuntimeInfo {
                mode: BackendMode::Daemon {
                    pid: 4242,
                    uptime_secs: 10,
                    active_jobs: 1,
                    persistent: false,
                    socket_path: "/tmp/broomie.sock".to_string(),
                },
                build_id: "test-build".to_string(),
            }
        }
        fn daemon_control(&self) -> Option<Arc<dyn broomie_core::DaemonControl>> {
            Some(Arc::new(FakeDaemonControl))
        }
    }

    #[tokio::test]
    async fn fallback_to_standalone_updates_both_backends_and_emits_single_toast() {
        assert!(is_daemon_ipc_disconnect_error(&BroomieError::Other(
            "daemon IPC connection closed".to_string()
        )));
        assert!(is_daemon_ipc_disconnect_error(&BroomieError::Io(
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe closed")
        )));
        assert!(!is_daemon_ipc_disconnect_error(&BroomieError::Other(
            "permission denied".to_string()
        )));

        let daemon_backend: Arc<dyn CoreBackend> = Arc::new(FakeDaemonBackend {
            inner: MockCoreBackend::new(),
        });
        let standalone_backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let mut gui = GuiState::from_backend(daemon_backend.as_ref());
        assert!(matches!(gui.runtime_info.mode, BackendMode::Daemon { .. }));

        let spec = AppSpec::new("test", (800.0, 600.0), || unreachable!(), view_app_state);
        let app = App::new(spec);
        let handle = app.handle();
        let mut app_backend = Arc::clone(&daemon_backend);
        let mut tasks = GuiTaskManager::new(
            tokio::runtime::Handle::current(),
            Arc::clone(&daemon_backend),
            handle,
            Arc::new(AtomicU64::new(0)),
        );
        // Simulate an in-flight update task that had set update_checking = true
        gui.update_checking = true;
        tasks.slots.insert(
            TaskSlot::Update,
            ActiveSlot {
                gen_id: 99,
                cancel: CancellationToken::new(),
            },
        );

        let transitioned = fallback_to_standalone_with(
            &mut gui,
            &mut app_backend,
            &mut tasks,
            Arc::clone(&standalone_backend),
            Some("Switched to standalone".to_string()),
            GuiToastLevel::Warn,
        );
        assert!(transitioned);
        assert!(app_backend.daemon_control().is_none());
        assert!(tasks.backend.daemon_control().is_none());
        assert!(matches!(gui.runtime_info.mode, BackendMode::Standalone));
        assert!(!gui.update_checking);
        assert_eq!(gui.toasts.len(), 1);

        // Second disconnect notification must NOT emit a duplicate toast
        let second = fallback_to_standalone_with(
            &mut gui,
            &mut app_backend,
            &mut tasks,
            standalone_backend,
            Some("Duplicate disconnect".to_string()),
            GuiToastLevel::Warn,
        );
        assert!(!second);
        assert_eq!(gui.toasts.len(), 1);
    }

    #[test]
    fn tray_fingerprint_skips_unchanged_and_syncs_on_change() {
        let backend = MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        let mut cached: Option<TrayFingerprint> = None;

        let fp0 = TrayFingerprint::from_gui(&gui, true);
        assert!(should_sync_tray(&mut cached, fp0));
        // Repeated sync with identical state (e.g. hover or search keystroke) must be skipped
        assert!(!should_sync_tray(
            &mut cached,
            TrayFingerprint::from_gui(&gui, true)
        ));

        // Visibility change triggers sync
        assert!(should_sync_tray(
            &mut cached,
            TrayFingerprint::from_gui(&gui, false)
        ));
        assert!(!should_sync_tray(
            &mut cached,
            TrayFingerprint::from_gui(&gui, false)
        ));

        // Update availability change triggers sync
        gui.apply_event(CoreEvent::UpdateCheckReady(
            broomie_core::UpdateCheckResult {
                current_version: "0.2.0".to_string(),
                latest_version: "0.3.0".to_string(),
                update_available: true,
                release_url: "https://example.invalid".to_string(),
                asset_name: None,
                asset_url: None,
                sha256_url: None,
                notes_excerpt: None,
                from_cache: false,
                checked_at: Some(chrono::Utc::now()),
                next_check_at: Some(chrono::Utc::now()),
            },
        ));
        assert!(should_sync_tray(
            &mut cached,
            TrayFingerprint::from_gui(&gui, false)
        ));
        assert!(!should_sync_tray(
            &mut cached,
            TrayFingerprint::from_gui(&gui, false)
        ));
    }

    #[tokio::test]
    async fn drain_batched_events_coalesces_recovery_progress_and_candidates() {
        use broomie_core::recovery::{
            DiskImageProgress, Extent, Recoverability, RecoveryScanProgress, RecoveryScanSummary,
            RecoverySourceKind, RecoveryTier, RecoveryTimestamps, ScanMode, ValidationLevel,
        };

        let (tx, rx) = mpsc::channel::<CoreEvent>(32);
        let make_cand = |id: u64, name: &str| RecoveryCandidate {
            id,
            tier: RecoveryTier::RawCarving,
            category: MediaCategory::Image,
            kind: "png".to_string(),
            extension: "png".to_string(),
            original_name: Some(name.to_string()),
            virtual_path: Some(format!("/{name}")),
            offset: id * 1024,
            extents: vec![Extent {
                offset: id * 1024,
                length: 512,
            }],
            size_bytes: 512,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps::default(),
            resident_data: None,
        };

        tx.send(CoreEvent::RecoveryScanProgress {
            session_id: "s1".to_string(),
            progress: RecoveryScanProgress {
                phase: "carving-1".to_string(),
                bytes_scanned: 100,
                total_bytes: 1000,
                candidates_found: 1,
                bad_sector_ranges: 0,
            },
        })
        .await
        .unwrap();
        tx.send(CoreEvent::RecoveryScanProgress {
            session_id: "s1".to_string(),
            progress: RecoveryScanProgress {
                phase: "carving-2".to_string(),
                bytes_scanned: 500,
                total_bytes: 1000,
                candidates_found: 2,
                bad_sector_ranges: 0,
            },
        })
        .await
        .unwrap();
        tx.send(CoreEvent::RecoveryCandidateFound {
            session_id: "s1".to_string(),
            candidate: make_cand(1, "first.png"),
        })
        .await
        .unwrap();
        tx.send(CoreEvent::RecoveryCandidateFound {
            session_id: "s1".to_string(),
            candidate: make_cand(1, "first_updated.png"),
        })
        .await
        .unwrap();
        tx.send(CoreEvent::RecoveryCandidateFound {
            session_id: "s1".to_string(),
            candidate: make_cand(2, "second.png"),
        })
        .await
        .unwrap();
        tx.send(CoreEvent::DiskImageProgress(DiskImageProgress {
            bytes_done: 2048,
            total_bytes: 4096,
            bytes_unreadable: 0,
            current_offset: 2048,
        }))
        .await
        .unwrap();
        drop(tx);

        let backend = MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        let mut flush_calls = 0usize;
        drain_batched_events(rx, |prog, candidates, ev| {
            flush_calls += 1;
            if let Some(p) = prog {
                gui.apply_event(p);
            }
            if !candidates.is_empty() {
                gui.apply_recovery_candidate_batch(candidates);
            }
            if let Some(e) = ev {
                gui.apply_event(e);
            }
        })
        .await;

        assert_eq!(
            flush_calls, 1,
            "all rapid progress/candidates flush in one batch"
        );
        assert_eq!(gui.recovery.candidates.len(), 2);
        assert_eq!(
            gui.recovery.candidates[0].original_name.as_deref(),
            Some("first_updated.png")
        );
        assert_eq!(
            gui.recovery.image_progress.as_ref().map(|p| p.bytes_done),
            Some(2048)
        );

        // Completion moves candidates out of summary without retaining a second copy
        gui.apply_event(CoreEvent::RecoveryScanCompleted {
            session_id: "s1".to_string(),
            summary: RecoveryScanSummary {
                source_path: PathBuf::from("/dev/loop0"),
                source_kind: RecoverySourceKind::Volume,
                filesystem: "ext4".to_string(),
                mode: ScanMode::UnusedOnly,
                total_bytes: 1000,
                bytes_scanned: 1000,
                candidates: vec![make_cand(1, "first_final.png"), make_cand(2, "second.png")],
                virtual_tree: None,
                bad_ranges: Vec::new(),
                warnings: Vec::new(),
                cancelled: false,
            },
            virtual_tree: Vec::new(),
        });
        assert_eq!(gui.recovery.candidates.len(), 2);
        assert!(
            gui.recovery
                .scan_summary
                .as_ref()
                .is_some_and(|s| s.candidates.is_empty()),
            "scan_summary must not store a duplicate copy of candidates"
        );
    }

    #[test]
    fn treemap_hover_leave_guard_and_memoization() {
        let backend = MockCoreBackend::new();
        let mut state = GuiState::from_backend(&backend);
        state.section = GuiSection::Disk;
        state.disk_subview = DiskSubView::SpaceLens;
        state.apply_event(CoreEvent::DiskTreeReady(
            broomie_core::analyzer::DiskTreeNode {
                name: "root".to_string(),
                path: PathBuf::from("/tmp/root"),
                size_bytes: 1000,
                apparent_bytes: 1000,
                file_count: 10,
                dir_count: 2,
                is_dir: true,
                modified_at: None,
                children: vec![
                    broomie_core::analyzer::DiskTreeNode {
                        name: "alpha".to_string(),
                        path: PathBuf::from("/tmp/root/alpha"),
                        size_bytes: 600,
                        apparent_bytes: 600,
                        file_count: 6,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: None,
                        children: Vec::new(),
                    },
                    broomie_core::analyzer::DiskTreeNode {
                        name: "beta".to_string(),
                        path: PathBuf::from("/tmp/root/beta"),
                        size_bytes: 400,
                        apparent_bytes: 400,
                        file_count: 4,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: None,
                        children: Vec::new(),
                    },
                ],
            },
        ));

        let mut rt = new_headless_runtime(state, (1280.0, 900.0));
        rt.frame(0.0);
        let (hits0, misses0) = rt.state.treemap_cache_stats();
        assert_eq!(misses0, 1);
        assert_eq!(hits0, 0);

        let (ax, ay) = rt.find("disk-treemap-tile-0").expect("tile 0");
        let (bx, by) = rt.find("disk-treemap-tile-1").expect("tile 1");

        // Hover tile 0 -> tile 1 -> check out-of-order leave guard and treemap cache hits
        rt.pointer_move(ax, ay);
        rt.frame(0.0);
        assert_eq!(
            rt.state.treemap_hovered_path,
            Some(PathBuf::from("/tmp/root/alpha"))
        );

        rt.pointer_move(bx, by);
        rt.frame(0.0);
        assert_eq!(
            rt.state.treemap_hovered_path,
            Some(PathBuf::from("/tmp/root/beta"))
        );

        let (hits1, misses1) = rt.state.treemap_cache_stats();
        assert_eq!(misses1, 1, "hover frames must reuse memoized treemap rects");
        assert!(hits1 >= 2);
    }

    #[test]
    fn large_cleaner_list_pagination_caps_dom_and_pages() {
        use broomie_core::ScanSummary;
        use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};

        let backend = MockCoreBackend::new();
        let mut state = GuiState::from_backend(&backend);
        state.section = GuiSection::Cleaner;

        let items: Vec<CleanItem> = (0..65)
            .map(|i| CleanItem {
                id: format!("item.{i:03}"),
                cleaner_id: "test".to_string(),
                category: CleanerCategory::System,
                label: format!("Cache Item {i}"),
                path: PathBuf::from(format!("/tmp/cache/{i}")),
                allowed_root: Some(PathBuf::from("/tmp/cache")),
                size_bytes: 1024,
                file_count: 1,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: None,
            })
            .collect();
        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items,
            total_bytes: 65 * 1024,
            selected_bytes: 0,
            duration_ms: 5,
        }));

        let mut rt = new_headless_runtime(state, (1280.0, 900.0));
        rt.frame(0.0);
        assert!(rt.find("cleaner-item-0").is_some());
        assert!(rt.find("cleaner-item-49").is_some());
        assert!(rt.find("cleaner-item-50").is_none());
        assert!(rt.find("cleaner-pagination").is_some());

        let (nx, ny) = rt.find("cleaner-next-page").expect("next page button");
        rt.pointer_down(nx, ny);
        rt.pointer_up(nx, ny);
        rt.frame(0.0);
        assert!(rt.find("cleaner-item-50").is_some());
        assert!(rt.find("cleaner-item-64").is_some());
        assert!(rt.find("cleaner-item-0").is_none());

        let (px, py) = rt.find("cleaner-prev-page").expect("prev page button");
        rt.pointer_down(px, py);
        rt.pointer_up(px, py);
        rt.frame(0.0);
        assert!(rt.find("cleaner-item-0").is_some());
    }
}
