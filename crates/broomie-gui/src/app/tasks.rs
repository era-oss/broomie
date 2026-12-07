use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use broomie_core::recovery::RecoveryCandidate;
use broomie_core::{
    BroomieError, CoreBackend, CoreCommand, CoreEvent, DEFAULT_UPDATE_REPO, DiagnosticEntry,
    Language, RealCoreBackend, ScanProfile, UpdatePackage, global_diagnostics,
};
use broomie_i18n::{tr, tr_fmt};
use rune::{AppHandle, Tx};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::tray_poll::{RuneAppState, is_daemon_ipc_disconnect_error, schedule_toast_prune};
use crate::app_icons::AppIconLoader;
use crate::state::{GuiSection, GuiState, GuiToastLevel, format_bytes, now_epoch_ms};
pub use crate::state::{RunningTaskInfo, TaskSlot};

const PROGRESS_BATCH_INTERVAL: Duration = Duration::from_millis(60);

#[derive(Debug)]
pub(super) struct ActiveSlot {
    pub(super) gen_id: u64,
    pub(super) cancel: CancellationToken,
}

/// Multi-slot concurrent task coordinator replacing sequential worker queues and `shadow_state`.
///
/// Each [`TaskSlot`] maintains its own monotonic generation ID and [`CancellationToken`],
/// streaming [`CoreEvent`]s directly into live UI state via [`AppHandle::update`] with 60ms
/// batching for high-frequency progress updates.
pub struct GuiTaskManager {
    rt: tokio::runtime::Handle,
    pub(super) backend: Arc<dyn CoreBackend>,
    handle: AppHandle<RuneAppState>,
    pub(super) slots: HashMap<TaskSlot, ActiveSlot>,
    meta: HashMap<TaskSlot, RunningTaskInfo>,
    next_gen: u64,
    last_diag_id: Arc<AtomicU64>,
    pub(super) last_jobs_poll: Instant,
    icon_loader: AppIconLoader,
}

impl GuiTaskManager {
    pub(super) fn new(
        rt: tokio::runtime::Handle,
        backend: Arc<dyn CoreBackend>,
        handle: AppHandle<RuneAppState>,
        last_diag_id: Arc<AtomicU64>,
    ) -> Self {
        let icon_wake_handle = handle.clone();
        let icon_loader = AppIconLoader::new(
            rt.clone(),
            Arc::new(move || {
                icon_wake_handle.wake();
            }),
        );
        Self {
            rt,
            backend,
            handle,
            slots: HashMap::new(),
            meta: HashMap::new(),
            next_gen: 1,
            last_diag_id,
            last_jobs_poll: Instant::now(),
            icon_loader,
        }
    }

    /// Queues non-blocking background decoding for the currently selected and filtered
    /// Uninstaller applications (bounded by [`crate::app_icons::MAX_CACHED_APP_ICONS`]).
    pub(super) fn enqueue_visible_app_icons(&self, gui: &mut GuiState) {
        if gui.installed_apps.is_empty() {
            return;
        }
        let budget = gui.widgets.app_icons.capacity();
        let mut considered = 0usize;
        let mut missing = Vec::new();
        let mut touches = Vec::new();

        if let Some(sel) = gui.selected_installed_app()
            && let Some(source) = crate::app_icons::app_icon_source(sel)
        {
            considered = considered.saturating_add(1);
            if gui.widgets.app_icons.contains(&source) {
                touches.push(source);
            } else {
                missing.push(source);
            }
        }
        for app in gui.filtered_installed_apps() {
            if considered >= budget {
                break;
            }
            let Some(source) = crate::app_icons::app_icon_source(app) else {
                continue;
            };
            considered = considered.saturating_add(1);
            if !gui.widgets.app_icons.contains(&source) {
                missing.push(source);
            }
        }

        for src in touches {
            gui.widgets.app_icons.touch(&src);
        }
        for src in missing {
            self.icon_loader
                .enqueue_source(&mut gui.widgets.app_icons, src);
        }
    }

    /// Drains finished background app icon handles into `gui.widgets.app_icons`.
    /// Returns `true` when at least one icon changed state and merits a UI repaint.
    pub(super) fn drain_app_icon_results(&mut self, gui: &mut GuiState) -> bool {
        self.icon_loader.drain_results(&mut gui.widgets.app_icons)
    }

    pub(super) fn active_count(&self) -> usize {
        self.slots.len()
    }

    pub(super) fn is_slot_active(&self, slot: TaskSlot) -> bool {
        self.slots.contains_key(&slot)
    }

    /// Snapshots active user-visible tasks (excluding silent periodic `MonitorTick` polls).
    pub(super) fn running_tasks_snapshot(&self, lang: Language) -> Vec<RunningTaskInfo> {
        let mut out: Vec<RunningTaskInfo> = self
            .slots
            .keys()
            .filter(|&&slot| slot != TaskSlot::MonitorTick)
            .map(|&slot| {
                if let Some(info) = self.meta.get(&slot) {
                    let mut info = info.clone();
                    if info.total_steps > 1 && info.label == slot.default_label(Language::En) {
                        info.label = slot.default_label(lang).to_string();
                    }
                    if info.progress_fraction.is_none() && info.total_steps > 1 {
                        info.progress_fraction = Some(
                            (info.completed_steps as f32 / info.total_steps as f32).clamp(0.0, 1.0),
                        );
                    }
                    info
                } else {
                    RunningTaskInfo {
                        slot,
                        label: slot.default_label(lang).to_string(),
                        detail: String::new(),
                        total_steps: 1,
                        completed_steps: 0,
                        started_at_ms: now_epoch_ms(),
                        progress_fraction: None,
                    }
                }
            })
            .collect();
        out.sort_by_key(|t| (t.started_at_ms, t.slot));
        out
    }

    pub(super) fn cancel_slot(&mut self, slot: TaskSlot) -> bool {
        self.meta.remove(&slot);
        if let Some(prev) = self.slots.remove(&slot) {
            prev.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub(super) fn cancel_all(&mut self) -> Vec<TaskSlot> {
        self.meta.clear();
        let mut cancelled = Vec::with_capacity(self.slots.len());
        for (slot, active) in self.slots.drain() {
            active.cancel.cancel();
            cancelled.push(slot);
        }
        cancelled
    }

    pub(super) fn spawn_command(&mut self, slot: TaskSlot, cmd: CoreCommand) {
        self.spawn_commands(slot, vec![cmd]);
    }

    pub(super) fn spawn_commands(&mut self, slot: TaskSlot, cmds: Vec<CoreCommand>) {
        let backend = Arc::clone(&self.backend);
        self.spawn_commands_with_backend(slot, cmds, backend);
    }

    /// Runs `cmd` on an in-process [`RealCoreBackend`] even when the GUI is attached to a
    /// daemon. Used for self-update so the install target / relaunch PID is this GUI process.
    pub(super) fn spawn_local_command(&mut self, slot: TaskSlot, cmd: CoreCommand) {
        let backend: Arc<dyn CoreBackend> = if self.backend.daemon_control().is_some() {
            match RealCoreBackend::new_with_paths(self.backend.paths()) {
                Ok(local) => Arc::new(local),
                Err(err) => {
                    tracing::warn!(%err, "local backend unavailable; routing command via daemon");
                    Arc::clone(&self.backend)
                }
            }
        } else {
            Arc::clone(&self.backend)
        };
        self.spawn_commands_with_backend(slot, vec![cmd], backend);
    }

    fn spawn_commands_with_backend(
        &mut self,
        slot: TaskSlot,
        cmds: Vec<CoreCommand>,
        backend: Arc<dyn CoreBackend>,
    ) {
        self.cancel_slot(slot);
        let gen_id = self.next_gen;
        self.next_gen = self.next_gen.saturating_add(1);
        let cancel = CancellationToken::new();
        let total_steps = cmds.len().max(1);
        let first_feature = cmds
            .first()
            .map(|c| c.feature_context().1.to_string())
            .unwrap_or_else(|| slot.default_label(broomie_core::Language::En).to_string());
        let label = if total_steps == 1 {
            first_feature.clone()
        } else {
            slot.default_label(broomie_core::Language::En).to_string()
        };
        self.slots.insert(
            slot,
            ActiveSlot {
                gen_id,
                cancel: cancel.clone(),
            },
        );
        self.meta.insert(
            slot,
            RunningTaskInfo {
                slot,
                label,
                detail: first_feature,
                total_steps,
                completed_steps: 0,
                started_at_ms: now_epoch_ms(),
                progress_fraction: None,
            },
        );

        let handle = self.handle.clone();
        let last_diag_id = Arc::clone(&self.last_diag_id);

        self.rt.spawn(async move {
            let mut failed_disconnect = false;
            for (step_idx, cmd) in cmds.into_iter().enumerate() {
                if cancel.is_cancelled() {
                    break;
                }
                let (cmd_module, cmd_feature) = cmd.feature_context();
                if step_idx > 0 {
                    let step_handle = handle.clone();
                    let detail = cmd_feature.to_string();
                    step_handle.update(move |s: &mut RuneAppState, _tx: &mut Tx| {
                        s.tasks.update_slot_step(slot, gen_id, step_idx, detail);
                        sync_task_state(&mut s.gui, &s.tasks);
                    });
                }
                let (ev_tx, ev_rx) = mpsc::channel::<CoreEvent>(128);
                let backend_exec = Arc::clone(&backend);
                let cancel_exec = cancel.clone();
                let wants_thumb_decode = matches!(&cmd, CoreCommand::LoadMediaThumbnail { .. });
                let wants_fan_sample = matches!(
                    &cmd,
                    CoreCommand::SampleResources | CoreCommand::SampleDeepSensors
                );
                type DecodedThumbnailQueue = Arc<Mutex<VecDeque<(PathBuf, u32, u32, Vec<u8>)>>>;
                let decoded_thumbs: DecodedThumbnailQueue =
                    Arc::new(Mutex::new(VecDeque::new()));
                let sampled_fan_rpm: Arc<Mutex<Option<Option<u32>>>> = Arc::new(Mutex::new(None));

                let exec_fut = if wants_thumb_decode {
                    let (raw_ev_tx, mut raw_ev_rx) = mpsc::channel::<CoreEvent>(128);
                    let decoded_thumbs_worker = Arc::clone(&decoded_thumbs);
                    let ev_tx_fwd = ev_tx.clone();
                    tokio::spawn(async move {
                        while let Some(ev) = raw_ev_rx.recv().await {
                            let fwd = match ev {
                                CoreEvent::MediaThumbnailReady { path, png_bytes } => {
                                    if !png_bytes.is_empty() {
                                        let decoded = tokio::task::spawn_blocking(move || {
                                            image::load_from_memory(&png_bytes).ok().map(|img| {
                                                let rgba = img.to_rgba8();
                                                let (w, h) = rgba.dimensions();
                                                (w, h, rgba.into_raw())
                                            })
                                        })
                                        .await
                                        .ok()
                                        .flatten();
                                        if let Some((w, h, rgba)) = decoded
                                            && let Ok(mut q) = decoded_thumbs_worker.lock()
                                        {
                                            q.push_back((path.clone(), w, h, rgba));
                                        }
                                    }
                                    CoreEvent::MediaThumbnailReady {
                                        path,
                                        png_bytes: Vec::new(),
                                    }
                                }
                                other => other,
                            };
                            if ev_tx_fwd.send(fwd).await.is_err() {
                                break;
                            }
                        }
                    });
                    drop(ev_tx);
                    tokio::spawn(async move {
                        backend_exec.execute(cmd, raw_ev_tx, cancel_exec).await
                    })
                } else {
                    tokio::spawn(async move {
                        backend_exec.execute(cmd, ev_tx, cancel_exec).await
                    })
                };

                if wants_fan_sample {
                    let sampled_fan_out = Arc::clone(&sampled_fan_rpm);
                    tokio::spawn(async move {
                        let rpm = sample_host_fan_rpm().await;
                        if let Ok(mut slot) = sampled_fan_out.lock() {
                            *slot = Some(rpm);
                        }
                    });
                }

                let handle_ref = handle.clone();
                let saw_auth_failed = Arc::new(AtomicBool::new(false));
                let saw_auth_failed_ev = Arc::clone(&saw_auth_failed);
                let decoded_thumbs_drain = Arc::clone(&decoded_thumbs);
                let sampled_fan_drain = Arc::clone(&sampled_fan_rpm);
                drain_batched_events(ev_rx, move |prog, candidates, ev| {
                    let has_ev = ev.is_some();
                    if matches!(ev, Some(CoreEvent::ElevationAuthFailed(_))) {
                        saw_auth_failed_ev.store(true, Ordering::Release);
                    }
                    let decoded_batch: Vec<(PathBuf, u32, u32, Vec<u8>)> = decoded_thumbs_drain
                        .lock()
                        .map(|mut q| q.drain(..).collect())
                        .unwrap_or_default();
                    let next_fan_rpm = sampled_fan_drain.lock().ok().and_then(|mut g| g.take());
                    handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                        if s.tasks.is_current(slot, gen_id) {
                            if let Some(rpm) = next_fan_rpm {
                                s.gui.fan_rpm = rpm;
                            }
                            for (p, w, h, rgba) in decoded_batch {
                                s.gui.insert_media_thumbnail_rgba(p, w, h, rgba);
                            }
                            if let Some((frac, detail)) = prog
                                .as_ref()
                                .and_then(|p| progress_update_from_event(s.gui.active_lang(), p))
                            {
                                s.tasks.update_slot_progress(slot, gen_id, frac, detail);
                                sync_task_state(&mut s.gui, &s.tasks);
                            }
                            if let Some(p) = prog {
                                s.gui.apply_event(p);
                            }
                            if !candidates.is_empty() {
                                s.gui.apply_recovery_candidate_batch(candidates);
                            }
                            if let Some(ev) = ev {
                                let refresh_disk_root = match &ev {
                                    CoreEvent::CleanCompleted(summary)
                                        if summary.mode != broomie_core::DeletionMode::DryRun
                                            && summary.succeeded_count > 0
                                            && summary
                                                .outcomes
                                                .iter()
                                                .any(|o| o.item_id.starts_with("basket:")) =>
                                    {
                                        Some(if s.gui.disk_root.as_os_str().is_empty() {
                                            s.home_dir.clone()
                                        } else {
                                            s.gui.disk_root.clone()
                                        })
                                    }
                                    _ => None,
                                };
                                let is_uninstaller_ready =
                                    matches!(ev, CoreEvent::UninstallerReady { .. });
                                let was_quit_blocking_completed = matches!(
                                    ev,
                                    CoreEvent::QuitBlockingProcessesCompleted(_)
                                );
                                let quit_retry_report = match &ev {
                                    CoreEvent::QuitBlockingProcessesCompleted(rep) => {
                                        Some(rep.clone())
                                    }
                                    _ => None,
                                };
                                let smart_alert_device = match &ev {
                                    CoreEvent::SmartFailureTransitionAlert { device_id, .. } => {
                                        Some(device_id.clone())
                                    }
                                    _ => None,
                                };
                                if let CoreEvent::Error(ref msg) = ev {
                                    s.gui.apply_task_slot_error(slot, msg.clone());
                                }
                                s.gui.apply_event(reconcile_live_update_event(
                                    ev,
                                    env!("CARGO_PKG_VERSION"),
                                ));
                                if let Some(alert_device_id) = smart_alert_device {
                                    s.gui.recovery.evacuation_wizard_open = true;
                                    s.gui.section = crate::state::GuiSection::Recovery;
                                    s.gui.recovery.sub_tab = crate::state::RecoverySubTab::Imaging;
                                    let source_mount = s
                                        .gui
                                        .recovery
                                        .selected_source_path
                                        .clone()
                                        .unwrap_or_else(|| s.home_dir.clone());
                                    s.spawn_command(
                                        TaskSlot::RecoveryMeta,
                                        CoreCommand::PlanEmergencyEvacuation {
                                            device_id: alert_device_id,
                                            source_mount,
                                            dest_dir: s.gui.recovery.evacuation_dest_dir.clone(),
                                        },
                                    );
                                    s.sync_task_state();
                                }
                                if is_uninstaller_ready {
                                    s.tasks.enqueue_visible_app_icons(&mut s.gui);
                                }
                                if let Some((action, allow_markers)) =
                                    s.gui.ready_action_after_blocker_check.take()
                                {
                                    crate::app::dispatch::proceed_confirmed_action_after_blocker_check(
                                        s,
                                        action,
                                        allow_markers,
                                    );
                                    s.gui.maybe_flush_pending_update_popup();
                                    s.sync_task_state();
                                    s.sync_tray_menu();
                                } else if was_quit_blocking_completed
                                    && let Some(modal) = &mut s.gui.running_apps_modal
                                    && let Some(items) = modal
                                        .pending_action
                                        .clean_items_for_blocker_check()
                                        .map(|slice| slice.to_vec())
                                {
                                    modal.busy = true;
                                    s.spawn_command(
                                        TaskSlot::BlockerInspect,
                                        CoreCommand::InspectActiveCleanBlockers { items },
                                    );
                                    s.sync_task_state();
                                } else if let Some(ref rep) = quit_retry_report {
                                    handle_quit_blocking_retry(s, rep);
                                }
                                if let Some(root) = refresh_disk_root {
                                    s.gui.preserve_disk_breadcrumb_on_next_scan = true;
                                    s.tasks.spawn_command(
                                        TaskSlot::DiskTree,
                                        CoreCommand::ScanDisk {
                                            root,
                                            max_depth: Some(3),
                                        },
                                    );
                                    sync_task_state(&mut s.gui, &s.tasks);
                                }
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
                        if !saw_auth_failed.load(Ordering::Acquire) {
                            let handle_ref = handle.clone();
                            handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                                if s.tasks.is_current(slot, gen_id) {
                                    s.gui.apply_event(CoreEvent::ElevationAuthFailed(msg));
                                    schedule_toast_prune(&s.gui, tx);
                                }
                            });
                        }
                        break;
                    }
                    Ok(Err(err)) => {
                        let is_disconnect = backend.daemon_control().is_some()
                            && is_daemon_ipc_disconnect_error(&err)
                            && !matches!(
                                backend.runtime_info().mode,
                                broomie_core::BackendMode::Daemon { .. }
                            );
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
                                s.gui.runtime_info = s.backend.runtime_info();
                                if slot == TaskSlot::Update
                                    && std::mem::take(&mut s.gui.update_silent_auto_check)
                                {
                                    s.gui.record_silent_update_check_failure(
                                        cmd_module,
                                        cmd_feature,
                                        msg,
                                    );
                                } else {
                                    s.gui
                                        .record_command_error(cmd_module, cmd_feature, slot, msg);
                                }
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
                                s.gui
                                    .record_command_error(cmd_module, cmd_feature, slot, msg);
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
                sync_task_state(&mut s.gui, &s.tasks);
                s.gui.busy = !s.gui.running_tasks.is_empty();
                s.gui.runtime_info = s.tasks.backend.runtime_info();
                for entry in diags {
                    s.gui.push_diagnostic(entry, true);
                }
                handle_slot_post_completion(s, slot, was_cancelled, failed_disconnect);
                s.sync_tray_menu();
                schedule_toast_prune(&s.gui, tx);
            });
        });
    }

    fn update_slot_step(
        &mut self,
        slot: TaskSlot,
        gen_id: u64,
        completed_steps: usize,
        detail: String,
    ) {
        if self.is_current(slot, gen_id)
            && let Some(info) = self.meta.get_mut(&slot)
        {
            info.completed_steps = completed_steps;
            info.detail = detail;
            info.progress_fraction = None;
        }
    }

    fn update_slot_progress(
        &mut self,
        slot: TaskSlot,
        gen_id: u64,
        progress_fraction: Option<f32>,
        detail: String,
    ) {
        if self.is_current(slot, gen_id)
            && let Some(info) = self.meta.get_mut(&slot)
        {
            if let Some(frac) = progress_fraction {
                info.progress_fraction = Some(frac.clamp(0.0, 1.0));
            }
            info.detail = detail;
        }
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
            self.meta.remove(&slot);
        }
    }
}

pub(super) fn sync_task_state(gui: &mut GuiState, tasks: &GuiTaskManager) {
    gui.active_slot_count = tasks.active_count();
    gui.running_tasks = tasks.running_tasks_snapshot(gui.active_lang());
}

pub(super) fn handle_slot_post_completion(
    s: &mut RuneAppState,
    slot: TaskSlot,
    was_cancelled: bool,
    failed_disconnect: bool,
) {
    if was_cancelled || failed_disconnect {
        return;
    }
    if slot == TaskSlot::BasketRisk {
        let fallback_err =
            broomie_i18n::tr(s.gui.active_lang(), "space_lens.basket_risk_error_wait").to_string();
        if let Some(review) = &mut s.gui.basket_risk_review
            && review.scanning
        {
            review.scanning = false;
            if review.error.is_none() {
                review.error = Some(fallback_err);
            }
        }
    }
    if slot == TaskSlot::BlockerInspect && s.gui.pending_blocker_check.take().is_some() {
        s.gui.busy = false;
        s.gui.status_message =
            tr(s.gui.active_lang(), "tasks.blocker_check_incomplete").to_string();
        s.gui.maybe_flush_pending_update_popup();
    } else if matches!(slot, TaskSlot::BlockerInspect | TaskSlot::BlockerQuit)
        && let Some(modal) = &mut s.gui.running_apps_modal
        && modal.busy
    {
        modal.busy = false;
    }
    if slot == TaskSlot::DiskTree
        && std::mem::take(&mut s.gui.pending_volume_reconcile_after_root_scan)
        && let Some(tree) = &s.gui.disk_tree
    {
        let root = tree.path.clone();
        let scanned_bytes = tree.size_bytes;
        let cloud_apparent_bytes = s
            .gui
            .disk_tree_extras
            .as_ref()
            .map_or(0, |e| e.cloud_stats.placeholder_apparent_bytes);
        s.spawn_command(
            TaskSlot::DiskReconcile,
            CoreCommand::InspectVolumeSpaceBreakdown {
                root,
                scanned_bytes,
                cloud_apparent_bytes,
            },
        );
    }
    if slot == TaskSlot::RecoveryMeta {
        s.maybe_auto_fetch_recovery_details();
    }
    if slot == TaskSlot::DiskInsightCleanup
        && s.gui
            .last_hidden_insight_result
            .as_ref()
            .is_some_and(|res| res.succeeded)
    {
        s.refresh_disk_insights_and_usage();
    }
    if slot == TaskSlot::Mutation
        && let Some(subview) = s.gui.dev_clean_rescan_needed.take()
    {
        s.refresh_dev_subview_after_clean(subview);
    }
    if slot == TaskSlot::Apps
        && let Some(target) = s.gui.pending_dropped_app_path.take()
    {
        if let Some(id) =
            crate::state::match_installed_app_for_bundle(&s.gui.installed_apps, &target)
        {
            s.gui.selected_app_id = Some(id);
            s.gui.apps_search_query.clear();
            s.gui.widgets.apps_search_edit.clear();
            s.gui.widgets.inspector_pane.set_open(true);
        } else if target.exists() {
            s.gui.widgets.inspector_pane.set_open(true);
            s.spawn_command(TaskSlot::Apps, CoreCommand::ScanForcedUninstall { target });
        }
    }
    if slot == TaskSlot::RecoveryEmptyTrash && s.gui.recovery_trash_reload_needed {
        s.gui.recovery_trash_reload_needed = false;
        s.spawn_command(TaskSlot::RecoveryMeta, CoreCommand::ScanTrashAndAuditUndo);
        s.spawn_commands(
            TaskSlot::DashboardInit,
            vec![
                CoreCommand::SampleResources,
                CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
                CoreCommand::EvaluateSmartCareContext {
                    policy_override: None,
                },
            ],
        );
    }
    if slot == TaskSlot::Mutation && s.gui.apps_reload_needed {
        s.gui.apps_reload_needed = false;
        s.refresh_apps_after_cleanup();
    }
    s.sync_task_state();
    s.gui.busy = !s.gui.running_tasks.is_empty();
}

fn progress_update_from_event(lang: Language, ev: &CoreEvent) -> Option<(Option<f32>, String)> {
    match ev {
        CoreEvent::UpdateProgress(p) => Some((
            Some(p.overall_fraction()),
            match p.total_bytes {
                Some(total) if p.stage == broomie_core::UpdateStage::Downloading => tr_fmt(
                    lang,
                    "tasks.update_downloading",
                    &[
                        ("done", &format_bytes(p.downloaded_bytes)),
                        ("total", &format_bytes(total)),
                    ],
                ),
                _ => tr_fmt(
                    lang,
                    "tasks.update_stage",
                    &[("stage", &format!("{:?}", p.stage))],
                ),
            },
        )),
        CoreEvent::ScanProgress {
            module_id,
            scanned_files,
            found_bytes,
        } => Some((
            None,
            tr_fmt(
                lang,
                "tasks.scan_progress",
                &[
                    ("module", module_id),
                    ("files", &scanned_files.to_string()),
                    ("bytes", &format_bytes(*found_bytes)),
                ],
            ),
        )),
        CoreEvent::CleanProgress {
            completed,
            total,
            freed_bytes,
        } => Some((
            Some((*completed as f32 / (*total).max(1) as f32).clamp(0.0, 1.0)),
            tr_fmt(
                lang,
                "tasks.clean_progress",
                &[
                    ("completed", &completed.to_string()),
                    ("total", &total.to_string()),
                    ("bytes", &format_bytes(*freed_bytes)),
                ],
            ),
        )),
        CoreEvent::RecoveryScanProgress { progress, .. } => {
            let frac = (progress.total_bytes > 0).then(|| {
                (progress.bytes_scanned as f32 / progress.total_bytes as f32).clamp(0.0, 1.0)
            });
            Some((
                frac,
                tr_fmt(
                    lang,
                    "tasks.recovery_scan_progress",
                    &[
                        ("phase", &progress.phase),
                        ("done", &format_bytes(progress.bytes_scanned)),
                        ("total", &format_bytes(progress.total_bytes)),
                        ("found", &progress.candidates_found.to_string()),
                    ],
                ),
            ))
        }
        CoreEvent::DiskImageProgress(p) => {
            let frac = (p.total_bytes > 0)
                .then(|| (p.bytes_done as f32 / p.total_bytes as f32).clamp(0.0, 1.0));
            Some((
                frac,
                format!(
                    "{} / {}",
                    format_bytes(p.bytes_done),
                    format_bytes(p.total_bytes)
                ),
            ))
        }
        CoreEvent::DdrescueProgress(p) => {
            let frac = (p.total_bytes > 0)
                .then(|| (p.bytes_rescued as f32 / p.total_bytes as f32).clamp(0.0, 1.0));
            Some((
                frac,
                tr_fmt(
                    lang,
                    "tasks.ddrescue_progress",
                    &[
                        ("phase", &format!("{:?}", p.phase)),
                        ("pass", &p.pass.to_string()),
                        ("rescued", &format_bytes(p.bytes_rescued)),
                        ("total", &format_bytes(p.total_bytes)),
                    ],
                ),
            ))
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn read_linux_hwmon_fan_rpm_sync() -> Option<u32> {
    let entries = std::fs::read_dir(Path::new("/sys/class/hwmon")).ok()?;
    for entry in entries.flatten() {
        let Ok(files) = std::fs::read_dir(entry.path()) else {
            continue;
        };
        for f in files.flatten() {
            let name = f.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with("fan")
                && name_str.ends_with("_input")
                && let Ok(raw) = std::fs::read_to_string(f.path())
                && let Ok(rpm) = raw.trim().parse::<u32>()
                && rpm > 0
            {
                return Some(rpm);
            }
        }
    }
    None
}

async fn sample_host_fan_rpm() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(read_linux_hwmon_fan_rpm_sync)
            .await
            .ok()
            .flatten()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub(super) async fn drain_batched_events<F>(mut ev_rx: mpsc::Receiver<CoreEvent>, mut on_flush: F)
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
                        | CoreEvent::DiskImageProgress(_)
                        | CoreEvent::DdrescueProgress(_)
                        | CoreEvent::UpdateProgress(_)),
                    ) => {
                        pending_progress = Some(ev);
                    }
                    Some(CoreEvent::RecoveryCandidateFound {
                        session_id,
                        candidate,
                    }) => {
                        pending_candidates.push((session_id, *candidate));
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
            gui.update_prompt_after_check = false;
            gui.update_force_after_check = false;
            gui.update_silent_auto_check = false;
            if gui
                .update_progress
                .as_ref()
                .is_some_and(|p| p.stage != broomie_core::UpdateStage::Completed)
            {
                gui.update_progress = None;
            }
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
        TaskSlot::RecoveryEmptyTrash => {
            gui.recovery_trash_reload_needed = false;
        }
        TaskSlot::CleanerScan => {
            gui.smart_care_scanning = false;
            gui.smart_care_auto_prompt_after_scan = false;
            gui.clean_safe_auto_prompt_after_scan = false;
        }
        TaskSlot::Apps => {
            gui.pending_dropped_app_path = None;
        }
        TaskSlot::DiskTree => {
            gui.disk_rescanning = false;
            gui.disk_drill_scanning_path = None;
            gui.disk_expecting_drill_extras = false;
            gui.pending_volume_reconcile_after_root_scan = false;
        }
        TaskSlot::DiskMeta => {
            gui.disk_hook_running = false;
        }
        TaskSlot::Optimize => {
            gui.wsl_compacting = false;
        }
        TaskSlot::MediaThumbnails => {
            gui.media_thumbnails_requested.clear();
        }
        TaskSlot::Mutation => {
            gui.apps_reload_needed = false;
            gui.dev_clean_rescan_needed = None;
            gui.settings_save_pending = false;
            gui.smart_care_applying = false;
            gui.disk_hook_running = false;
            gui.wsl_compacting = false;
            gui.clear_pending_elevation_auth();
            if let Some(prompt) = &mut gui.elevation_prompt {
                prompt.submitting = false;
            }
        }
        TaskSlot::DiskInsightCleanup => {
            gui.hidden_insight_running = None;
        }
        TaskSlot::BasketRisk => {
            let lang = gui.active_lang();
            if let Some(review) = &mut gui.basket_risk_review
                && review.scanning
            {
                review.scanning = false;
                if review.error.is_none() {
                    review.error = Some(tr(lang, "tasks.basket_risk_incomplete").to_string());
                }
            }
        }
        TaskSlot::BlockerInspect | TaskSlot::BlockerQuit => {
            gui.pending_blocker_check = None;
            gui.ready_action_after_blocker_check = None;
            if let Some(modal) = &mut gui.running_apps_modal {
                modal.busy = false;
            }
        }
        TaskSlot::LargeFiles => {
            gui.pending_large_files_root = None;
        }
        _ => {}
    }
}

pub(super) fn drain_live_diagnostics(last_diag_id: &AtomicU64) -> Vec<DiagnosticEntry> {
    let since = last_diag_id.load(Ordering::Acquire);
    let entries = global_diagnostics().entries_since(since);
    if let Some(max_id) = entries.iter().map(|e| e.id).max() {
        last_diag_id.store(max_id, Ordering::Release);
    }
    entries
}

pub(super) fn build_section_commands(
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
                CoreCommand::ScanAgentUsage {
                    persist_offsets: false,
                },
                CoreCommand::GetAutoStartStatus,
                CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
                CoreCommand::EvaluateSmartCareContext {
                    policy_override: None,
                },
            ],
        ),
        GuiSection::Cleaner => (
            TaskSlot::CleanerScan,
            vec![
                CoreCommand::ScanCleaners {
                    profile: ScanProfile::Quick,
                    filter: None,
                    idle_days_override: None,
                    include_recent_projects: false,
                    sweep_days: None,
                },
                CoreCommand::ScanTrashAndAuditUndo,
                CoreCommand::ScanCloudStorage,
                CoreCommand::InspectBrowserDomainStorage,
                CoreCommand::ScanOsTraces,
                CoreCommand::AuditSecretHygiene { max_files: 64 },
                CoreCommand::AuditPrivacyPermissions,
                CoreCommand::ProbeVolumeSanitization {
                    path: home_dir.to_path_buf(),
                },
            ],
        ),
        GuiSection::DevCaches => (
            TaskSlot::DevScan,
            vec![
                CoreCommand::ScanCleaners {
                    profile: ScanProfile::Dev,
                    filter: None,
                    idle_days_override: Some(gui.dev_idle_days),
                    include_recent_projects: gui.dev_include_recent,
                    sweep_days: gui.dev_sweep_days.days(),
                },
                CoreCommand::ScanAiModels,
                CoreCommand::ScanAgentStorage,
                CoreCommand::ScanGitHygiene { roots: Vec::new() },
                CoreCommand::ScanDevInfra,
            ],
        ),
        GuiSection::Disk => {
            let root = if gui.disk_root.as_os_str().is_empty() {
                home_dir.to_path_buf()
            } else {
                gui.disk_root.clone()
            };
            (
                TaskSlot::DiskTree,
                vec![CoreCommand::ScanDisk {
                    root,
                    max_depth: Some(3),
                }],
            )
        }
        GuiSection::Recovery => (
            TaskSlot::RecoveryMeta,
            vec![
                CoreCommand::ScanTrashAndAuditUndo,
                CoreCommand::ListQuarantineEntries {
                    status_filter: None,
                    limit: 200,
                },
                CoreCommand::ListSnapshots,
                CoreCommand::ListRecoveryDrives,
                CoreCommand::ListRecoverySessions { limit: 30 },
                CoreCommand::SamplePredictiveSmart,
                CoreCommand::ListVaultEntries { limit: 100 },
            ],
        ),
        GuiSection::Monitor => (
            TaskSlot::MonitorInit,
            vec![
                CoreCommand::SampleResources,
                CoreCommand::SampleAggregatedApps {
                    include_background_services: gui.monitor_show_bg_services,
                },
                CoreCommand::SampleHardwareHealth,
                CoreCommand::SamplePredictiveSmart,
                CoreCommand::SampleProcessNetwork { top: 10 },
                CoreCommand::SampleProcessBandwidth {
                    enable_packet_probe: None,
                },
                CoreCommand::SampleDeepSensors,
                CoreCommand::ProfileBootTime,
                CoreCommand::ListTriggerRules,
                CoreCommand::EvaluateTriggersNow,
                CoreCommand::ListAppSleepStates,
                CoreCommand::SampleNetworkTimeline {
                    since_hours: gui.net_tm_since_hours,
                    bucket_secs: 60,
                    process_filter: (!gui.net_tm_process_filter.trim().is_empty())
                        .then(|| gui.net_tm_process_filter.trim().to_string()),
                    country_filter: (!gui.net_tm_country_filter.trim().is_empty())
                        .then(|| gui.net_tm_country_filter.trim().to_string()),
                },
                CoreCommand::SampleNetworkAnomalies,
            ],
        ),
        GuiSection::Agents => {
            let mut cmds = vec![
                CoreCommand::ScanAgents,
                CoreCommand::ScanAgentUsage {
                    persist_offsets: false,
                },
                CoreCommand::AuditMcpSecurity {
                    probe_live_schemas: gui.mcp_probe_live,
                    project_roots: Vec::new(),
                },
                CoreCommand::SampleMcpFirewall,
                CoreCommand::ListAgentFlightSessions { limit: 30 },
            ];
            if gui.agent_storage.is_none() {
                cmds.push(CoreCommand::ScanAgentStorage);
            }
            (TaskSlot::Agents, cmds)
        }
        GuiSection::JunkRadar => (
            TaskSlot::Radar,
            vec![
                CoreCommand::GenerateJunkReport {
                    since_hours: gui.radar_since_hours,
                },
                CoreCommand::BuildCausalForensicsGraph {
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
                CoreCommand::PlanUniversalUpgrade {
                    policy_override: None,
                },
                CoreCommand::ListStartup,
                CoreCommand::ListBrowserExtensions,
                CoreCommand::AuditPersistence {
                    hide_verified_os: gui.persistence_hide_verified_os,
                },
                CoreCommand::ListInstallTraces { limit: 50 },
                CoreCommand::ListAppSleepStates,
            ],
        ),
        GuiSection::Optimize => {
            let mut cmds = vec![
                CoreCommand::ScanOptimizations,
                CoreCommand::GetTouchIdStatus,
                CoreCommand::ScanOsTraces,
                CoreCommand::AuditSecretHygiene { max_files: 64 },
                CoreCommand::AuditPrivacyPermissions,
            ];
            for profile in gui.ensured_hygiene_profiles() {
                cmds.push(CoreCommand::HygieneTimerStatus {
                    profile_name: profile.name,
                });
            }
            (TaskSlot::Optimize, cmds)
        }
        GuiSection::Settings => {
            let mut cmds = vec![
                CoreCommand::GetAutoStartStatus,
                CoreCommand::GetTouchIdStatus,
                CoreCommand::GetHelperStatus,
                CoreCommand::ListDatasetStatuses,
            ];
            if gui.settings_tab == crate::state::SettingsTab::UpdatesAbout
                && gui.config.auto_check_updates
                && gui.update_check.is_none()
                && !gui.update_checking
            {
                cmds.push(CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Gui,
                    force: false,
                    current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                });
            }
            (TaskSlot::Startup, cmds)
        }
        GuiSection::Logs => (
            TaskSlot::DaemonJobs,
            vec![CoreCommand::ListDiagnosticLogs { limit: 200 }],
        ),
    }
}

pub(super) fn handle_quit_blocking_retry(
    s: &mut RuneAppState,
    rep: &broomie_core::QuitBlockingReport,
) {
    if !std::mem::take(&mut s.gui.pending_lock_retry_in_flight) {
        return;
    }
    let clean =
        rep.still_running.is_empty() && rep.failed.is_empty() && rep.skipped_protected.is_empty();
    if clean {
        if let Some(cmd) = s.gui.pending_lock_retry_command.take() {
            let lang = s.gui.active_lang();
            let msg = broomie_i18n::tr(lang, "locks.retrying_status").to_string();
            s.gui.status_message = msg.clone();
            s.gui.push_toast(
                crate::state::GuiToastLevel::Info,
                broomie_i18n::tr(lang, "locks.title"),
                msg,
                None,
            );
            let retry_slot = match &*cmd {
                CoreCommand::RestoreTrashItems { .. } => TaskSlot::RecoveryExport,
                CoreCommand::EmptyTrash { .. } => TaskSlot::RecoveryEmptyTrash,
                _ => TaskSlot::Mutation,
            };
            s.gui.busy = true;
            s.spawn_command(retry_slot, *cmd);
        }
    } else {
        s.gui.pending_lock_retry_command = None;
        let lang = s.gui.active_lang();
        let perm_hint = broomie_i18n::tr(lang, "locks.partial_permission_warn");
        let first_err = rep
            .failed
            .first()
            .map(|(pid, err)| format!("PID {pid}: {err}"));
        let still_running = rep.still_running.len();
        let failed = rep.failed.len();
        let skipped_protected = rep.skipped_protected.len();
        let msg = if let Some(err) = first_err {
            tr_fmt(
                lang,
                "tasks.lock_retry_partial_with_err",
                &[
                    ("err", &err),
                    ("running", &still_running.to_string()),
                    ("failed", &failed.to_string()),
                    ("protected", &skipped_protected.to_string()),
                    ("hint", perm_hint),
                ],
            )
        } else {
            tr_fmt(
                lang,
                "tasks.lock_retry_partial",
                &[
                    ("running", &still_running.to_string()),
                    ("failed", &failed.to_string()),
                    ("protected", &skipped_protected.to_string()),
                    ("hint", perm_hint),
                ],
            )
        };
        s.gui.status_message = msg.clone();
        s.gui.push_toast(
            crate::state::GuiToastLevel::Warn,
            broomie_i18n::tr(lang, "locks.title"),
            msg,
            None,
        );
    }
}

pub(super) fn build_disk_meta_commands(
    gui: &GuiState,
    home_dir: &Path,
    force_refresh: bool,
) -> Vec<CoreCommand> {
    let root = if gui.disk_root.as_os_str().is_empty() {
        home_dir.to_path_buf()
    } else {
        gui.disk_root.clone()
    };
    let mut cmds = vec![
        CoreCommand::ListHiddenSpaceInsights,
        CoreCommand::ListDiskSnapshots {
            root: Some(root.clone()),
            limit: 30,
        },
    ];
    if force_refresh || gui.cloud_storage.is_none() || gui.disk_rescan_needed {
        cmds.push(CoreCommand::ScanCloudStorage);
    }
    #[cfg(target_os = "linux")]
    if gui.package_ownership.is_none() {
        cmds.push(CoreCommand::InspectPackageDiskOwnership {
            root,
            max_files: 5_000,
        });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = root;
    cmds
}

/// Reconciles live `UpdateCheckReady` events against this GUI binary's own version so a
/// version-skewed background `broomie-daemon` never masks available GUI updates.
pub(super) fn reconcile_live_update_event(ev: CoreEvent, local_version: &str) -> CoreEvent {
    match ev {
        CoreEvent::UpdateCheckReady(mut res) => {
            let local_norm = local_version.trim().trim_start_matches(['v', 'V']);
            let reported_norm = res.current_version.trim().trim_start_matches(['v', 'V']);
            if !local_norm.is_empty() && reported_norm != local_norm {
                res.current_version = local_norm.to_string();
                res.update_available =
                    broomie_core::is_newer_version(local_norm, &res.latest_version);
            }
            CoreEvent::UpdateCheckReady(res)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::app::view_app_state;
    use broomie_core::MockCoreBackend;
    use rune::{App, AppSpec};

    #[tokio::test]
    async fn running_tasks_snapshot_excludes_monitor_tick_and_tracks_progress_and_cancel()
    -> Result<(), String> {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let mut gui = GuiState::new(backend.profile(), backend.config());
        let spec = AppSpec::new(
            "test-tasks",
            (800.0, 600.0),
            || unreachable!(),
            view_app_state,
        );
        let app = App::new(spec);
        let mut mgr = GuiTaskManager::new(
            tokio::runtime::Handle::current(),
            Arc::clone(&backend),
            app.handle(),
            Arc::new(AtomicU64::new(0)),
        );

        // Silent MonitorTick must never populate visible running tasks.
        mgr.spawn_command(TaskSlot::MonitorTick, CoreCommand::SampleResources);
        sync_task_state(&mut gui, &mgr);
        assert!(gui.running_tasks.is_empty());
        assert_eq!(gui.active_jobs_and_tasks_count(), 0);

        // Real multi-step and single-step user operations are tracked.
        mgr.spawn_commands(
            TaskSlot::DiskTree,
            vec![
                CoreCommand::ScanDisk {
                    root: PathBuf::from("/tmp"),
                    max_depth: Some(2),
                },
                CoreCommand::ListHiddenSpaceInsights,
            ],
        );
        mgr.spawn_command(
            TaskSlot::Mutation,
            CoreCommand::CleanItems {
                items: Vec::new(),
                mode: broomie_core::DeletionMode::DryRun,
                allow_active: false,
            },
        );
        sync_task_state(&mut gui, &mgr);
        assert_eq!(gui.running_tasks.len(), 2);
        assert_eq!(gui.active_jobs_and_tasks_count(), 2);

        let disk_gen = mgr
            .slots
            .get(&TaskSlot::DiskTree)
            .ok_or_else(|| "missing DiskTree slot".to_string())?
            .gen_id;
        mgr.update_slot_step(
            TaskSlot::DiskTree,
            disk_gen,
            1,
            "Disk / Space Lens -> ListHiddenSpaceInsights".to_string(),
        );
        let mut_gen = mgr
            .slots
            .get(&TaskSlot::Mutation)
            .ok_or_else(|| "missing Mutation slot".to_string())?
            .gen_id;
        mgr.update_slot_progress(
            TaskSlot::Mutation,
            mut_gen,
            Some(0.5),
            "Cleaning 1/2 (512 B)".to_string(),
        );
        sync_task_state(&mut gui, &mgr);

        let disk_info = gui
            .running_tasks
            .iter()
            .find(|t| t.slot == TaskSlot::DiskTree)
            .ok_or_else(|| "missing DiskTree RunningTaskInfo".to_string())?;
        assert_eq!(disk_info.completed_steps, 1);
        assert_eq!(disk_info.total_steps, 2);
        assert_eq!(disk_info.progress_fraction, Some(0.5));

        let mut_info = gui
            .running_tasks
            .iter()
            .find(|t| t.slot == TaskSlot::Mutation)
            .ok_or_else(|| "missing Mutation RunningTaskInfo".to_string())?;
        assert_eq!(mut_info.progress_fraction, Some(0.5));
        assert_eq!(mut_info.detail, "Cleaning 1/2 (512 B)");

        assert!(mgr.cancel_slot(TaskSlot::Mutation));
        sync_task_state(&mut gui, &mgr);
        assert_eq!(gui.running_tasks.len(), 1);
        assert_eq!(gui.running_tasks[0].slot, TaskSlot::DiskTree);

        mgr.finish_slot(TaskSlot::DiskTree, disk_gen);
        sync_task_state(&mut gui, &mgr);
        assert!(gui.running_tasks.is_empty());
        assert_eq!(gui.active_jobs_and_tasks_count(), 0);
        Ok(())
    }
}
