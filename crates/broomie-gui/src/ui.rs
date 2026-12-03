use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use broomie_core::analyzer::MediaKind;
use broomie_core::cleaners::CleanItem;
use broomie_core::monitor::{
    AgentState, HardwareHealthSnapshot, HealthGrade, ProcessSocketSummary, SystemHealthScore,
};
use broomie_core::platform::{ElevationCredential, ElevationPassword, OsKind};
use broomie_core::{
    AutoStartBackend, AutoStartMode, BackendMode, CoreBackend, CoreEvent, DeletionMode,
    DiagnosticEntry, DiagnosticLevel, OptimizationAction, OptimizationOutcome,
    OptimizationRecommendation, OptimizationSeverity, format_bug_report, global_diagnostics,
};
use rune::tok::{self, Theme, radius, type_};
use rune::{
    App, AppSpec, Color, Current, Cx, El, Env, Runtime, ScrollSpec, TextEdit, col, el, row, spacer,
    text, text_input,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

use crate::adapter::GuiAdapter;
use crate::error::GuiError;
use crate::state::{
    GUI_LARGE_FILE_THRESHOLDS_MB, GuiCleanAction, GuiElevationPrompt, GuiLogFilter,
    GuiOptimizeAction, GuiOptimizeConfirmOutcome, GuiSection, GuiState, GuiToastLevel,
    format_activity, format_agent_state, format_autostart_backend, format_autostart_mode,
    format_bytes, format_cleaner_category, format_deletion_mode, format_optimization_category,
    format_optimization_outcome, format_optimization_risk, format_os, format_privilege_level,
    format_rate, format_remnant_confidence, format_remnant_kind, format_risk_level,
    format_runtime_mode_badge, format_scan_profile, format_signed_bytes,
    next_autostart_toggle_target, now_epoch_ms,
};

enum GuiWorkerRequest {
    Refresh(GuiSection),
    SetLargeThreshold(u64),
    Clean {
        items: Vec<CleanItem>,
        mode: DeletionMode,
    },
    CleanElevated {
        items: Vec<CleanItem>,
        mode: DeletionMode,
        credential: ElevationCredential,
    },
    ApplyOptimization {
        recommendation: Box<OptimizationRecommendation>,
        dry_run: bool,
        credential: ElevationCredential,
    },
    SmartCareScan,
    SmartCareApplySafe {
        items: Vec<CleanItem>,
        dry_run: bool,
    },
    ScanMediaDuplicates {
        root: PathBuf,
        max_hamming_distance: u32,
        include_video: bool,
    },
    ScanBrokenFiles {
        root: PathBuf,
        check_bad_extensions: bool,
    },
    InstallSentinel,
    UninstallSentinel,
    ScanOrphansAndOutdated,
    SetAutoStart {
        enabled: bool,
        mode: AutoStartMode,
    },
}

struct WorkerCommand {
    gen_id: u64,
    request: GuiWorkerRequest,
    cancel: CancellationToken,
}

struct RefreshCoordinator {
    tx: mpsc::UnboundedSender<WorkerCommand>,
    latest_gen: Arc<AtomicU64>,
    active_refresh_cancel: Mutex<Option<CancellationToken>>,
}

impl RefreshCoordinator {
    fn new(tx: mpsc::UnboundedSender<WorkerCommand>, latest_gen: Arc<AtomicU64>) -> Self {
        Self {
            tx,
            latest_gen,
            active_refresh_cancel: Mutex::new(None),
        }
    }

    fn enqueue(&self, request: GuiWorkerRequest) -> Result<u64, String> {
        let gen_id = self.latest_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let cancel = CancellationToken::new();
        if let Ok(mut guard) = self.active_refresh_cancel.lock() {
            let next_refresh =
                matches!(request, GuiWorkerRequest::Refresh(_)).then(|| cancel.clone());
            if let Some(prev) = std::mem::replace(&mut *guard, next_refresh) {
                prev.cancel();
            }
        }
        self.tx
            .send(WorkerCommand {
                gen_id,
                request,
                cancel,
            })
            .map_err(|_| "GUI background worker is unavailable".to_string())?;
        Ok(gen_id)
    }
}

struct RuneAppState {
    gui: GuiState,
    home_dir: PathBuf,
    coordinator: Arc<RefreshCoordinator>,
    password_edit: TextEdit,
}

impl Drop for RuneAppState {
    fn drop(&mut self) {
        self.password_edit.text.zeroize();
    }
}

fn clear_password_edit(edit: &mut TextEdit) {
    edit.text.zeroize();
    edit.clear();
}

fn apply_refresh_snapshot(gui: &mut GuiState, snapshot: GuiState, is_latest: bool) {
    if !is_latest {
        return;
    }
    gui.profile = snapshot.profile;
    gui.config = snapshot.config;
    if matches!(snapshot.runtime_info.mode, BackendMode::Daemon { .. }) {
        gui.runtime_info = snapshot.runtime_info;
    }
    if let Some(resources) = snapshot.resources {
        gui.resources = Some(resources);
    }
    if let Some(agents) = snapshot.agents {
        gui.agents = Some(agents);
    }
    if let Some(junk_report) = snapshot.junk_report {
        gui.junk_report = Some(junk_report);
    }
    if let Some(disk_tree) = snapshot.disk_tree {
        gui.disk_tree = Some(disk_tree);
    }
    if !snapshot.large_files.is_empty() || snapshot.section == GuiSection::Disk {
        gui.large_files = snapshot.large_files;
    }
    if !snapshot.hidden_space_insights.is_empty() || snapshot.section == GuiSection::Disk {
        gui.hidden_space_insights = snapshot.hidden_space_insights;
    }
    if snapshot.last_uninstall_refs.is_some() {
        gui.last_uninstall_refs = snapshot.last_uninstall_refs;
    }
    if snapshot.hardware_health.is_some() {
        gui.hardware_health = snapshot.hardware_health;
    }
    if !snapshot.process_network.is_empty() || snapshot.section == GuiSection::Monitor {
        gui.process_network = snapshot.process_network;
    }
    if !snapshot.orphaned_app_data.is_empty() {
        gui.orphaned_app_data = snapshot.orphaned_app_data;
    }
    if snapshot.outdated_report.is_some() {
        gui.outdated_report = snapshot.outdated_report;
    }
    if let Some(report) = snapshot.media_duplicates {
        gui.media_duplicates = Some(report);
        gui.prune_media_selection();
    }
    if let Some(report) = snapshot.broken_files {
        gui.broken_files = Some(report);
    }
    let has_fresh_sentinel =
        snapshot.sentinel_status.is_some() || snapshot.section == GuiSection::JunkRadar;
    if let Some(status) = snapshot.sentinel_status {
        gui.sentinel_status = Some(status);
    }
    if !snapshot.sentinel_events.is_empty() || has_fresh_sentinel {
        gui.sentinel_events = snapshot.sentinel_events;
    }
    if let Some(auto_start) = snapshot.auto_start_status {
        gui.config.start_with_system = auto_start.enabled;
        gui.auto_start_status = Some(auto_start);
    } else if let Some(existing) = &gui.auto_start_status {
        gui.config.start_with_system = existing.enabled;
    }
    let present_large: std::collections::BTreeSet<PathBuf> =
        gui.large_files.iter().map(|e| e.path.clone()).collect();
    gui.selected_large_paths
        .retain(|path| present_large.contains(path));
    if gui.elevation_prompt.is_none()
        && let Some(scan) = snapshot.scan_summary
    {
        gui.sync_scan_summary(scan);
    }
    if let Some(report) = snapshot.optimizations {
        let valid_selected = gui
            .selected_opt_id
            .as_ref()
            .is_some_and(|id| report.recommendations.iter().any(|r| &r.id == id));
        if !valid_selected {
            gui.selected_opt_id = report.recommendations.first().map(|r| r.id.clone());
        }
        if let Some(pending) = &gui.pending_opt_confirm
            && !report.recommendations.iter().any(|r| r.id == pending.id)
        {
            gui.pending_opt_confirm = None;
        }
        gui.optimizations = Some(report);
    }
    if let Some(report) = snapshot.smart_care_report {
        gui.smart_care_report = Some(report);
    }
    if let Some(res) = snapshot.last_smart_care_result {
        gui.last_smart_care_result = Some(res);
    }
    if !snapshot.diagnostic_logs.is_empty() {
        gui.merge_diagnostic_logs(snapshot.diagnostic_logs);
    }
    if gui.elevation_prompt.is_none() {
        gui.busy = false;
        gui.status_message = snapshot.status_message;
    }
}

fn drain_live_diagnostics(last_diag_id: &mut u64) -> Vec<DiagnosticEntry> {
    let entries = global_diagnostics().entries_since(*last_diag_id);
    if let Some(max_id) = entries.iter().map(|e| e.id).max() {
        *last_diag_id = max_id;
    }
    entries
}

struct GuiViewHandlers<S: 'static> {
    on_nav: fn(GuiSection, &mut S),
    on_refresh: fn(&mut S),
    on_toggle_item: fn(&mut S, String),
    on_clean_section: fn(&mut S, GuiSection),
    on_elevate_item: fn(&mut S, String),
    on_submit_password: fn(&mut S),
    on_native_prompt: fn(&mut S),
    on_cancel_elevation: fn(&mut S),
    on_set_large_threshold: fn(&mut S, u64),
    on_toggle_large_file: fn(&mut S, PathBuf),
    on_select_opt: fn(&mut S, String),
    on_request_apply_opt: fn(&mut S, String),
    on_confirm_apply_opt: fn(&mut S),
    on_cancel_apply_opt: fn(&mut S),
    on_set_log_filter: fn(&mut S, GuiLogFilter),
    on_select_log: fn(&mut S, u64),
    on_clear_logs: fn(&mut S),
    on_dismiss_toast: fn(&mut S, u64),
    on_open_logs_from_toast: fn(&mut S, u64),
    on_smart_care_scan: fn(&mut S),
    on_smart_care_apply: fn(&mut S),
    on_scan_media_duplicates: fn(&mut S),
    on_toggle_media_duplicate: fn(&mut S, PathBuf),
    on_clean_media_duplicates: fn(&mut S),
    on_scan_broken_files: fn(&mut S),
    on_toggle_sentinel_service: fn(&mut S),
    on_scan_orphans_and_outdated: fn(&mut S),
    on_toggle_autostart: fn(&mut S),
}

/// Pure Rune view function rendering [`GuiState`] directly (usable in headless [`Runtime`] tests).
pub fn view_gui(state: &GuiState, _cx: &mut Cx<GuiState>) -> El {
    let t = tok::theme(true);
    let password_field = state
        .elevation_prompt
        .as_ref()
        .filter(|prompt| prompt.password_supported)
        .map(|_| {
            row()
                .key("elevation-password-input")
                .role("textbox")
                .label("Admin password")
                .w_full()
                .h(36.0)
                .px(10.0)
                .center_y()
                .radius(radius::SM)
                .fill(t.control_track)
                .border(1.0, t.card_border)
                .child(
                    text("Admin password")
                        .key("elevation-password-placeholder")
                        .font(type_::BODY)
                        .color(t.text_secondary),
                )
        });

    render_gui_root(
        state,
        password_field,
        GuiViewHandlers {
            on_nav: |section, s: &mut GuiState| {
                s.section = section;
                s.status_message = format!("Viewing {}", section.label());
            },
            on_refresh: |s: &mut GuiState| {
                s.status_message = format!("Refreshed {}", s.section.label());
            },
            on_toggle_item: |s: &mut GuiState, item_id| {
                s.toggle_item_selection(&item_id);
            },
            on_clean_section: |s: &mut GuiState, section| match s
                .begin_clean_section(section, DeletionMode::Trash)
            {
                GuiCleanAction::NothingSelected => {
                    s.status_message = "No items selected to clean".to_string();
                }
                GuiCleanAction::Ready(items) => {
                    s.status_message = format!("Ready to clean {} item(s)", items.len());
                }
                GuiCleanAction::NeedsElevation => {
                    s.status_message = "Administrator elevation required".to_string();
                }
            },
            on_elevate_item: |s: &mut GuiState, item_id| {
                if s.request_elevate_item(&item_id, DeletionMode::Trash) {
                    s.status_message = "Administrator elevation required".to_string();
                }
            },
            on_submit_password: |s: &mut GuiState| {
                if let Some(prompt) = &mut s.elevation_prompt {
                    prompt.submitting = true;
                }
            },
            on_native_prompt: |s: &mut GuiState| {
                if let Some(prompt) = &mut s.elevation_prompt {
                    prompt.submitting = true;
                }
            },
            on_cancel_elevation: |s: &mut GuiState| {
                s.cancel_elevation_prompt();
            },
            on_set_large_threshold: |s: &mut GuiState, mb| {
                s.set_large_min_size_mb(mb);
                s.status_message = format!("Large file threshold set to {mb} MiB");
            },
            on_toggle_large_file: |s: &mut GuiState, path| {
                s.toggle_large_file_selection(&path);
            },
            on_select_opt: |s: &mut GuiState, id| {
                s.select_optimization(&id);
            },
            on_request_apply_opt: |s: &mut GuiState, id| match s.request_apply_optimization(&id) {
                GuiOptimizeAction::NotFound => {
                    s.status_message = "Optimization not found".to_string();
                }
                GuiOptimizeAction::AdvisoryOnly => {
                    s.status_message = "Advisory optimization requires manual steps".to_string();
                }
                GuiOptimizeAction::NeedsConfirmation => {
                    s.status_message =
                        "Review optimization command and confirm to apply".to_string();
                }
            },
            on_confirm_apply_opt: |s: &mut GuiState| match s.confirm_pending_optimization() {
                GuiOptimizeConfirmOutcome::NonePending => {
                    s.status_message = "No pending optimization to apply".to_string();
                }
                GuiOptimizeConfirmOutcome::NeedsElevation => {
                    s.status_message = "Administrator elevation required".to_string();
                }
                GuiOptimizeConfirmOutcome::Ready(rec) => {
                    s.status_message = format!("Ready to apply {}", rec.title);
                }
            },
            on_cancel_apply_opt: |s: &mut GuiState| {
                s.cancel_pending_optimization();
                s.status_message = "Optimization apply cancelled".to_string();
            },
            on_set_log_filter: |s: &mut GuiState, filter| {
                s.set_log_filter(filter);
            },
            on_select_log: |s: &mut GuiState, id| {
                s.select_log(id);
            },
            on_clear_logs: |s: &mut GuiState| {
                s.clear_diagnostics();
                s.status_message = "Diagnostic logs cleared".to_string();
            },
            on_dismiss_toast: |s: &mut GuiState, id| {
                s.dismiss_toast(id);
            },
            on_open_logs_from_toast: |s: &mut GuiState, id| {
                s.dismiss_toast(id);
                s.section = GuiSection::Logs;
                s.mark_logs_read();
                s.status_message = format!("Viewing {}", GuiSection::Logs.label());
            },
            on_smart_care_scan: |s: &mut GuiState| {
                s.status_message = "Running Smart Care scan...".to_string();
            },
            on_smart_care_apply: |s: &mut GuiState| match &s.smart_care_report {
                Some(report) if !report.safe_clean_items.is_empty() => {
                    s.status_message = format!(
                        "Ready to apply {} safe Smart Care fix(es)",
                        report.safe_clean_items.len()
                    );
                }
                Some(_) => {
                    s.status_message = "No safe Smart Care fixes available".to_string();
                }
                None => {
                    s.status_message = "Run Smart Care scan first".to_string();
                }
            },
            on_scan_media_duplicates: |s: &mut GuiState| {
                s.status_message = "Scanning perceptual media duplicates...".to_string();
            },
            on_toggle_media_duplicate: |s: &mut GuiState, path| {
                if !s.toggle_media_duplicate_selection(&path) {
                    s.status_message =
                        "At least one copy in each duplicate group must be kept".to_string();
                }
            },
            on_clean_media_duplicates: |s: &mut GuiState| match s
                .begin_clean_media_duplicates(DeletionMode::Trash)
            {
                GuiCleanAction::NothingSelected => {
                    s.status_message = "No media duplicates selected".to_string();
                }
                GuiCleanAction::Ready(items) => {
                    s.status_message = format!("Ready to trash {} media duplicate(s)", items.len());
                }
                GuiCleanAction::NeedsElevation => {
                    s.status_message = "Administrator elevation required".to_string();
                }
            },
            on_scan_broken_files: |s: &mut GuiState| {
                s.status_message =
                    "Scanning files for integrity and extension mismatches...".to_string();
            },
            on_toggle_sentinel_service: |s: &mut GuiState| {
                let installed = s
                    .sentinel_status
                    .as_ref()
                    .is_some_and(|st| st.service_installed);
                s.status_message = if installed {
                    "Uninstalling Sentinel service...".to_string()
                } else {
                    "Installing opt-in Sentinel service...".to_string()
                };
            },
            on_scan_orphans_and_outdated: |s: &mut GuiState| {
                s.status_message =
                    "Scanning orphaned app data and outdated packages...".to_string();
            },
            on_toggle_autostart: |s: &mut GuiState| {
                let (next_enabled, _mode) = next_autostart_toggle_target(s);
                s.status_message = if next_enabled {
                    "Enabling Start with System...".to_string()
                } else {
                    "Disabling Start with System...".to_string()
                };
            },
        },
    )
}

/// Creates a headless [`rune::Runtime`] for testing [`GuiState`] rendering without a window server.
pub fn new_headless_runtime(state: GuiState, viewport: (f32, f32)) -> Runtime<GuiState> {
    Runtime::new(state, view_gui, viewport, Env::new(true, 1.0))
}

/// Launches the native GPU desktop UI powered by `anomalyco/rune` and wired to `backend`.
pub fn run_gui(backend: Arc<dyn CoreBackend>) -> ! {
    let adapter = Arc::new(GuiAdapter::new(Arc::clone(&backend)));
    let home_dir = backend.paths().home;
    let initial_gui = adapter.initial_state();
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<WorkerCommand>();
    let latest_gen = Arc::new(AtomicU64::new(0));
    let coordinator = Arc::new(RefreshCoordinator::new(cmd_tx, Arc::clone(&latest_gen)));

    let spec = AppSpec::new(
        "broomie",
        (1180.0, 760.0),
        || unreachable!("overridden by App::init"),
        view_app_state,
    );
    let app = App::new(spec);
    let handle = app.handle();
    let startup_coordinator = Arc::clone(&coordinator);
    let worker_initial = initial_gui.clone();
    let worker_latest_gen = Arc::clone(&latest_gen);
    let worker_handle = handle.clone();
    let spawn_err_handle = handle.clone();

    if let Err(err) = std::thread::Builder::new()
        .name("broomie-gui-core".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    tracing::error!(%err, "failed to create tokio runtime for broomie-gui");
                    let msg = format!("Error: failed to initialize async runtime: {err}");
                    worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                        app_state.gui.busy = false;
                        app_state.gui.status_message = msg;
                    });
                    return;
                }
            };
            let worker_toasts_active = Arc::new(AtomicBool::new(false));
            let ui_toasts_active = Arc::clone(&worker_toasts_active);
            rt.block_on(async move {
                let mut shadow_state = worker_initial;
                let mut pending: Option<WorkerCommand> = None;
                let mut last_diag_id = global_diagnostics().latest_id();
                let mut diag_tick = tokio::time::interval(Duration::from_secs(1));
                diag_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                loop {
                    let mut req = match pending.take() {
                        Some(cmd) => cmd,
                        None => loop {
                            tokio::select! {
                                maybe_cmd = cmd_rx.recv() => {
                                    match maybe_cmd {
                                        Some(cmd) => break cmd,
                                        None => return,
                                    }
                                }
                                _ = diag_tick.tick() => {
                                    let live_entries = drain_live_diagnostics(&mut last_diag_id);
                                    let should_prune = ui_toasts_active.load(Ordering::Relaxed);
                                    if !live_entries.is_empty() || should_prune {
                                        let has_toasts_flag = Arc::clone(&worker_toasts_active);
                                        worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                                            for entry in live_entries {
                                                app_state.gui.push_diagnostic(entry, true);
                                            }
                                            app_state.gui.prune_expired_toasts(now_epoch_ms());
                                            has_toasts_flag.store(
                                                !app_state.gui.toasts.is_empty(),
                                                Ordering::Relaxed,
                                            );
                                        });
                                    }
                                }
                            }
                        },
                    };

                    if matches!(req.request, GuiWorkerRequest::Refresh(_)) {
                        while let Ok(newer) = cmd_rx.try_recv() {
                            if matches!(newer.request, GuiWorkerRequest::Refresh(_)) {
                                req.cancel.cancel();
                                req = newer;
                            } else {
                                pending = Some(newer);
                                break;
                            }
                        }
                    }

                    if req.cancel.is_cancelled() {
                        continue;
                    }

                    match req.request {
                        GuiWorkerRequest::SetLargeThreshold(mb) => {
                            shadow_state.set_large_min_size_mb(mb);
                        }
                        GuiWorkerRequest::Refresh(section) => {
                            if req.gen_id != worker_latest_gen.load(Ordering::SeqCst) {
                                continue;
                            }
                            let mut next_state = shadow_state.clone();
                            if section == GuiSection::Logs {
                                next_state.mark_logs_read();
                            }
                            let refresh_err = match adapter
                                .refresh_section_cancellable(
                                    &mut next_state,
                                    section,
                                    req.cancel.clone(),
                                )
                                .await
                            {
                                Ok(()) => {
                                    next_state.runtime_info = adapter.runtime_info();
                                    next_state.busy = false;
                                    shadow_state = next_state;
                                    None
                                }
                                Err(GuiError::Cancelled) => continue,
                                Err(err) => {
                                    next_state.runtime_info = adapter.runtime_info();
                                    next_state.busy = false;
                                    let err_msg = err.to_string();
                                    next_state.status_message = format!("Error: {err_msg}");
                                    shadow_state = next_state;
                                    Some(err_msg)
                                }
                            };

                            if req.gen_id != worker_latest_gen.load(Ordering::SeqCst)
                                || req.cancel.is_cancelled()
                            {
                                continue;
                            }

                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            let snapshot = shadow_state.clone();
                            let update_latest_gen = Arc::clone(&worker_latest_gen);
                            let has_toasts_flag = Arc::clone(&worker_toasts_active);
                            let req_gen = req.gen_id;
                            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                                let is_latest = req_gen == update_latest_gen.load(Ordering::SeqCst);
                                apply_refresh_snapshot(&mut app_state.gui, snapshot, is_latest);
                                for entry in live_entries {
                                    app_state.gui.push_diagnostic(entry, true);
                                }
                                if is_latest
                                    && app_state.gui.elevation_prompt.is_none()
                                    && let Some(err_msg) = refresh_err
                                {
                                    app_state.gui.apply_event(CoreEvent::Error(err_msg));
                                }
                                has_toasts_flag.store(
                                    !app_state.gui.toasts.is_empty(),
                                    Ordering::Relaxed,
                                );
                            });
                        }
                        GuiWorkerRequest::Clean { items, mode } => {
                            let mut next_state = shadow_state.clone();
                            next_state.clean_summary = None;
                            let res = adapter
                                .clean_items_cancellable(
                                    &mut next_state,
                                    items,
                                    mode,
                                    false,
                                    req.cancel.clone(),
                                )
                                .await;
                            if res.is_ok() {
                                shadow_state = next_state;
                            }
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            apply_clean_result_to_ui(
                                res,
                                &shadow_state,
                                live_entries,
                                &worker_handle,
                                &worker_toasts_active,
                            );
                        }
                        GuiWorkerRequest::CleanElevated {
                            items,
                            mode,
                            credential,
                        } => {
                            let mut next_state = shadow_state.clone();
                            next_state.clean_summary = None;
                            let res = adapter
                                .clean_items_elevated_cancellable(
                                    &mut next_state,
                                    items,
                                    mode,
                                    false,
                                    credential,
                                    req.cancel.clone(),
                                )
                                .await;
                            if res.is_ok() {
                                shadow_state = next_state;
                            }
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            apply_clean_result_to_ui(
                                res,
                                &shadow_state,
                                live_entries,
                                &worker_handle,
                                &worker_toasts_active,
                            );
                        }
                        GuiWorkerRequest::ApplyOptimization {
                            recommendation,
                            dry_run,
                            credential,
                        } => {
                            let mut next_state = shadow_state.clone();
                            next_state.last_opt_result = None;
                            let res = adapter
                                .apply_optimization_cancellable(
                                    &mut next_state,
                                    *recommendation,
                                    dry_run,
                                    credential,
                                    req.cancel.clone(),
                                )
                                .await;
                            if res.is_ok() {
                                shadow_state = next_state;
                            }
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            apply_optimize_result_to_ui(
                                res,
                                &shadow_state,
                                live_entries,
                                &worker_handle,
                                &worker_toasts_active,
                            );
                        }
                        GuiWorkerRequest::SmartCareScan => {
                            let mut next_state = shadow_state.clone();
                            next_state.smart_care_report = None;
                            let res = adapter
                                .run_smart_care_scan_cancellable(
                                    &mut next_state,
                                    req.cancel.clone(),
                                )
                                .await;
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            let events = if res.is_ok() {
                                shadow_state = next_state;
                                shadow_state
                                    .smart_care_report
                                    .clone()
                                    .into_iter()
                                    .map(CoreEvent::SmartCareReady)
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            apply_events_outcome_to_ui(
                                res,
                                events,
                                live_entries,
                                &worker_handle,
                                &worker_toasts_active,
                            );
                        }
                        GuiWorkerRequest::SmartCareApplySafe { items, dry_run } => {
                            let mut next_state = shadow_state.clone();
                            next_state.last_smart_care_result = None;
                            let res = adapter
                                .apply_smart_care_safe_cancellable(
                                    &mut next_state,
                                    items,
                                    dry_run,
                                    req.cancel.clone(),
                                )
                                .await;
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            let events = if res.is_ok() {
                                shadow_state = next_state;
                                shadow_state
                                    .last_smart_care_result
                                    .clone()
                                    .into_iter()
                                    .map(CoreEvent::SmartCareApplied)
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            apply_events_outcome_to_ui(
                                res,
                                events,
                                live_entries,
                                &worker_handle,
                                &worker_toasts_active,
                            );
                        }
                        GuiWorkerRequest::ScanMediaDuplicates {
                            root,
                            max_hamming_distance,
                            include_video,
                        } => {
                            let mut next_state = shadow_state.clone();
                            next_state.media_duplicates = None;
                            let res = adapter
                                .scan_media_duplicates_cancellable(
                                    &mut next_state,
                                    root,
                                    max_hamming_distance,
                                    include_video,
                                    req.cancel.clone(),
                                )
                                .await;
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            let events = if res.is_ok() {
                                shadow_state = next_state;
                                shadow_state
                                    .media_duplicates
                                    .clone()
                                    .into_iter()
                                    .map(CoreEvent::MediaDuplicatesReady)
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            apply_events_outcome_to_ui(
                                res,
                                events,
                                live_entries,
                                &worker_handle,
                                &worker_toasts_active,
                            );
                        }
                        GuiWorkerRequest::ScanBrokenFiles {
                            root,
                            check_bad_extensions,
                        } => {
                            let mut next_state = shadow_state.clone();
                            next_state.broken_files = None;
                            let res = adapter
                                .scan_broken_files_cancellable(
                                    &mut next_state,
                                    root,
                                    check_bad_extensions,
                                    req.cancel.clone(),
                                )
                                .await;
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            let events = if res.is_ok() {
                                shadow_state = next_state;
                                shadow_state
                                    .broken_files
                                    .clone()
                                    .into_iter()
                                    .map(CoreEvent::BrokenFilesReady)
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            apply_events_outcome_to_ui(
                                res,
                                events,
                                live_entries,
                                &worker_handle,
                                &worker_toasts_active,
                            );
                        }
                        GuiWorkerRequest::InstallSentinel => {
                            let mut next_state = shadow_state.clone();
                            next_state.sentinel_status = None;
                            let res = adapter
                                .install_sentinel_cancellable(&mut next_state, req.cancel.clone())
                                .await;
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            let events = if res.is_ok() {
                                shadow_state = next_state;
                                shadow_state
                                    .sentinel_status
                                    .clone()
                                    .into_iter()
                                    .map(CoreEvent::SentinelStatusReady)
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            apply_events_outcome_to_ui(
                                res,
                                events,
                                live_entries,
                                &worker_handle,
                                &worker_toasts_active,
                            );
                        }
                        GuiWorkerRequest::UninstallSentinel => {
                            let mut next_state = shadow_state.clone();
                            next_state.sentinel_status = None;
                            let res = adapter
                                .uninstall_sentinel_cancellable(
                                    &mut next_state,
                                    req.cancel.clone(),
                                )
                                .await;
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            let events = if res.is_ok() {
                                shadow_state = next_state;
                                shadow_state
                                    .sentinel_status
                                    .clone()
                                    .into_iter()
                                    .map(CoreEvent::SentinelStatusReady)
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            apply_events_outcome_to_ui(
                                res,
                                events,
                                live_entries,
                                &worker_handle,
                                &worker_toasts_active,
                            );
                        }
                        GuiWorkerRequest::ScanOrphansAndOutdated => {
                            let mut next_state = shadow_state.clone();
                            next_state.outdated_report = None;
                            let res = adapter
                                .refresh_orphans_and_outdated_cancellable(
                                    &mut next_state,
                                    req.cancel.clone(),
                                )
                                .await;
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            let events = if res.is_ok() {
                                shadow_state = next_state;
                                let mut evs = vec![CoreEvent::OrphanedAppDataReady(
                                    shadow_state.orphaned_app_data.clone(),
                                )];
                                if let Some(report) = shadow_state.outdated_report.clone() {
                                    evs.push(CoreEvent::OutdatedPackagesReady(report));
                                }
                                evs
                            } else {
                                Vec::new()
                            };
                            apply_events_outcome_to_ui(
                                res,
                                events,
                                live_entries,
                                &worker_handle,
                                &worker_toasts_active,
                            );
                        }
                        GuiWorkerRequest::SetAutoStart { enabled, mode } => {
                            let mut next_state = shadow_state.clone();
                            next_state.auto_start_status = None;
                            let res = adapter
                                .set_auto_start_cancellable(
                                    &mut next_state,
                                    enabled,
                                    mode,
                                    req.cancel.clone(),
                                )
                                .await;
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            let events = if res.is_ok() {
                                shadow_state = next_state;
                                shadow_state
                                    .auto_start_status
                                    .clone()
                                    .into_iter()
                                    .map(CoreEvent::AutoStartStatusReady)
                                    .collect()
                            } else {
                                Vec::new()
                            };
                            apply_events_outcome_to_ui(
                                res,
                                events,
                                live_entries,
                                &worker_handle,
                                &worker_toasts_active,
                            );
                        }
                    }
                }
            });
        })
    {
        tracing::error!(%err, "failed to spawn broomie-gui worker thread");
        let msg = format!("Error: failed to start GUI worker thread: {err}");
        spawn_err_handle.update(move |app_state: &mut RuneAppState, _tx| {
            app_state.gui.busy = false;
            app_state.gui.status_message = msg;
        });
    }

    app.init(move || RuneAppState {
        gui: initial_gui,
        home_dir,
        coordinator,
        password_edit: TextEdit::default().secure(),
    })
    .on_ready(move |_| {
        if let Err(err) =
            startup_coordinator.enqueue(GuiWorkerRequest::Refresh(GuiSection::Dashboard))
        {
            tracing::debug!(%err, "failed to enqueue initial dashboard refresh");
        }
    })
    .run();

    std::process::exit(0);
}

fn apply_clean_result_to_ui(
    res: Result<(), GuiError>,
    shadow_state: &GuiState,
    live_entries: Vec<DiagnosticEntry>,
    worker_handle: &rune::AppHandle<RuneAppState>,
    toasts_active: &Arc<AtomicBool>,
) {
    let toasts_flag = Arc::clone(toasts_active);
    match res {
        Ok(()) => {
            let summary = shadow_state.clean_summary.clone();
            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                clear_password_edit(&mut app_state.password_edit);
                for entry in live_entries {
                    app_state.gui.push_diagnostic(entry, true);
                }
                if let Some(summary) = summary {
                    app_state
                        .gui
                        .apply_event(CoreEvent::CleanCompleted(summary));
                } else {
                    app_state.gui.cancel_elevation_prompt();
                    app_state.gui.busy = false;
                }
                toasts_flag.store(!app_state.gui.toasts.is_empty(), Ordering::Relaxed);
            });
        }
        Err(GuiError::ElevationAuthFailed(msg)) => {
            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                clear_password_edit(&mut app_state.password_edit);
                for entry in live_entries {
                    app_state.gui.push_diagnostic(entry, true);
                }
                app_state
                    .gui
                    .apply_event(CoreEvent::ElevationAuthFailed(msg));
                toasts_flag.store(!app_state.gui.toasts.is_empty(), Ordering::Relaxed);
            });
        }
        Err(GuiError::Cancelled) => {
            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                clear_password_edit(&mut app_state.password_edit);
                for entry in live_entries {
                    app_state.gui.push_diagnostic(entry, true);
                }
                if let Some(prompt) = &mut app_state.gui.elevation_prompt {
                    prompt.submitting = false;
                }
                app_state.gui.busy = false;
                toasts_flag.store(!app_state.gui.toasts.is_empty(), Ordering::Relaxed);
            });
        }
        Err(err) => {
            let msg = err.to_string();
            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                clear_password_edit(&mut app_state.password_edit);
                for entry in live_entries {
                    app_state.gui.push_diagnostic(entry, true);
                }
                app_state.gui.apply_event(CoreEvent::Error(msg));
                toasts_flag.store(!app_state.gui.toasts.is_empty(), Ordering::Relaxed);
            });
        }
    }
}

fn apply_optimize_result_to_ui(
    res: Result<(), GuiError>,
    shadow_state: &GuiState,
    live_entries: Vec<DiagnosticEntry>,
    worker_handle: &rune::AppHandle<RuneAppState>,
    toasts_active: &Arc<AtomicBool>,
) {
    let toasts_flag = Arc::clone(toasts_active);
    match res {
        Ok(()) => {
            let opt_result = shadow_state.last_opt_result.clone();
            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                clear_password_edit(&mut app_state.password_edit);
                for entry in live_entries {
                    app_state.gui.push_diagnostic(entry, true);
                }
                if let Some(opt_res) = opt_result {
                    app_state
                        .gui
                        .apply_event(CoreEvent::OptimizationApplied(opt_res));
                } else {
                    app_state.gui.cancel_pending_optimization();
                    app_state.gui.cancel_elevation_prompt();
                    app_state.gui.busy = false;
                }
                toasts_flag.store(!app_state.gui.toasts.is_empty(), Ordering::Relaxed);
            });
        }
        Err(GuiError::ElevationAuthFailed(msg)) => {
            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                clear_password_edit(&mut app_state.password_edit);
                for entry in live_entries {
                    app_state.gui.push_diagnostic(entry, true);
                }
                app_state
                    .gui
                    .apply_event(CoreEvent::ElevationAuthFailed(msg));
                toasts_flag.store(!app_state.gui.toasts.is_empty(), Ordering::Relaxed);
            });
        }
        Err(GuiError::Cancelled) => {
            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                clear_password_edit(&mut app_state.password_edit);
                for entry in live_entries {
                    app_state.gui.push_diagnostic(entry, true);
                }
                if let Some(prompt) = &mut app_state.gui.elevation_prompt {
                    prompt.submitting = false;
                }
                app_state.gui.busy = false;
                toasts_flag.store(!app_state.gui.toasts.is_empty(), Ordering::Relaxed);
            });
        }
        Err(err) => {
            let msg = err.to_string();
            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                clear_password_edit(&mut app_state.password_edit);
                for entry in live_entries {
                    app_state.gui.push_diagnostic(entry, true);
                }
                app_state.gui.apply_event(CoreEvent::Error(msg));
                toasts_flag.store(!app_state.gui.toasts.is_empty(), Ordering::Relaxed);
            });
        }
    }
}

fn apply_events_outcome_to_ui(
    res: Result<(), GuiError>,
    events: Vec<CoreEvent>,
    live_entries: Vec<DiagnosticEntry>,
    worker_handle: &rune::AppHandle<RuneAppState>,
    toasts_active: &Arc<AtomicBool>,
) {
    let toasts_flag = Arc::clone(toasts_active);
    match res {
        Ok(()) => {
            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                for entry in live_entries {
                    app_state.gui.push_diagnostic(entry, true);
                }
                if events.is_empty() {
                    app_state.gui.busy = false;
                } else {
                    for ev in events {
                        app_state.gui.apply_event(ev);
                    }
                }
                toasts_flag.store(!app_state.gui.toasts.is_empty(), Ordering::Relaxed);
            });
        }
        Err(GuiError::Cancelled) => {
            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                for entry in live_entries {
                    app_state.gui.push_diagnostic(entry, true);
                }
                app_state.gui.busy = false;
                toasts_flag.store(!app_state.gui.toasts.is_empty(), Ordering::Relaxed);
            });
        }
        Err(err) => {
            let msg = err.to_string();
            worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                for entry in live_entries {
                    app_state.gui.push_diagnostic(entry, true);
                }
                app_state.gui.apply_event(CoreEvent::Error(msg));
                toasts_flag.store(!app_state.gui.toasts.is_empty(), Ordering::Relaxed);
            });
        }
    }
}

fn trigger_clean_media_duplicates(s: &mut RuneAppState) {
    let mode = DeletionMode::Trash;
    match s.gui.begin_clean_media_duplicates(mode) {
        GuiCleanAction::NothingSelected => {
            s.gui.status_message = "No media duplicates selected".to_string();
        }
        GuiCleanAction::NeedsElevation => {
            clear_password_edit(&mut s.password_edit);
            s.gui.status_message = "Administrator elevation required".to_string();
        }
        GuiCleanAction::Ready(items) => {
            s.gui.busy = true;
            s.gui.status_message = format!("Moving {} media duplicate(s) to Trash...", items.len());
            if let Err(msg) = s
                .coordinator
                .enqueue(GuiWorkerRequest::Clean { items, mode })
            {
                tracing::debug!(%msg, "gui command worker channel closed");
                s.gui.busy = false;
                s.gui.status_message = format!("Error: {msg}");
            }
        }
    }
}

fn trigger_clean_section(s: &mut RuneAppState, section: GuiSection) {
    let mode = DeletionMode::Trash;
    match s.gui.begin_clean_section(section, mode) {
        GuiCleanAction::NothingSelected => {
            s.gui.status_message = "No items selected to clean".to_string();
        }
        GuiCleanAction::NeedsElevation => {
            clear_password_edit(&mut s.password_edit);
            s.gui.status_message = "Administrator elevation required".to_string();
        }
        GuiCleanAction::Ready(items) => {
            s.gui.busy = true;
            s.gui.status_message = format!("Cleaning {} item(s)...", items.len());
            if let Err(msg) = s
                .coordinator
                .enqueue(GuiWorkerRequest::Clean { items, mode })
            {
                tracing::debug!(%msg, "gui command worker channel closed");
                s.gui.busy = false;
                s.gui.status_message = format!("Error: {msg}");
            }
        }
    }
}

fn trigger_elevate_item(s: &mut RuneAppState, item_id: String) {
    if s.gui.request_elevate_item(&item_id, DeletionMode::Trash) {
        clear_password_edit(&mut s.password_edit);
        s.gui.status_message = "Administrator elevation required".to_string();
    }
}

fn submit_password_elevation(s: &mut RuneAppState) {
    let Some(prompt) = s.gui.elevation_prompt.as_mut() else {
        return;
    };
    if prompt.submitting || !prompt.password_supported {
        return;
    }
    let raw = std::mem::take(&mut s.password_edit.text);
    clear_password_edit(&mut s.password_edit);
    let credential = ElevationCredential::Password(ElevationPassword::new(raw));
    let optimization = prompt.optimization.clone();
    let items = prompt.items.clone();
    let mode = prompt.mode;
    prompt.submitting = true;
    prompt.error = None;
    s.gui.busy = true;
    s.gui.status_message = "Authenticating elevation...".to_string();

    let req = if let Some(recommendation) = optimization {
        GuiWorkerRequest::ApplyOptimization {
            recommendation: Box::new(recommendation),
            dry_run: false,
            credential,
        }
    } else {
        GuiWorkerRequest::CleanElevated {
            items,
            mode,
            credential,
        }
    };

    if let Err(msg) = s.coordinator.enqueue(req) {
        tracing::debug!(%msg, "gui command worker channel closed");
        if let Some(prompt) = s.gui.elevation_prompt.as_mut() {
            prompt.submitting = false;
            prompt.error = Some(msg.clone());
        }
        s.gui.busy = false;
        s.gui.status_message = format!("Error: {msg}");
    }
}

fn submit_native_elevation(s: &mut RuneAppState) {
    let Some(prompt) = s.gui.elevation_prompt.as_mut() else {
        return;
    };
    if prompt.submitting {
        return;
    }
    clear_password_edit(&mut s.password_edit);
    let optimization = prompt.optimization.clone();
    let items = prompt.items.clone();
    let mode = prompt.mode;
    prompt.submitting = true;
    prompt.error = None;
    s.gui.busy = true;
    s.gui.status_message = "Waiting for native OS elevation prompt...".to_string();

    let req = if let Some(recommendation) = optimization {
        GuiWorkerRequest::ApplyOptimization {
            recommendation: Box::new(recommendation),
            dry_run: false,
            credential: ElevationCredential::NativePrompt,
        }
    } else {
        GuiWorkerRequest::CleanElevated {
            items,
            mode,
            credential: ElevationCredential::NativePrompt,
        }
    };

    if let Err(msg) = s.coordinator.enqueue(req) {
        tracing::debug!(%msg, "gui command worker channel closed");
        if let Some(prompt) = s.gui.elevation_prompt.as_mut() {
            prompt.submitting = false;
            prompt.error = Some(msg.clone());
        }
        s.gui.busy = false;
        s.gui.status_message = format!("Error: {msg}");
    }
}

fn cancel_elevation(s: &mut RuneAppState) {
    if s.gui
        .elevation_prompt
        .as_ref()
        .is_some_and(|prompt| prompt.submitting)
    {
        return;
    }
    clear_password_edit(&mut s.password_edit);
    s.gui.cancel_elevation_prompt();
    s.gui.status_message = "Elevation cancelled".to_string();
}

fn view_app_state(state: &RuneAppState, _cx: &mut Cx<RuneAppState>) -> El {
    let t = tok::theme(true);
    let password_field = state
        .gui
        .elevation_prompt
        .as_ref()
        .filter(|prompt| prompt.password_supported)
        .map(|_| {
            text_input(&state.password_edit, type_::BODY)
                .key("elevation-password-input")
                .single_line()
                .secure()
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.control_track)
                .border(1.0, t.card_border)
                .color(t.text)
                .placeholder("Admin password", t.text_secondary)
                .label("Admin password")
                .on_edit(|s: &mut RuneAppState| &mut s.password_edit)
                .on_submit(|s: &mut RuneAppState, _tx| submit_password_elevation(s))
        });

    render_gui_root(
        &state.gui,
        password_field,
        GuiViewHandlers {
            on_nav: |section, s: &mut RuneAppState| {
                s.gui.section = section;
                if section == GuiSection::Logs {
                    s.gui.mark_logs_read();
                }
                s.gui.busy = true;
                s.gui.status_message = format!("Loading {}...", section.label());
                if let Err(msg) = s.coordinator.enqueue(GuiWorkerRequest::Refresh(section)) {
                    tracing::debug!(%msg, "gui command worker channel closed");
                    s.gui.busy = false;
                    s.gui.status_message = format!("Error: {msg}");
                }
            },
            on_refresh: |s: &mut RuneAppState| {
                let section = s.gui.section;
                if section == GuiSection::Logs {
                    s.gui.mark_logs_read();
                }
                s.gui.busy = true;
                s.gui.status_message = format!("Refreshing {}...", section.label());
                if let Err(msg) = s.coordinator.enqueue(GuiWorkerRequest::Refresh(section)) {
                    tracing::debug!(%msg, "gui command worker channel closed");
                    s.gui.busy = false;
                    s.gui.status_message = format!("Error: {msg}");
                }
            },
            on_toggle_item: |s: &mut RuneAppState, item_id| {
                s.gui.toggle_item_selection(&item_id);
            },
            on_clean_section: trigger_clean_section,
            on_elevate_item: trigger_elevate_item,
            on_submit_password: submit_password_elevation,
            on_native_prompt: submit_native_elevation,
            on_cancel_elevation: cancel_elevation,
            on_set_large_threshold: |s: &mut RuneAppState, mb| {
                s.gui.set_large_min_size_mb(mb);
                s.gui.busy = true;
                s.gui.status_message = format!("Scanning files >= {mb} MiB...");
                if let Err(msg) = s
                    .coordinator
                    .enqueue(GuiWorkerRequest::SetLargeThreshold(mb))
                    .and_then(|_| {
                        s.coordinator
                            .enqueue(GuiWorkerRequest::Refresh(GuiSection::Disk))
                    })
                {
                    tracing::debug!(%msg, "gui command worker channel closed");
                    s.gui.busy = false;
                    s.gui.status_message = format!("Error: {msg}");
                }
            },
            on_toggle_large_file: |s: &mut RuneAppState, path| {
                s.gui.toggle_large_file_selection(&path);
            },
            on_select_opt: |s: &mut RuneAppState, id| {
                s.gui.select_optimization(&id);
            },
            on_request_apply_opt: |s: &mut RuneAppState, id| match s
                .gui
                .request_apply_optimization(&id)
            {
                GuiOptimizeAction::NotFound => {
                    s.gui.status_message = "Optimization not found".to_string();
                }
                GuiOptimizeAction::AdvisoryOnly => {
                    s.gui.status_message =
                        "Advisory optimization requires manual steps".to_string();
                }
                GuiOptimizeAction::NeedsConfirmation => {
                    s.gui.status_message =
                        "Review optimization command and confirm to apply".to_string();
                }
            },
            on_confirm_apply_opt: |s: &mut RuneAppState| match s.gui.confirm_pending_optimization()
            {
                GuiOptimizeConfirmOutcome::NonePending => {
                    s.gui.status_message = "No pending optimization to apply".to_string();
                }
                GuiOptimizeConfirmOutcome::NeedsElevation => {
                    clear_password_edit(&mut s.password_edit);
                    s.gui.status_message = "Administrator elevation required".to_string();
                }
                GuiOptimizeConfirmOutcome::Ready(rec) => {
                    s.gui.busy = true;
                    s.gui.status_message = format!("Applying optimization: {}...", rec.title);
                    if let Err(msg) = s.coordinator.enqueue(GuiWorkerRequest::ApplyOptimization {
                        recommendation: Box::new(rec),
                        dry_run: false,
                        credential: ElevationCredential::NativePrompt,
                    }) {
                        tracing::debug!(%msg, "gui command worker channel closed");
                        s.gui.busy = false;
                        s.gui.status_message = format!("Error: {msg}");
                    }
                }
            },
            on_cancel_apply_opt: |s: &mut RuneAppState| {
                s.gui.cancel_pending_optimization();
                s.gui.status_message = "Optimization apply cancelled".to_string();
            },
            on_set_log_filter: |s: &mut RuneAppState, filter| {
                s.gui.set_log_filter(filter);
            },
            on_select_log: |s: &mut RuneAppState, id| {
                s.gui.select_log(id);
            },
            on_clear_logs: |s: &mut RuneAppState| {
                s.gui.clear_diagnostics();
                s.gui.status_message = "Diagnostic logs cleared".to_string();
            },
            on_dismiss_toast: |s: &mut RuneAppState, id| {
                s.gui.dismiss_toast(id);
            },
            on_open_logs_from_toast: |s: &mut RuneAppState, id| {
                s.gui.dismiss_toast(id);
                s.gui.section = GuiSection::Logs;
                s.gui.mark_logs_read();
                s.gui.busy = true;
                s.gui.status_message = format!("Loading {}...", GuiSection::Logs.label());
                if let Err(msg) = s
                    .coordinator
                    .enqueue(GuiWorkerRequest::Refresh(GuiSection::Logs))
                {
                    tracing::debug!(%msg, "gui command worker channel closed");
                    s.gui.busy = false;
                    s.gui.status_message = format!("Error: {msg}");
                }
            },
            on_smart_care_scan: |s: &mut RuneAppState| {
                s.gui.busy = true;
                s.gui.status_message = "Running Smart Care scan...".to_string();
                if let Err(msg) = s.coordinator.enqueue(GuiWorkerRequest::SmartCareScan) {
                    tracing::debug!(%msg, "gui command worker channel closed");
                    s.gui.busy = false;
                    s.gui.status_message = format!("Error: {msg}");
                }
            },
            on_smart_care_apply: |s: &mut RuneAppState| {
                let Some(report) = s.gui.smart_care_report.as_ref() else {
                    s.gui.status_message = "Run Smart Care scan first".to_string();
                    return;
                };
                if report.safe_clean_items.is_empty() {
                    s.gui.status_message = "No safe Smart Care items to fix".to_string();
                    return;
                }
                let items = report.safe_clean_items.clone();
                s.gui.busy = true;
                s.gui.status_message =
                    format!("Applying {} safe Smart Care fix(es)...", items.len());
                if let Err(msg) = s.coordinator.enqueue(GuiWorkerRequest::SmartCareApplySafe {
                    items,
                    dry_run: false,
                }) {
                    tracing::debug!(%msg, "gui command worker channel closed");
                    s.gui.busy = false;
                    s.gui.status_message = format!("Error: {msg}");
                }
            },
            on_scan_media_duplicates: |s: &mut RuneAppState| {
                let root = s
                    .gui
                    .disk_tree
                    .as_ref()
                    .map(|tree| tree.path.clone())
                    .unwrap_or_else(|| s.home_dir.clone());
                s.gui.busy = true;
                s.gui.status_message =
                    format!("Scanning media duplicates under {}...", root.display());
                if let Err(msg) = s
                    .coordinator
                    .enqueue(GuiWorkerRequest::ScanMediaDuplicates {
                        root,
                        max_hamming_distance: 4,
                        include_video: true,
                    })
                {
                    tracing::debug!(%msg, "gui command worker channel closed");
                    s.gui.busy = false;
                    s.gui.status_message = format!("Error: {msg}");
                }
            },
            on_toggle_media_duplicate: |s: &mut RuneAppState, path| {
                if !s.gui.toggle_media_duplicate_selection(&path) {
                    s.gui.status_message =
                        "At least one copy in each duplicate group must be kept".to_string();
                    s.gui.push_toast(
                        GuiToastLevel::Warn,
                        "Media Duplicates",
                        "At least one copy in each duplicate group must be kept",
                        None,
                    );
                }
            },
            on_clean_media_duplicates: trigger_clean_media_duplicates,
            on_scan_broken_files: |s: &mut RuneAppState| {
                let root = s
                    .gui
                    .disk_tree
                    .as_ref()
                    .map(|tree| tree.path.clone())
                    .unwrap_or_else(|| s.home_dir.clone());
                s.gui.busy = true;
                s.gui.status_message = format!("Scanning broken files under {}...", root.display());
                if let Err(msg) = s.coordinator.enqueue(GuiWorkerRequest::ScanBrokenFiles {
                    root,
                    check_bad_extensions: true,
                }) {
                    tracing::debug!(%msg, "gui command worker channel closed");
                    s.gui.busy = false;
                    s.gui.status_message = format!("Error: {msg}");
                }
            },
            on_toggle_sentinel_service: |s: &mut RuneAppState| {
                let installed = s
                    .gui
                    .sentinel_status
                    .as_ref()
                    .is_some_and(|st| st.service_installed);
                s.gui.busy = true;
                let req = if installed {
                    s.gui.status_message = "Uninstalling Sentinel service...".to_string();
                    GuiWorkerRequest::UninstallSentinel
                } else {
                    s.gui.status_message = "Installing opt-in Sentinel service...".to_string();
                    GuiWorkerRequest::InstallSentinel
                };
                if let Err(msg) = s.coordinator.enqueue(req) {
                    tracing::debug!(%msg, "gui command worker channel closed");
                    s.gui.busy = false;
                    s.gui.status_message = format!("Error: {msg}");
                }
            },
            on_scan_orphans_and_outdated: |s: &mut RuneAppState| {
                s.gui.busy = true;
                s.gui.status_message =
                    "Scanning orphaned app data and outdated packages...".to_string();
                if let Err(msg) = s
                    .coordinator
                    .enqueue(GuiWorkerRequest::ScanOrphansAndOutdated)
                {
                    tracing::debug!(%msg, "gui command worker channel closed");
                    s.gui.busy = false;
                    s.gui.status_message = format!("Error: {msg}");
                }
            },
            on_toggle_autostart: |s: &mut RuneAppState| {
                let (next_enabled, mode) = next_autostart_toggle_target(&s.gui);
                s.gui.busy = true;
                s.gui.status_message = if next_enabled {
                    "Enabling Start with System...".to_string()
                } else {
                    "Disabling Start with System...".to_string()
                };
                if let Err(msg) = s.coordinator.enqueue(GuiWorkerRequest::SetAutoStart {
                    enabled: next_enabled,
                    mode,
                }) {
                    tracing::debug!(%msg, "gui command worker channel closed");
                    s.gui.busy = false;
                    s.gui.status_message = format!("Error: {msg}");
                }
            },
        },
    )
}

fn render_gui_root<S: 'static>(
    state: &GuiState,
    password_field: Option<El>,
    handlers: GuiViewHandlers<S>,
) -> El {
    let t = tok::theme(true);
    let accent = tok::accent(0, true);

    let sidebar = render_sidebar(state, t, accent, handlers.on_nav);
    let main_pane = render_main_pane(state, t, accent, &handlers);
    let toast_stack = render_toast_stack(state, t, accent, &handlers);
    let opt_confirm_overlay = if state.elevation_prompt.is_none() {
        state.pending_opt_confirm.as_ref().map(|pending| {
            el().key("opt-confirm-scrim")
                .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                .fill(Color::BLACK.alpha(0.45))
                .center()
                .child(render_opt_confirm_modal(pending, t, accent, &handlers))
        })
    } else {
        None
    };
    let modal_overlay = state.elevation_prompt.as_ref().map(|prompt| {
        el().key("elevation-scrim")
            .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
            .fill(Color::BLACK.alpha(0.45))
            .center()
            .child(render_elevation_modal(
                prompt,
                password_field,
                t,
                accent,
                &handlers,
            ))
    });

    row()
        .key("broomie-root")
        .w_full()
        .h_full()
        .fill(t.bg)
        .child(sidebar)
        .child(main_pane)
        .children(toast_stack)
        .children(opt_confirm_overlay)
        .children(modal_overlay)
}

fn render_sidebar<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    on_nav: fn(GuiSection, &mut S),
) -> El {
    let is_daemon = matches!(state.runtime_info.mode, BackendMode::Daemon { .. });
    let runtime_label = format_runtime_mode_badge(&state.runtime_info.mode);
    let runtime_pill = row()
        .key("runtime-mode-pill")
        .role("status")
        .label(runtime_label.clone())
        .min_h(22.0)
        .px(8.0)
        .py(3.0)
        .center_y()
        .radius(radius::SM)
        .fill(if is_daemon {
            accent.alpha(0.18)
        } else {
            t.card
        })
        .border(1.0, if is_daemon { accent } else { t.card_border })
        .child(
            text(runtime_label)
                .key("runtime-mode-pill-label")
                .font(type_::LABEL)
                .color(if is_daemon { accent } else { t.text_secondary })
                .wrap(),
        );

    let brand = col()
        .key("sidebar-brand")
        .gap(4.0)
        .pb(12.0)
        .child(
            text("broomie")
                .key("brand-title")
                .font(type_::TITLE)
                .color(t.text),
        )
        .child(
            text(format!(
                "{} • {}",
                format_os(&state.profile.os),
                state.profile.arch
            ))
            .key("platform-badge")
            .font(type_::LABEL)
            .color(t.text_secondary)
            .wrap(),
        )
        .child(runtime_pill);

    let mut nav_list = col()
        .key("sidebar-nav")
        .role("navigation")
        .label("Sections")
        .gap(6.0);

    for section in GuiSection::ALL {
        let active = state.section == section;
        let nav_label = if section == GuiSection::Logs && state.unread_error_count > 0 {
            format!("{} ({})", section.label(), state.unread_error_count)
        } else {
            section.label().to_string()
        };
        let label_color = if section == GuiSection::Logs && state.unread_error_count > 0 {
            tok::accent(2, true)
        } else if active {
            t.text
        } else {
            t.text_secondary
        };
        let mut btn = row()
            .key(section.nav_key())
            .role("tab")
            .label(nav_label.clone())
            .focusable(true)
            .w_full()
            .h(36.0)
            .px(12.0)
            .center_y()
            .radius(radius::SM)
            .fill(if active { accent.alpha(0.18) } else { t.card })
            .border(1.0, if active { accent } else { t.card_border })
            .hover_fill(t.hover)
            .on_press(move |s: &mut S| on_nav(section, s))
            .child(
                text(nav_label)
                    .key(format!("{}-label", section.nav_key()))
                    .font(type_::LABEL)
                    .color(label_color),
            );
        if active {
            btn = btn.current(Current::Page);
        }
        nav_list = nav_list.child(btn);
    }

    let status_text = if state.busy {
        format!("Working: {}", state.status_message)
    } else {
        state.status_message.clone()
    };

    let status_box = col()
        .key("status-bar")
        .role("status")
        .label(status_text.clone())
        .w_full()
        .padding(10.0)
        .radius(radius::SM)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(status_text)
                .key("status-text")
                .font(type_::LABEL)
                .color(t.text_secondary)
                .wrap(),
        );

    col()
        .key("sidebar")
        .w(230.0)
        .h_full()
        .padding(16.0)
        .gap(10.0)
        .fill(t.control_track)
        .child(brand)
        .child(nav_list)
        .child(spacer())
        .child(status_box)
}

fn render_main_pane<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let on_refresh = handlers.on_refresh;
    let header = row()
        .key("section-header")
        .w_full()
        .justify_between()
        .center_y()
        .pb(8.0)
        .child(
            text(state.section.label())
                .key("section-title")
                .font(type_::TITLE)
                .color(t.text),
        )
        .child(
            row()
                .key("action-refresh")
                .role("button")
                .label("Refresh")
                .focusable(true)
                .h(32.0)
                .px(14.0)
                .center_y()
                .radius(radius::SM)
                .fill(accent.alpha(0.2))
                .border(1.0, accent)
                .hover_fill(accent.alpha(0.3))
                .on_press(move |s: &mut S| on_refresh(s))
                .child(
                    text("Refresh")
                        .key("action-refresh-label")
                        .font(type_::LABEL)
                        .color(t.text),
                ),
        );

    let body_content = match state.section {
        GuiSection::Dashboard => render_dashboard(state, t, accent, handlers),
        GuiSection::Cleaner => render_cleaner(state, t, accent, handlers),
        GuiSection::DevCaches => render_dev_caches(state, t, accent, handlers),
        GuiSection::Disk => render_disk(state, t, accent, handlers),
        GuiSection::Monitor => render_monitor(state, t),
        GuiSection::Agents => render_agents(state, t),
        GuiSection::JunkRadar => render_junk_radar(state, t, accent, handlers),
        GuiSection::Optimize => render_optimize(state, t, accent, handlers),
        GuiSection::Logs => render_logs(state, t, accent, handlers),
    };

    let scroll_body = body_content
        .key("section-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default());

    col()
        .key("main-content")
        .grow(1.0)
        .h_full()
        .min_h(0.0)
        .padding(20.0)
        .gap(12.0)
        .child(header)
        .child(scroll_body)
}

fn metric_card(key: &str, title: &str, value: String, detail: String, t: Theme) -> El {
    let a11y_label = format!("{title}: {value} ({detail})");
    col()
        .key(key)
        .role("region")
        .label(a11y_label)
        .grow(1.0)
        .min_h(88.0)
        .padding(14.0)
        .gap(6.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(title)
                .key(format!("{key}-title"))
                .font(type_::SECTION)
                .color(t.text_secondary),
        )
        .child(
            text(value)
                .key(format!("{key}-value"))
                .font(type_::TITLE)
                .color(t.text),
        )
        .child(
            text(detail)
                .key(format!("{key}-detail"))
                .font(type_::LABEL)
                .color(t.text_secondary)
                .wrap(),
        )
}

fn format_health_grade(grade: HealthGrade) -> &'static str {
    match grade {
        HealthGrade::Healthy => "Healthy",
        HealthGrade::Fair => "Fair",
        HealthGrade::Warning => "Warning",
        HealthGrade::Critical => "Critical",
    }
}

fn format_opt_severity(severity: OptimizationSeverity) -> &'static str {
    match severity {
        OptimizationSeverity::Info => "Info",
        OptimizationSeverity::Warning => "Warning",
        OptimizationSeverity::Critical => "Critical",
    }
}

fn format_opt_command(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

fn format_optional_health(health: Option<&SystemHealthScore>) -> String {
    health
        .map(|h| format!("{}/100 ({})", h.score, format_health_grade(h.grade)))
        .unwrap_or_else(|| "n/a".to_string())
}

fn render_smart_care_card<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let on_scan = handlers.on_smart_care_scan;
    let on_apply = handlers.on_smart_care_apply;
    let green = tok::accent(1, true);
    let has_safe_items = state
        .smart_care_report
        .as_ref()
        .is_some_and(|r| !r.safe_clean_items.is_empty());

    let summary_line = match &state.smart_care_report {
        Some(report) => format!(
            "Safe reclaimable: {} ({} safe item(s)) • Skipped non-safe: {} • Optimizations: {} • Agent anomalies: {} • Hygiene: {}",
            format_bytes(report.safe_reclaimable_bytes),
            report.safe_clean_items.len(),
            report.skipped_non_safe_count,
            report.optimizations.recommendations.len(),
            report.agent_anomalies,
            report.hygiene_count,
        ),
        None => "Assess strictly safe junk, optimization recommendations, agent anomalies, and directory hygiene without touching elevated or active items.".to_string(),
    };

    let health_line = match (&state.smart_care_report, &state.last_smart_care_result) {
        (Some(report), Some(res)) => format!(
            "Health Score: Pre {} -> Post {} • Freed: {} ({} succeeded, {} skipped)",
            format_optional_health(report.pre_health.as_ref()),
            format_optional_health(res.post_health.as_ref()),
            format_bytes(res.clean_summary.freed_bytes),
            res.clean_summary.succeeded_count,
            res.skipped_non_safe_or_elevated,
        ),
        (Some(report), None) => format!(
            "Pre Health Score: {} • Safe-only contract: Moderate, Caution, elevated, and active items are skipped.",
            format_optional_health(report.pre_health.as_ref()),
        ),
        (None, Some(res)) => format!(
            "Post Health Score: {} • Freed: {} ({} succeeded, {} skipped)",
            format_optional_health(res.post_health.as_ref()),
            format_bytes(res.clean_summary.freed_bytes),
            res.clean_summary.succeeded_count,
            res.skipped_non_safe_or_elevated,
        ),
        (None, None) => format!(
            "Current Health Score: {} • Click Scan Smart Care to inspect.",
            format_optional_health(state.health_score().as_ref()),
        ),
    };

    let scan_btn = row()
        .key("dashboard-smart-care-scan-btn")
        .role("button")
        .label("Scan Smart Care")
        .focusable(true)
        .h(30.0)
        .px(12.0)
        .center_y()
        .radius(radius::SM)
        .fill(accent.alpha(0.20))
        .border(1.0, accent)
        .hover_fill(accent.alpha(0.32))
        .on_press(move |s: &mut S| on_scan(s))
        .child(
            text("Scan Smart Care")
                .key("dashboard-smart-care-scan-btn-label")
                .font(type_::LABEL)
                .color(t.text),
        );

    let apply_btn = row()
        .key("dashboard-smart-care-apply-btn")
        .role("button")
        .label("Run Safe Fixes")
        .focusable(true)
        .h(30.0)
        .px(12.0)
        .center_y()
        .radius(radius::SM)
        .fill(if has_safe_items {
            green.alpha(0.22)
        } else {
            t.control_track
        })
        .border(1.0, if has_safe_items { green } else { t.card_border })
        .hover_fill(if has_safe_items {
            green.alpha(0.34)
        } else {
            t.hover
        })
        .on_press(move |s: &mut S| on_apply(s))
        .child(
            text("Run Safe Fixes")
                .key("dashboard-smart-care-apply-btn-label")
                .font(type_::LABEL)
                .color(if has_safe_items {
                    t.text
                } else {
                    t.text_secondary
                }),
        );

    let a11y_label = format!("Smart Care 1-Click: {summary_line} | {health_line}");
    col()
        .key("dashboard-smart-care-card")
        .role("region")
        .label(a11y_label)
        .w_full()
        .padding(14.0)
        .gap(8.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, accent.alpha(0.45))
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .gap(12.0)
                .child(
                    text("Smart Care 1-Click")
                        .key("dashboard-smart-care-title")
                        .font(type_::SECTION)
                        .color(t.text),
                )
                .child(row().center_y().gap(8.0).child(scan_btn).child(apply_btn)),
        )
        .child(
            text(summary_line)
                .key("dashboard-smart-care-summary")
                .font(type_::BODY)
                .color(t.text)
                .wrap(),
        )
        .child(
            text(health_line)
                .key("dashboard-smart-care-health")
                .font(type_::LABEL)
                .color(t.text_secondary)
                .wrap(),
        )
}

fn render_dashboard<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let (health_val, health_detail) = match state.health_score() {
        Some(health) => {
            let factors_summary: Vec<String> = health
                .factors
                .iter()
                .map(|f| format!("{} {}/{}", f.name, f.score, f.max_score))
                .collect();
            let detail = if health.warnings.is_empty() {
                factors_summary.join(" • ")
            } else {
                format!(
                    "{} — {}",
                    factors_summary.join(" • "),
                    health.warnings.join("; ")
                )
            };
            (
                format!(
                    "Health: {}/100 ({})",
                    health.score,
                    format_health_grade(health.grade)
                ),
                detail,
            )
        }
        None => (
            "No sample".to_string(),
            "Awaiting resource telemetry".to_string(),
        ),
    };

    let (reclaim_val, reclaim_detail) = match &state.scan_summary {
        Some(scan) => (
            format_bytes(scan.total_bytes),
            format!(
                "{} items ({} selected)",
                scan.items.len(),
                format_bytes(scan.selected_bytes)
            ),
        ),
        None => (
            "Not scanned".to_string(),
            "Run Cleaner or Dev Caches scan".to_string(),
        ),
    };

    let (cpu_ram_val, cpu_ram_detail) = match &state.resources {
        Some(res) => (
            format!("CPU {:.1}%", res.cpu_total_percent),
            format!(
                "RAM {} / {}",
                format_bytes(res.mem_used_bytes),
                format_bytes(res.mem_total_bytes)
            ),
        ),
        None => (
            "No sample".to_string(),
            "Awaiting resource telemetry".to_string(),
        ),
    };

    let (agents_val, agents_detail) = match &state.agents {
        Some(ag) => {
            let anomalies = ag.zombie_count + ag.orphan_count + ag.runaway_count;
            (
                format!("{} agents", ag.total_agents),
                format!(
                    "{} active, {} zombies, {} orphans, {} runaway ({anomalies} anomalies)",
                    ag.active_count, ag.zombie_count, ag.orphan_count, ag.runaway_count
                ),
            )
        }
        None => (
            "Not scanned".to_string(),
            "Awaiting coding agent scan".to_string(),
        ),
    };

    let (junk_val, junk_detail) = match &state.junk_report {
        Some(report) => (
            format_signed_bytes(report.total_growth_bytes),
            format!(
                "{} top writers, {} tracked directories",
                report.top_writers.len(),
                report.dir_growth.len()
            ),
        ),
        None => (
            "No report".to_string(),
            "Open Junk Radar to analyze growth".to_string(),
        ),
    };

    let metrics_row_1 = row()
        .key("dashboard-metrics")
        .w_full()
        .gap(12.0)
        .child(metric_card(
            "metric-health",
            "System Health",
            health_val,
            health_detail,
            t,
        ))
        .child(metric_card(
            "metric-reclaimable",
            "Reclaimable Space",
            reclaim_val,
            reclaim_detail,
            t,
        ))
        .child(metric_card(
            "metric-cpu-ram",
            "System Load",
            cpu_ram_val,
            cpu_ram_detail,
            t,
        ));

    let metrics_row_2 = row()
        .key("dashboard-metrics-secondary")
        .w_full()
        .gap(12.0)
        .child(metric_card(
            "metric-agents",
            "Coding Agents",
            agents_val,
            agents_detail,
            t,
        ))
        .child(metric_card(
            "metric-junk-growth",
            "Junk Radar Growth",
            junk_val,
            junk_detail,
            t,
        ));

    let host_summary = format!(
        "Host: {} • OS: {} ({}) • Privilege: {} • Default Profile: {}",
        state.profile.hostname,
        format_os(&state.profile.os),
        state.profile.arch,
        format_privilege_level(state.profile.privilege),
        format_scan_profile(state.config.default_profile)
    );

    let platform_card = col()
        .key("dashboard-platform")
        .role("region")
        .label(host_summary.clone())
        .w_full()
        .padding(14.0)
        .gap(6.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, accent.alpha(0.35))
        .child(
            text("Environment & Safety")
                .key("dashboard-platform-title")
                .font(type_::SECTION)
                .color(t.text),
        )
        .child(
            text(host_summary)
                .key("dashboard-platform-detail")
                .font(type_::BODY)
                .color(t.text_secondary)
                .wrap(),
        )
        .child(
            text(format!(
                "Stale threshold: {}d • Toolchains: {} • Package managers: {}",
                state.config.idle_days,
                state.profile.toolchains.len(),
                state.profile.package_managers.len()
            ))
            .key("dashboard-platform-toolchains")
            .font(type_::LABEL)
            .color(t.text_secondary)
            .wrap(),
        );

    let smart_care_card = render_smart_care_card(state, t, accent, handlers);
    let autostart_card = render_autostart_card(state, t, accent, handlers);

    col()
        .gap(12.0)
        .child(smart_care_card)
        .child(metrics_row_1)
        .child(metrics_row_2)
        .child(autostart_card)
        .child(platform_card)
}

fn format_default_autostart_backend(os: &OsKind) -> &'static str {
    match os {
        OsKind::Linux(_) => format_autostart_backend(AutoStartBackend::LinuxXdgAutostart),
        OsKind::MacOs { .. } => format_autostart_backend(AutoStartBackend::MacOsLaunchAgent),
        OsKind::Windows { .. } => format_autostart_backend(AutoStartBackend::WindowsRegistryRun),
    }
}

fn render_autostart_card<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let on_toggle = handlers.on_toggle_autostart;
    let green = tok::accent(1, true);
    let (enabled, mechanism, mode_label, location) = match &state.auto_start_status {
        Some(status) => (
            status.enabled,
            format_autostart_backend(status.backend),
            Some(format_autostart_mode(status.mode)),
            status.location.clone(),
        ),
        None => (
            state.config.start_with_system,
            format_default_autostart_backend(&state.profile.os),
            None,
            "Pending status inspection".to_string(),
        ),
    };

    let pill_label = if enabled { "Enabled" } else { "Disabled" };
    let btn_label = if enabled { "Disable" } else { "Enable" };

    let status_pill = row()
        .key("dashboard-autostart-pill")
        .role("status")
        .label(pill_label)
        .h(22.0)
        .px(10.0)
        .center_y()
        .radius(radius::SM)
        .fill(if enabled {
            green.alpha(0.20)
        } else {
            t.control_track
        })
        .border(1.0, if enabled { green } else { t.card_border })
        .child(
            text(pill_label)
                .key("dashboard-autostart-pill-label")
                .font(type_::LABEL)
                .color(if enabled { green } else { t.text_secondary }),
        );

    let toggle_btn = row()
        .key("dashboard-autostart-toggle")
        .role("button")
        .label(btn_label)
        .focusable(true)
        .h(30.0)
        .px(12.0)
        .center_y()
        .radius(radius::SM)
        .fill(if enabled {
            t.control_track
        } else {
            accent.alpha(0.22)
        })
        .border(1.0, if enabled { t.card_border } else { accent })
        .hover_fill(if enabled { t.hover } else { accent.alpha(0.32) })
        .on_press(move |s: &mut S| on_toggle(s))
        .child(
            text(btn_label)
                .key("dashboard-autostart-toggle-label")
                .font(type_::LABEL)
                .color(t.text),
        );

    let summary_line = match mode_label {
        Some(mode) => format!("Mechanism: {mechanism} ({mode})"),
        None => format!("Mechanism: {mechanism}"),
    };
    let location_line = format!("Location: {location}");
    let a11y_label = format!("Start with System: {pill_label} | {summary_line} | {location_line}");

    col()
        .key("dashboard-autostart-card")
        .role("region")
        .label(a11y_label)
        .w_full()
        .padding(12.0)
        .gap(6.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(
            1.0,
            if enabled {
                green.alpha(0.65)
            } else {
                t.card_border
            },
        )
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .gap(12.0)
                .child(
                    row()
                        .center_y()
                        .gap(8.0)
                        .child(
                            text("Start with System")
                                .key("dashboard-autostart-title")
                                .font(type_::SECTION)
                                .color(t.text),
                        )
                        .child(status_pill),
                )
                .child(toggle_btn),
        )
        .child(
            text(summary_line)
                .key("dashboard-autostart-mechanism")
                .font(type_::BODY)
                .color(t.text_secondary)
                .wrap(),
        )
        .child(
            text(location_line)
                .key("dashboard-autostart-location")
                .font(type_::LABEL)
                .color(t.text_secondary)
                .wrap(),
        )
}

fn render_cleaner<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    render_cleanable_section(state, GuiSection::Cleaner, t, accent, handlers)
}

fn render_dev_caches<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    render_cleanable_section(state, GuiSection::DevCaches, t, accent, handlers)
}

fn render_cleanable_section<S: 'static>(
    state: &GuiState,
    section: GuiSection,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let (
        items,
        summary_key,
        summary_text_key,
        clean_btn_key,
        empty_key,
        empty_msg,
        item_key_prefix,
    ) = match section {
        GuiSection::DevCaches => (
            state.dev_cache_items(),
            "dev-caches-summary",
            "dev-caches-summary-text",
            "dev-clean-btn",
            "dev-caches-empty",
            "No developer cache items scanned yet.",
            "dev-item",
        ),
        _ => (
            state.cleaner_items(),
            "cleaner-summary",
            "cleaner-summary-text",
            "cleaner-clean-btn",
            "cleaner-empty",
            "No cleaner items scanned yet.",
            "cleaner-item",
        ),
    };

    let total_bytes: u64 = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let selected_items = state.selected_items_for_section(section);
    let selected_bytes: u64 = selected_items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));

    let summary_label = match section {
        GuiSection::DevCaches => format!(
            "Developer & AI Caches: {} items • {} total • {} selected",
            items.len(),
            format_bytes(total_bytes),
            format_bytes(selected_bytes)
        ),
        _ => format!(
            "Cleaner items: {} • Total {} • Selected {}",
            items.len(),
            format_bytes(total_bytes),
            format_bytes(selected_bytes)
        ),
    };

    let on_clean_section = handlers.on_clean_section;
    let clean_button = row()
        .key(clean_btn_key)
        .role("button")
        .label("Clean Selected")
        .focusable(true)
        .h(30.0)
        .px(12.0)
        .center_y()
        .radius(radius::SM)
        .fill(accent.alpha(0.22))
        .border(1.0, accent)
        .hover_fill(accent.alpha(0.32))
        .on_press(move |s: &mut S| on_clean_section(s, section))
        .child(
            text("Clean Selected")
                .key(format!("{clean_btn_key}-label"))
                .font(type_::LABEL)
                .color(t.text),
        );

    let mut container = col().gap(10.0).child(
        row()
            .key(summary_key)
            .role("region")
            .label(summary_label.clone())
            .w_full()
            .justify_between()
            .center_y()
            .gap(12.0)
            .padding(12.0)
            .radius(radius::MD)
            .fill(t.card)
            .border(1.0, t.card_border)
            .child(
                text(summary_label)
                    .key(summary_text_key)
                    .font(type_::BODY)
                    .color(t.text),
            )
            .child(clean_button),
    );

    if let Some(clean) = &state.clean_summary {
        let clean_msg = format!(
            "Last Clean ({}): {} freed ({} ok, {} skipped, {} failed)",
            format_deletion_mode(clean.mode),
            format_bytes(clean.freed_bytes),
            clean.succeeded_count,
            clean.skipped_count,
            clean.failed_count
        );
        container = container.child(
            col()
                .key("clean-result")
                .role("status")
                .label(clean_msg.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(clean_msg)
                        .key("clean-result-text")
                        .font(type_::LABEL)
                        .color(t.text_secondary),
                ),
        );
    }

    if items.is_empty() {
        return container.child(
            text(empty_msg)
                .key(empty_key)
                .font(type_::BODY)
                .color(t.text_secondary),
        );
    }

    let on_toggle_item = handlers.on_toggle_item;
    let on_elevate_item = handlers.on_elevate_item;

    for (idx, item) in items.iter().enumerate() {
        let selected = state.is_item_selected(&item.id);
        let check = if selected { "[x]" } else { "[ ]" };
        let needs_elev = item.requires_elevation.is_some();
        let elev = if needs_elev { " [Admin Required]" } else { "" };
        let meta = match section {
            GuiSection::DevCaches => format!(
                "{} • [{}] • {}{}",
                format_cleaner_category(item.category),
                format_activity(item.activity.as_ref()),
                format_bytes(item.size_bytes),
                elev
            ),
            _ => format!(
                "{} • {} • {}{}",
                format_cleaner_category(item.category),
                format_risk_level(item.risk),
                format_bytes(item.size_bytes),
                elev
            ),
        };
        let row_title = format!("{check} {}", item.label);
        let row_label = format!("{row_title} ({meta})");

        let mut header_row = row()
            .w_full()
            .justify_between()
            .center_y()
            .gap(8.0)
            .child(
                text(row_title)
                    .key(format!("{item_key_prefix}-{idx}-label"))
                    .font(type_::BODY)
                    .color(t.text),
            )
            .child(
                row().center_y().gap(8.0).child(
                    text(meta)
                        .key(format!("{item_key_prefix}-{idx}-meta"))
                        .font(type_::LABEL)
                        .color(t.text_secondary),
                ),
            );

        if needs_elev {
            let elev_id = item.id.clone();
            header_row = header_row.child(
                row()
                    .key(format!("elevate-item-{idx}"))
                    .role("button")
                    .label(format!("Elevate {}", item.label))
                    .focusable(true)
                    .h(26.0)
                    .px(10.0)
                    .center_y()
                    .radius(radius::SM)
                    .fill(accent.alpha(0.18))
                    .border(1.0, accent)
                    .hover_fill(accent.alpha(0.3))
                    .on_press(move |s: &mut S| on_elevate_item(s, elev_id.clone()))
                    .child(
                        text("Elevate")
                            .key(format!("elevate-item-{idx}-label"))
                            .font(type_::LABEL)
                            .color(t.text),
                    ),
            );
        }

        let toggle_id = item.id.clone();
        container = container.child(
            col()
                .key(format!("{item_key_prefix}-{idx}"))
                .role("listitem")
                .label(row_label)
                .focusable(true)
                .w_full()
                .padding(12.0)
                .gap(4.0)
                .radius(radius::SM)
                .fill(if selected { accent.alpha(0.08) } else { t.card })
                .border(1.0, if selected { accent } else { t.card_border })
                .hover_fill(t.hover)
                .on_press(move |s: &mut S| on_toggle_item(s, toggle_id.clone()))
                .child(header_row)
                .child(
                    text(item.path.to_string_lossy().into_owned())
                        .key(format!("{item_key_prefix}-{idx}-path"))
                        .font(type_::MONO_CAPTION)
                        .color(t.text_secondary)
                        .wrap(),
                ),
        );
    }

    container
}

fn render_elevation_modal<S: 'static>(
    prompt: &GuiElevationPrompt,
    password_field: Option<El>,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let on_submit_password = handlers.on_submit_password;
    let on_native_prompt = handlers.on_native_prompt;
    let on_cancel_elevation = handlers.on_cancel_elevation;

    let mut preview_col = col().key("elevation-targets").w_full().gap(6.0);
    let subtitle = if let Some(opt) = &prompt.optimization {
        let (desc, cmd_preview) = match &opt.action {
            OptimizationAction::Command {
                requires_elevation: Some(plan),
                ..
            } => {
                let preview = if prompt.password_supported {
                    format!(
                        "{} — target: `{}` (native: `{}`)",
                        opt.title,
                        plan.display_target_command(),
                        plan.display_command()
                    )
                } else {
                    format!("{} — command: `{}`", opt.title, plan.display_command())
                };
                (plan.description.clone(), preview)
            }
            OptimizationAction::Command { program, args, .. } => (
                opt.summary.expected_outcome.clone(),
                format!(
                    "{} — command: `{}`",
                    opt.title,
                    format_opt_command(program, args)
                ),
            ),
            OptimizationAction::Advisory { .. } => {
                (opt.summary.expected_outcome.clone(), opt.title.clone())
            }
        };
        preview_col = preview_col.child(
            col()
                .key("elevation-target-0")
                .w_full()
                .padding(10.0)
                .gap(4.0)
                .radius(radius::SM)
                .fill(t.control_track)
                .border(1.0, t.card_border)
                .child(
                    text(desc)
                        .key("elevation-target-0-desc")
                        .font(type_::LABEL)
                        .color(t.text)
                        .wrap(),
                )
                .child(
                    text(cmd_preview)
                        .key("elevation-target-0-cmd")
                        .font(type_::MONO_CAPTION)
                        .color(t.text_secondary)
                        .wrap(),
                ),
        );
        format!(
            "Optimization: {} • Category: {} • Risk: {}",
            opt.title,
            format_optimization_category(opt.category),
            format_optimization_risk(opt.risk)
        )
    } else {
        for (idx, (item, plan)) in prompt.elevated_items.iter().enumerate() {
            let cmd_preview = if prompt.password_supported {
                format!(
                    "{} — target: `{}` (native: `{}`)",
                    item.label,
                    plan.display_target_command(),
                    plan.display_command()
                )
            } else {
                format!("{} — command: `{}`", item.label, plan.display_command())
            };
            preview_col = preview_col.child(
                col()
                    .key(format!("elevation-target-{idx}"))
                    .w_full()
                    .padding(10.0)
                    .gap(4.0)
                    .radius(radius::SM)
                    .fill(t.control_track)
                    .border(1.0, t.card_border)
                    .child(
                        text(plan.description.clone())
                            .key(format!("elevation-target-{idx}-desc"))
                            .font(type_::LABEL)
                            .color(t.text)
                            .wrap(),
                    )
                    .child(
                        text(cmd_preview)
                            .key(format!("elevation-target-{idx}-cmd"))
                            .font(type_::MONO_CAPTION)
                            .color(t.text_secondary)
                            .wrap(),
                    ),
            );
        }
        format!(
            "{} item(s) selected ({} require admin privileges) • Mode: {}",
            prompt.items.len(),
            prompt.elevated_items.len(),
            format_deletion_mode(prompt.mode)
        )
    };

    let mut dialog = col()
        .key("elevation-modal")
        .role("dialog")
        .label("Administrator Elevation Required")
        .w(540.0)
        .max_w(600.0)
        .padding(20.0)
        .gap(12.0)
        .radius(radius::LG)
        .fill(t.card)
        .border(1.0, accent)
        .modal(!prompt.submitting, move |s: &mut S| on_cancel_elevation(s))
        .child(
            text("Administrator Elevation Required")
                .key("elevation-modal-title")
                .font(type_::TITLE)
                .color(t.text),
        )
        .child(
            text(subtitle)
                .key("elevation-modal-subtitle")
                .font(type_::LABEL)
                .color(t.text_secondary)
                .wrap(),
        )
        .child(preview_col);

    if prompt.password_supported
        && let Some(field) = password_field
    {
        dialog = dialog.child(field);
    }

    if let Some(err) = &prompt.error {
        dialog = dialog.child(
            text(err.clone())
                .key("elevation-error")
                .role("alert")
                .label(err.clone())
                .font(type_::LABEL)
                .color(tok::accent(2, true))
                .wrap(),
        );
    }

    let mut actions = row()
        .key("elevation-actions")
        .w_full()
        .justify_end()
        .gap(8.0);
    if prompt.password_supported {
        let submit_label = if prompt.submitting {
            "Authenticating..."
        } else if prompt.optimization.is_some() {
            "Authenticate & Apply"
        } else {
            "Authenticate & Clean"
        };
        actions = actions.child(
            row()
                .key("elevation-submit-password")
                .role("button")
                .label(submit_label)
                .focusable(true)
                .h(34.0)
                .px(14.0)
                .center_y()
                .radius(radius::SM)
                .fill(accent.alpha(0.26))
                .border(1.0, accent)
                .hover_fill(accent.alpha(0.36))
                .on_press(move |s: &mut S| on_submit_password(s))
                .child(
                    text(submit_label)
                        .key("elevation-submit-password-label")
                        .font(type_::LABEL)
                        .color(t.text),
                ),
        );
    }

    actions = actions
        .child(
            row()
                .key("elevation-native-prompt")
                .role("button")
                .label("Use Native OS Prompt")
                .focusable(true)
                .h(34.0)
                .px(14.0)
                .center_y()
                .radius(radius::SM)
                .fill(t.control_track)
                .border(1.0, t.card_border)
                .hover_fill(t.hover)
                .on_press(move |s: &mut S| on_native_prompt(s))
                .child(
                    text("Use Native OS Prompt")
                        .key("elevation-native-prompt-label")
                        .font(type_::LABEL)
                        .color(t.text),
                ),
        )
        .child(
            row()
                .key("elevation-cancel")
                .role("button")
                .label("Cancel")
                .focusable(true)
                .h(34.0)
                .px(14.0)
                .center_y()
                .radius(radius::SM)
                .fill(t.control_track)
                .border(1.0, t.card_border)
                .hover_fill(t.hover)
                .on_press(move |s: &mut S| on_cancel_elevation(s))
                .child(
                    text("Cancel")
                        .key("elevation-cancel-label")
                        .font(type_::LABEL)
                        .color(t.text_secondary),
                ),
        );

    dialog.child(actions)
}

fn render_monitor(state: &GuiState, t: Theme) -> El {
    let Some(res) = &state.resources else {
        return col().gap(10.0).child(
            text("No resource snapshot available yet.")
                .key("monitor-empty")
                .font(type_::BODY)
                .color(t.text_secondary),
        );
    };

    let health_card = state.health_score().map(|health| {
        let headline = format!(
            "Health: {}/100 ({})",
            health.score,
            format_health_grade(health.grade)
        );
        let factors_line: Vec<String> = health
            .factors
            .iter()
            .map(|f| format!("{} {}/{} ({})", f.name, f.score, f.max_score, f.detail))
            .collect();
        let detail = if health.warnings.is_empty() {
            factors_line.join(" • ")
        } else {
            format!(
                "{} | Warnings: {}",
                factors_line.join(" • "),
                health.warnings.join("; ")
            )
        };
        metric_card("monitor-health", "System Health Score", headline, detail, t)
    });

    let top_row = row()
        .key("monitor-metrics")
        .w_full()
        .gap(12.0)
        .child(metric_card(
            "monitor-cpu",
            "CPU Usage",
            format!("{:.1}%", res.cpu_total_percent),
            format!(
                "{} cores • Load {:.2}, {:.2}, {:.2}",
                res.cpu_per_core.len(),
                res.load_avg[0],
                res.load_avg[1],
                res.load_avg[2]
            ),
            t,
        ))
        .child(metric_card(
            "monitor-ram",
            "Memory & Swap",
            format!(
                "{} / {}",
                format_bytes(res.mem_used_bytes),
                format_bytes(res.mem_total_bytes)
            ),
            format!(
                "Available {} • Swap {} / {}",
                format_bytes(res.mem_available_bytes),
                format_bytes(res.swap_used_bytes),
                format_bytes(res.swap_total_bytes)
            ),
            t,
        ))
        .child(metric_card(
            "monitor-net",
            "Network I/O",
            format!("RX {}", format_rate(res.net_rx_bytes_per_sec)),
            format!(
                "TX {} • Total RX {} / TX {}",
                format_rate(res.net_tx_bytes_per_sec),
                format_bytes(res.net_total_rx_bytes),
                format_bytes(res.net_total_tx_bytes)
            ),
            t,
        ));

    let temp_summary = match (
        res.cpu_temp_celsius,
        res.gpu_temp_celsius,
        res.gpu_usage_percent,
    ) {
        (Some(cpu_t), Some(gpu_t), Some(gpu_u)) => {
            format!("CPU {cpu_t:.1}°C • GPU {gpu_t:.1}°C ({gpu_u:.0}% load)")
        }
        (Some(cpu_t), _, _) => format!("CPU {cpu_t:.1}°C"),
        (_, Some(gpu_t), _) => format!("GPU {gpu_t:.1}°C"),
        _ => "Hardware temperature sensors unavailable".to_string(),
    };

    let temps_card = col()
        .key("monitor-temps")
        .role("region")
        .label(temp_summary.clone())
        .w_full()
        .padding(12.0)
        .radius(radius::SM)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(temp_summary)
                .key("monitor-temps-text")
                .font(type_::LABEL)
                .color(t.text_secondary),
        );

    let mut disks_col = col().key("monitor-disks").w_full().gap(6.0).child(
        text("Disks")
            .key("monitor-disks-title")
            .font(type_::SECTION)
            .color(t.text),
    );
    for (idx, disk) in res.disks.iter().enumerate() {
        let info = format!(
            "{} ({}) — {} free / {} total (R {}, W {})",
            disk.mount_point.to_string_lossy(),
            disk.name,
            format_bytes(disk.available_bytes),
            format_bytes(disk.total_bytes),
            format_rate(disk.read_bytes_per_sec),
            format_rate(disk.write_bytes_per_sec)
        );
        disks_col = disks_col.child(
            col()
                .key(format!("disk-{idx}"))
                .role("listitem")
                .label(info.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(info)
                        .key(format!("disk-{idx}-text"))
                        .font(type_::LABEL)
                        .color(t.text),
                ),
        );
    }

    let mut procs_col = col().key("monitor-processes").w_full().gap(6.0).child(
        text("Top Processes")
            .key("monitor-processes-title")
            .font(type_::SECTION)
            .color(t.text),
    );
    for (idx, proc_entry) in res.top_processes.iter().enumerate() {
        let line = format!(
            "PID {} • {} — CPU {:.1}% • RAM {} • Write {}",
            proc_entry.pid,
            proc_entry.name,
            proc_entry.cpu_percent,
            format_bytes(proc_entry.mem_bytes),
            format_rate(proc_entry.disk_write_bytes_per_sec)
        );
        procs_col = procs_col.child(
            col()
                .key(format!("proc-{idx}"))
                .role("listitem")
                .label(line.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(line)
                        .key(format!("proc-{idx}-text"))
                        .font(type_::LABEL)
                        .color(t.text),
                ),
        );
    }

    let hardware_card = state
        .hardware_health
        .as_ref()
        .and_then(|hw| render_hardware_health_card(hw, t));
    let net_procs_card = render_process_network_card(&state.process_network, t);

    col()
        .gap(12.0)
        .children(health_card)
        .children(hardware_card)
        .child(top_row)
        .child(temps_card)
        .child(disks_col)
        .child(procs_col)
        .children(net_procs_card)
}

fn render_hardware_health_card(hw: &HardwareHealthSnapshot, t: Theme) -> Option<El> {
    if hw.battery.is_none() && hw.smart_disks.is_empty() {
        return None;
    }

    let mut summary_parts = Vec::new();
    let battery_row = hw.battery.as_ref().map(|battery| {
        let detail = if !battery.detail.is_empty() {
            battery.detail.clone()
        } else if !battery.present {
            "Not present".to_string()
        } else {
            let pct = battery
                .percent
                .map(|p| format!("{p:.0}%"))
                .unwrap_or_else(|| "n/a".to_string());
            let cap = battery
                .max_capacity_percent
                .map(|c| format!(", health {c:.1}%"))
                .unwrap_or_default();
            let cycles = battery
                .cycle_count
                .map(|c| format!(", {c} cycles"))
                .unwrap_or_default();
            format!("{pct}{cap}{cycles}")
        };
        let line = format!("Battery: {detail}");
        summary_parts.push(line.clone());
        col()
            .key("monitor-hardware-battery")
            .role("listitem")
            .label(line.clone())
            .w_full()
            .padding(8.0)
            .radius(radius::SM)
            .fill(t.bg)
            .border(1.0, t.card_border)
            .child(
                text(line)
                    .key("monitor-hardware-battery-text")
                    .font(type_::LABEL)
                    .color(t.text),
            )
    });

    let smart_rows: Vec<El> = hw
        .smart_disks
        .iter()
        .enumerate()
        .map(|(idx, disk)| {
            let model = disk
                .model
                .as_deref()
                .map(|m| format!(" ({m})"))
                .unwrap_or_default();
            let tbw = disk
                .data_units_written_tb
                .map(|tb| format!(" • {tb:.1} TB written"))
                .unwrap_or_default();
            let status = if !disk.detail.is_empty() {
                disk.detail.clone()
            } else {
                match disk.healthy {
                    Some(true) => "Healthy".to_string(),
                    Some(false) => "Failing".to_string(),
                    None => "Unknown".to_string(),
                }
            };
            let line = format!("SMART {}{model}: {status}{tbw}", disk.device);
            summary_parts.push(line.clone());
            col()
                .key(format!("monitor-smart-disk-{idx}"))
                .role("listitem")
                .label(line.clone())
                .w_full()
                .padding(8.0)
                .radius(radius::SM)
                .fill(t.bg)
                .border(1.0, t.card_border)
                .child(
                    text(line)
                        .key(format!("monitor-smart-disk-{idx}-text"))
                        .font(type_::LABEL)
                        .color(t.text),
                )
        })
        .collect();

    let label = format!("Hardware Health: {}", summary_parts.join(" | "));
    Some(
        col()
            .key("monitor-hardware-health")
            .role("region")
            .label(label)
            .w_full()
            .padding(12.0)
            .gap(6.0)
            .radius(radius::MD)
            .fill(t.card)
            .border(1.0, t.card_border)
            .child(
                text("Hardware Health")
                    .key("monitor-hardware-health-title")
                    .font(type_::SECTION)
                    .color(t.text),
            )
            .children(battery_row)
            .children(smart_rows),
    )
}

fn render_process_network_card(summaries: &[ProcessSocketSummary], t: Theme) -> Option<El> {
    if summaries.is_empty() {
        return None;
    }

    let rows: Vec<El> = summaries
        .iter()
        .enumerate()
        .map(|(idx, proc_net)| {
            let ports = if proc_net.local_ports.is_empty() {
                String::new()
            } else {
                let list: Vec<String> = proc_net
                    .local_ports
                    .iter()
                    .take(4)
                    .map(u16::to_string)
                    .collect();
                let extra = proc_net.local_ports.len().saturating_sub(4);
                if extra > 0 {
                    format!(" • ports {} (+{extra})", list.join(", "))
                } else {
                    format!(" • ports {}", list.join(", "))
                }
            };
            let remotes = if proc_net.remote_endpoints.is_empty() {
                String::new()
            } else {
                let list: Vec<&str> = proc_net
                    .remote_endpoints
                    .iter()
                    .take(2)
                    .map(String::as_str)
                    .collect();
                let extra = proc_net.remote_endpoints.len().saturating_sub(2);
                if extra > 0 {
                    format!(" • -> {} (+{extra})", list.join(", "))
                } else {
                    format!(" • -> {}", list.join(", "))
                }
            };
            let line = format!(
                "PID {} • {} — TCP {} est / {} listen • UDP {}{ports}{remotes}",
                proc_net.pid,
                proc_net.process_name,
                proc_net.tcp_established,
                proc_net.tcp_listen,
                proc_net.udp_sockets
            );
            col()
                .key(format!("net-proc-{idx}"))
                .role("listitem")
                .label(line.clone())
                .w_full()
                .padding(8.0)
                .radius(radius::SM)
                .fill(t.bg)
                .border(1.0, t.card_border)
                .child(
                    text(line)
                        .key(format!("net-proc-{idx}-text"))
                        .font(type_::LABEL)
                        .color(t.text),
                )
        })
        .collect();

    let label = format!("Active Network Processes: {} process(es)", summaries.len());
    Some(
        col()
            .key("monitor-process-network")
            .role("region")
            .label(label)
            .w_full()
            .padding(12.0)
            .gap(6.0)
            .radius(radius::MD)
            .fill(t.card)
            .border(1.0, t.card_border)
            .child(
                text("Active Network Processes")
                    .key("monitor-process-network-title")
                    .font(type_::SECTION)
                    .color(t.text),
            )
            .children(rows),
    )
}

fn render_agents(state: &GuiState, t: Theme) -> El {
    let Some(snapshot) = &state.agents else {
        return col().gap(10.0).child(
            text("No coding agent snapshot available yet.")
                .key("agents-empty")
                .font(type_::BODY)
                .color(t.text_secondary),
        );
    };

    let summary_text = format!(
        "Total: {} • Active: {} • Zombies: {} • Orphans: {} • Runaway: {}",
        snapshot.total_agents,
        snapshot.active_count,
        snapshot.zombie_count,
        snapshot.orphan_count,
        snapshot.runaway_count
    );

    let summary = col()
        .key("agents-summary")
        .role("region")
        .label(summary_text.clone())
        .w_full()
        .padding(12.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(summary_text)
                .key("agents-counts")
                .font(type_::BODY)
                .color(t.text),
        );

    let mut table = col().key("agents-table").w_full().gap(6.0);
    for row_data in state.flattened_agents() {
        let indent = "  ".repeat(row_data.depth);
        let branch = row_data
            .git_branch
            .as_deref()
            .map(|b| format!(" • git:{b}"))
            .unwrap_or_default();
        let ports = if row_data.listening_ports.is_empty() {
            String::new()
        } else {
            let port_list: Vec<String> = row_data
                .listening_ports
                .iter()
                .map(ToString::to_string)
                .collect();
            format!(" • ports:[{}]", port_list.join(","))
        };
        let state_label = format_agent_state(row_data.state);
        let state_color = match row_data.state {
            AgentState::Active => t.text,
            AgentState::TrueZombie | AgentState::OrphanedHelper | AgentState::Runaway => {
                tok::accent(3, true)
            }
        };
        let title = format!(
            "{indent}{} (PID {}, {}, {})",
            row_data.name, row_data.pid, row_data.harness_id, row_data.role_label
        );
        let metrics = format!(
            "[{state_label}] CPU {:.1}% • RAM {}{branch}{ports} — {}",
            row_data.cpu_percent,
            format_bytes(row_data.memory_bytes),
            row_data.reason
        );
        let a11y = format!("{title} {metrics}");
        table = table.child(
            col()
                .key(format!("agent-row-{}", row_data.pid))
                .role("row")
                .label(a11y)
                .w_full()
                .padding(12.0)
                .gap(4.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(title)
                        .key(format!("agent-row-{}-title", row_data.pid))
                        .font(type_::BODY)
                        .color(state_color),
                )
                .child(
                    text(metrics)
                        .key(format!("agent-row-{}-metrics", row_data.pid))
                        .font(type_::LABEL)
                        .color(t.text_secondary)
                        .wrap(),
                ),
        );
    }

    col().gap(12.0).child(summary).child(table)
}

fn render_sentinel_card<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let on_toggle_sentinel = handlers.on_toggle_sentinel_service;
    let installed = state
        .sentinel_status
        .as_ref()
        .is_some_and(|st| st.service_installed);
    let green = tok::accent(1, true);
    let btn_label = if installed {
        "Uninstall Service"
    } else {
        "Install Opt-In Service"
    };

    let toggle_btn = row()
        .key("sentinel-toggle-btn")
        .role("button")
        .label(btn_label)
        .focusable(true)
        .h(30.0)
        .px(12.0)
        .center_y()
        .radius(radius::SM)
        .fill(if installed {
            t.control_track
        } else {
            accent.alpha(0.22)
        })
        .border(1.0, if installed { t.card_border } else { accent })
        .hover_fill(if installed {
            t.hover
        } else {
            accent.alpha(0.32)
        })
        .on_press(move |s: &mut S| on_toggle_sentinel(s))
        .child(
            text(btn_label)
                .key("sentinel-toggle-btn-label")
                .font(type_::LABEL)
                .color(t.text),
        );

    let status_line = match &state.sentinel_status {
        Some(status) => {
            let state_tag = if status.service_installed {
                "Installed"
            } else {
                "Off"
            };
            let watch_paths = if status.watch_paths.is_empty() {
                "none".to_string()
            } else {
                status
                    .watch_paths
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            format!(
                "Status: {state_tag} • Backend: {} • Watch paths: {watch_paths} • {}",
                status.backend, status.detail
            )
        }
        None => "Status: Off (click Refresh to inspect Sentinel service)".to_string(),
    };

    let notice = "Read-only detector: notifies on uninstalled apps, never auto-deletes";

    let mut card = col()
        .key("sentinel-watcher")
        .role("region")
        .label(format!(
            "Sentinel Trash-Watcher (Opt-In, Read-Only) — {notice} | {status_line}"
        ))
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, if installed { green } else { t.card_border })
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .gap(12.0)
                .child(
                    text("Sentinel Trash-Watcher (Opt-In, Read-Only)")
                        .key("sentinel-watcher-title")
                        .font(type_::SECTION)
                        .color(t.text),
                )
                .child(toggle_btn),
        )
        .child(
            text(notice)
                .key("sentinel-notice")
                .font(type_::LABEL)
                .color(green)
                .wrap(),
        )
        .child(
            text(status_line)
                .key("sentinel-status")
                .font(type_::BODY)
                .color(t.text_secondary)
                .wrap(),
        );

    let mut events_col = col().key("sentinel-events").w_full().gap(6.0);
    if state.sentinel_events.is_empty() {
        events_col = events_col.child(
            text("No uninstalled app events captured yet.")
                .key("sentinel-events-empty")
                .font(type_::LABEL)
                .color(t.text_secondary),
        );
    } else {
        for (idx, ev) in state.sentinel_events.iter().enumerate() {
            let line = format!(
                "{} [{}] — {} remnant(s) ({}) • {}",
                ev.app_name,
                ev.event_kind,
                ev.remnant_count,
                format_bytes(ev.remnant_bytes),
                ev.trigger_path
            );
            events_col = events_col.child(
                col()
                    .key(format!("sentinel-event-{idx}"))
                    .role("listitem")
                    .label(line.clone())
                    .w_full()
                    .padding(10.0)
                    .radius(radius::SM)
                    .fill(t.control_track)
                    .border(1.0, t.card_border)
                    .child(
                        text(line)
                            .key(format!("sentinel-event-{idx}-text"))
                            .font(type_::LABEL)
                            .color(t.text)
                            .wrap(),
                    ),
            );
        }
    }

    card = card.child(events_col);
    card
}

fn render_junk_radar<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let sentinel_card = render_sentinel_card(state, t, accent, handlers);
    let Some(report) = &state.junk_report else {
        return col().gap(12.0).child(sentinel_card).child(
            text("No Junk Radar report generated yet.")
                .key("junk-empty")
                .font(type_::BODY)
                .color(t.text_secondary),
        );
    };

    let summary_text = format!(
        "Net directory growth: {} • Top writers: {} • Tracked dirs: {}",
        format_signed_bytes(report.total_growth_bytes),
        report.top_writers.len(),
        report.dir_growth.len()
    );

    let summary = col()
        .key("junk-summary")
        .role("region")
        .label(summary_text.clone())
        .w_full()
        .padding(12.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(summary_text)
                .key("junk-summary-text")
                .font(type_::BODY)
                .color(t.text),
        );

    let mut writers_col = col().key("junk-writers").w_full().gap(6.0).child(
        text("Top Disk Writers")
            .key("junk-writers-title")
            .font(type_::SECTION)
            .color(t.text),
    );
    for (idx, writer) in report.top_writers.iter().enumerate() {
        let line = format!(
            "{} ({}) — {} written • peak {} ({} samples)",
            writer.process_name,
            writer.app_group,
            format_bytes(writer.total_written_bytes),
            format_rate(writer.peak_rate_bytes_per_sec),
            writer.sample_count
        );
        writers_col = writers_col.child(
            col()
                .key(format!("writer-{idx}"))
                .role("listitem")
                .label(line.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(line)
                        .key(format!("writer-{idx}-text"))
                        .font(type_::LABEL)
                        .color(t.text),
                ),
        );
    }

    let mut dirs_col = col().key("junk-dirs").w_full().gap(6.0).child(
        text("Hot Directory Growth")
            .key("junk-dirs-title")
            .font(type_::SECTION)
            .color(t.text),
    );
    for (idx, dir) in report.dir_growth.iter().enumerate() {
        let line = format!(
            "[{}] {} — {} -> {} ({})",
            dir.category,
            dir.dir_path,
            format_bytes(dir.baseline_bytes),
            format_bytes(dir.current_bytes),
            format_signed_bytes(dir.delta_bytes)
        );
        dirs_col = dirs_col.child(
            col()
                .key(format!("growth-dir-{idx}"))
                .role("listitem")
                .label(line.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(line)
                        .key(format!("growth-dir-{idx}-text"))
                        .font(type_::LABEL)
                        .color(t.text)
                        .wrap(),
                ),
        );
    }

    col()
        .gap(12.0)
        .child(sentinel_card)
        .child(summary)
        .child(writers_col)
        .child(dirs_col)
}

fn render_disk_treemap(state: &GuiState, t: Theme) -> Option<El> {
    const TREEMAP_W: f32 = 680.0;
    const TREEMAP_H: f32 = 220.0;
    const TREEMAP_MAX_ITEMS: usize = 14;

    let tree = state.disk_tree.as_ref()?;
    let rects = state.disk_treemap_rects(TREEMAP_W, TREEMAP_H, TREEMAP_MAX_ITEMS);
    if rects.is_empty() {
        return None;
    }

    let mut canvas = el()
        .key("disk-treemap-canvas")
        .w(TREEMAP_W)
        .h(TREEMAP_H)
        .radius(radius::SM)
        .fill(t.control_track)
        .border(1.0, t.card_border)
        .clip_rounded(radius::SM);

    for (idx, rect) in rects.iter().enumerate() {
        let tile_color = if rect.name.starts_with("Other (") {
            t.text_secondary
        } else {
            tok::accent(idx % 5, true)
        };
        let pct = rect.ratio * 100.0;
        let size_str = format_bytes(rect.size_bytes);
        let a11y = format!("{} — {} ({:.1}%)", rect.name, size_str, pct);

        let inset = if rect.w > 4.0 && rect.h > 4.0 {
            1.0
        } else {
            0.0
        };
        let tile_x = rect.x + inset;
        let tile_y = rect.y + inset;
        let tile_w = (rect.w - inset * 2.0).max(1.0);
        let tile_h = (rect.h - inset * 2.0).max(1.0);

        let mut tile = col()
            .key(format!("disk-treemap-tile-{idx}"))
            .role("listitem")
            .label(a11y)
            .absolute(tile_x, tile_y)
            .w(tile_w)
            .h(tile_h)
            .padding(if tile_w >= 56.0 && tile_h >= 34.0 {
                6.0
            } else {
                2.0
            })
            .gap(2.0)
            .radius(radius::SM)
            .fill(tile_color.alpha(0.24))
            .border(1.0, tile_color)
            .clip_rounded(radius::SM);

        if tile_w >= 44.0 && tile_h >= 22.0 {
            tile = tile.child(
                text(rect.name.clone())
                    .key(format!("disk-treemap-tile-{idx}-name"))
                    .font(type_::LABEL)
                    .color(t.text)
                    .truncate(),
            );
        }
        if tile_w >= 64.0 && tile_h >= 40.0 {
            tile = tile.child(
                text(format!("{size_str} ({pct:.1}%)"))
                    .key(format!("disk-treemap-tile-{idx}-size"))
                    .font(type_::MONO_CAPTION)
                    .color(t.text_secondary)
                    .truncate(),
            );
        }

        canvas = canvas.child(tile);
    }

    let viewport = el()
        .key("disk-treemap-viewport")
        .w_full()
        .h(TREEMAP_H)
        .radius(radius::SM)
        .clip_rounded(radius::SM)
        .scroll_x()
        .child(canvas);

    let title = format!(
        "Space Lens — {} ({} • {} tiles)",
        tree.name,
        format_bytes(tree.size_bytes),
        rects.len()
    );
    Some(
        col()
            .key("disk-treemap")
            .role("region")
            .label(title.clone())
            .w_full()
            .padding(12.0)
            .gap(8.0)
            .radius(radius::MD)
            .fill(t.card)
            .border(1.0, t.card_border)
            .clip_rounded(radius::MD)
            .child(
                text(title)
                    .key("disk-treemap-title")
                    .font(type_::SECTION)
                    .color(t.text),
            )
            .child(viewport),
    )
}

fn format_media_item_meta(item: &broomie_core::analyzer::MediaItem) -> String {
    let mut parts = vec![format_bytes(item.size_bytes)];
    if let (Some(w), Some(h)) = (item.width, item.height) {
        parts.push(format!("{w}x{h}"));
    }
    if let Some(bitrate) = item.bitrate {
        parts.push(format!("{bitrate} kbps"));
    }
    if item.is_lossless {
        parts.push("lossless".to_string());
    }
    parts.join(" • ")
}

fn render_media_duplicates_card<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let on_scan = handlers.on_scan_media_duplicates;
    let on_toggle = handlers.on_toggle_media_duplicate;
    let on_trash = handlers.on_clean_media_duplicates;
    let selected_items = state.selected_media_clean_items();
    let selected_bytes: u64 = selected_items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let green = tok::accent(1, true);

    let scan_btn = row()
        .key("disk-media-scan-btn")
        .role("button")
        .label("Scan Media")
        .focusable(true)
        .h(28.0)
        .px(10.0)
        .center_y()
        .radius(radius::SM)
        .fill(accent.alpha(0.20))
        .border(1.0, accent)
        .hover_fill(accent.alpha(0.32))
        .on_press(move |s: &mut S| on_scan(s))
        .child(
            text("Scan Media")
                .key("disk-media-scan-btn-label")
                .font(type_::LABEL)
                .color(t.text),
        );

    let trash_btn = row()
        .key("disk-media-trash-btn")
        .role("button")
        .label("Move Selected to Trash")
        .focusable(true)
        .h(28.0)
        .px(10.0)
        .center_y()
        .radius(radius::SM)
        .fill(if selected_items.is_empty() {
            t.control_track
        } else {
            accent.alpha(0.22)
        })
        .border(
            1.0,
            if selected_items.is_empty() {
                t.card_border
            } else {
                accent
            },
        )
        .hover_fill(if selected_items.is_empty() {
            t.hover
        } else {
            accent.alpha(0.32)
        })
        .on_press(move |s: &mut S| on_trash(s))
        .child(
            text("Move Selected to Trash")
                .key("disk-media-trash-btn-label")
                .font(type_::LABEL)
                .color(if selected_items.is_empty() {
                    t.text_secondary
                } else {
                    t.text
                }),
        );

    let mut card = col()
        .key("disk-media-dupes")
        .role("region")
        .label("Perceptual Media Duplicates")
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .gap(12.0)
                .child(
                    text("Perceptual Media Duplicates")
                        .key("disk-media-dupes-title")
                        .font(type_::SECTION)
                        .color(t.text),
                )
                .child(row().center_y().gap(6.0).child(scan_btn).child(trash_btn)),
        );

    let Some(report) = &state.media_duplicates else {
        return card.child(
            text("Scan photos, audio, and video for perceptual duplicates. At least 1 copy per group is always kept.")
                .key("disk-media-empty")
                .font(type_::LABEL)
                .color(t.text_secondary)
                .wrap(),
        );
    };

    let ffmpeg_note = if report.video_skipped_no_ffmpeg {
        " • video skipped (ffmpeg not in PATH)"
    } else {
        ""
    };
    let summary_text = format!(
        "Scanned: {} image(s), {} audio, {} video • Cache hits: {} • {} group(s) • Reclaimable: {} • Selected: {} ({}){ffmpeg_note}",
        report.scanned_images,
        report.scanned_audio,
        report.scanned_video,
        report.cache_hits,
        report.groups.len(),
        format_bytes(report.total_wasted_bytes),
        selected_items.len(),
        format_bytes(selected_bytes),
    );
    card = card.child(
        text(summary_text)
            .key("disk-media-summary")
            .font(type_::LABEL)
            .color(t.text_secondary)
            .wrap(),
    );

    if report.groups.is_empty() {
        return card.child(
            text("No perceptual media duplicates found.")
                .key("disk-media-none")
                .font(type_::LABEL)
                .color(t.text_secondary),
        );
    }

    for (g_idx, group) in report.groups.iter().enumerate() {
        let kind_label = match group.kind {
            MediaKind::Image => "Image",
            MediaKind::Audio => "Audio",
            MediaKind::Video => "Video",
        };
        let group_title = format!(
            "{kind_label} Group {} • {} copies • {} reclaimable (max Δ {})",
            group.group_key,
            group.items.len(),
            format_bytes(group.wasted_bytes),
            group.max_hamming_distance
        );
        let mut group_col = col()
            .key(format!("disk-media-group-{g_idx}"))
            .role("region")
            .label(group_title.clone())
            .w_full()
            .padding(10.0)
            .gap(6.0)
            .radius(radius::SM)
            .fill(t.control_track)
            .border(1.0, t.card_border)
            .child(
                text(group_title)
                    .key(format!("disk-media-group-{g_idx}-title"))
                    .font(type_::LABEL)
                    .color(t.text),
            );

        for (i_idx, item) in group.items.iter().enumerate() {
            let selected = state.is_media_duplicate_selected(&item.path);
            let check = if selected { "[x]" } else { "[ ]" };
            let keep_badge = if item.is_recommended_keep {
                " [Keep]"
            } else {
                ""
            };
            let file_name = item
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| item.path.to_string_lossy().into_owned());
            let title = format!("{check} {file_name}{keep_badge}");
            let meta = format_media_item_meta(item);
            let path_text = item.path.to_string_lossy().into_owned();
            let a11y = format!("{title} ({meta}) {path_text}");
            let toggle_path = item.path.clone();

            group_col = group_col.child(
                col()
                    .key(format!("disk-media-item-{g_idx}-{i_idx}"))
                    .role("listitem")
                    .label(a11y)
                    .focusable(true)
                    .w_full()
                    .padding(8.0)
                    .gap(4.0)
                    .radius(radius::SM)
                    .fill(if selected { accent.alpha(0.10) } else { t.card })
                    .border(
                        1.0,
                        if selected {
                            accent
                        } else if item.is_recommended_keep {
                            green
                        } else {
                            t.card_border
                        },
                    )
                    .hover_fill(t.hover)
                    .on_press(move |s: &mut S| on_toggle(s, toggle_path.clone()))
                    .child(
                        row()
                            .w_full()
                            .justify_between()
                            .center_y()
                            .gap(8.0)
                            .child(
                                text(title)
                                    .key(format!("disk-media-item-{g_idx}-{i_idx}-label"))
                                    .font(type_::BODY)
                                    .color(if item.is_recommended_keep {
                                        green
                                    } else {
                                        t.text
                                    }),
                            )
                            .child(
                                text(meta)
                                    .key(format!("disk-media-item-{g_idx}-{i_idx}-meta"))
                                    .font(type_::LABEL)
                                    .color(t.text_secondary),
                            ),
                    )
                    .child(
                        text(path_text)
                            .key(format!("disk-media-item-{g_idx}-{i_idx}-path"))
                            .font(type_::MONO_CAPTION)
                            .color(t.text_secondary)
                            .wrap(),
                    ),
            );
        }

        card = card.child(group_col);
    }

    card
}

fn render_broken_files_card<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let on_scan = handlers.on_scan_broken_files;
    let warn_color = tok::accent(3, true);
    let err_color = tok::accent(2, true);

    let scan_btn = row()
        .key("disk-broken-scan-btn")
        .role("button")
        .label("Scan Integrity")
        .focusable(true)
        .h(28.0)
        .px(10.0)
        .center_y()
        .radius(radius::SM)
        .fill(accent.alpha(0.20))
        .border(1.0, accent)
        .hover_fill(accent.alpha(0.32))
        .on_press(move |s: &mut S| on_scan(s))
        .child(
            text("Scan Integrity")
                .key("disk-broken-scan-btn-label")
                .font(type_::LABEL)
                .color(t.text),
        );

    let mut card = col()
        .key("disk-broken-files")
        .role("region")
        .label("Broken Files & Bad Extensions")
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .gap(12.0)
                .child(
                    text("Broken Files & Bad Extensions")
                        .key("disk-broken-files-title")
                        .font(type_::SECTION)
                        .color(t.text),
                )
                .child(scan_btn),
        );

    let Some(report) = &state.broken_files else {
        return card.child(
            text("Scan for structurally broken files (PNG, JPEG, ZIP, PDF) and magic-byte extension mismatches.")
                .key("disk-broken-empty")
                .font(type_::LABEL)
                .color(t.text_secondary)
                .wrap(),
        );
    };

    let summary_text = format!(
        "Scanned {} file(s) • {} broken file(s) • {} mismatched extension(s)",
        report.scanned_files,
        report.broken_files.len(),
        report.bad_extensions.len()
    );
    card = card.child(
        text(summary_text)
            .key("disk-broken-summary")
            .font(type_::LABEL)
            .color(t.text_secondary),
    );

    if report.broken_files.is_empty() && report.bad_extensions.is_empty() {
        return card.child(
            text("No broken files or extension mismatches detected.")
                .key("disk-broken-none")
                .font(type_::LABEL)
                .color(t.text_secondary),
        );
    }

    for (idx, entry) in report.broken_files.iter().enumerate() {
        let title = format!(
            "[{}] {} ({})",
            entry.format,
            entry.reason,
            format_bytes(entry.size_bytes)
        );
        let path_text = entry.path.to_string_lossy().into_owned();
        let a11y = format!("Broken {title} • {path_text}");
        card = card.child(
            col()
                .key(format!("disk-broken-file-{idx}"))
                .role("listitem")
                .label(a11y)
                .w_full()
                .padding(10.0)
                .gap(4.0)
                .radius(radius::SM)
                .fill(t.control_track)
                .border(1.0, err_color)
                .child(
                    text(title)
                        .key(format!("disk-broken-file-{idx}-title"))
                        .font(type_::BODY)
                        .color(err_color)
                        .wrap(),
                )
                .child(
                    text(path_text)
                        .key(format!("disk-broken-file-{idx}-path"))
                        .font(type_::MONO_CAPTION)
                        .color(t.text_secondary)
                        .wrap(),
                ),
        );
    }

    for (idx, entry) in report.bad_extensions.iter().enumerate() {
        let title = format!(
            "{} -> {} ({}, {})",
            entry.current_extension,
            entry.detected_extension,
            entry.detected_mime,
            format_bytes(entry.size_bytes)
        );
        let path_text = entry.path.to_string_lossy().into_owned();
        let a11y = format!("Bad extension {title} • {path_text}");
        card = card.child(
            col()
                .key(format!("disk-bad-ext-{idx}"))
                .role("listitem")
                .label(a11y)
                .w_full()
                .padding(10.0)
                .gap(4.0)
                .radius(radius::SM)
                .fill(t.control_track)
                .border(1.0, warn_color)
                .child(
                    text(title)
                        .key(format!("disk-bad-ext-{idx}-title"))
                        .font(type_::BODY)
                        .color(warn_color)
                        .wrap(),
                )
                .child(
                    text(path_text)
                        .key(format!("disk-bad-ext-{idx}-path"))
                        .font(type_::MONO_CAPTION)
                        .color(t.text_secondary)
                        .wrap(),
                ),
        );
    }

    card
}

fn render_disk<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let selected_items = state.selected_large_file_clean_items();
    let selected_bytes: u64 = selected_items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let tree_summary = match &state.disk_tree {
        Some(tree) => format!(
            "Root {} ({}) • {} large files (>= {} MiB) • {} selected ({})",
            tree.path.to_string_lossy(),
            format_bytes(tree.size_bytes),
            state.large_files.len(),
            state.large_min_size_mb,
            selected_items.len(),
            format_bytes(selected_bytes)
        ),
        None => format!(
            "Disk not scanned yet • {} large files (>= {} MiB) • {} selected ({})",
            state.large_files.len(),
            state.large_min_size_mb,
            selected_items.len(),
            format_bytes(selected_bytes)
        ),
    };

    let on_set_large_threshold = handlers.on_set_large_threshold;
    let on_clean_section = handlers.on_clean_section;
    let on_toggle_large_file = handlers.on_toggle_large_file;

    let mut threshold_row = row().key("disk-thresholds").center_y().gap(6.0);
    for mb in GUI_LARGE_FILE_THRESHOLDS_MB {
        let active = state.large_min_size_mb == mb;
        let btn_label = if mb == 1024 {
            ">= 1 GiB".to_string()
        } else {
            format!(">= {mb} MiB")
        };
        threshold_row = threshold_row.child(
            row()
                .key(format!("disk-threshold-{mb}"))
                .role("button")
                .label(format!("Minimum size {mb} MiB"))
                .focusable(true)
                .h(28.0)
                .px(10.0)
                .center_y()
                .radius(radius::SM)
                .fill(if active {
                    accent.alpha(0.22)
                } else {
                    t.control_track
                })
                .border(1.0, if active { accent } else { t.card_border })
                .hover_fill(t.hover)
                .on_press(move |s: &mut S| on_set_large_threshold(s, mb))
                .child(
                    text(btn_label)
                        .key(format!("disk-threshold-{mb}-label"))
                        .font(type_::LABEL)
                        .color(if active { t.text } else { t.text_secondary }),
                ),
        );
    }

    let trash_btn = row()
        .key("disk-clean-large-btn")
        .role("button")
        .label("Trash Selected")
        .focusable(true)
        .h(30.0)
        .px(12.0)
        .center_y()
        .radius(radius::SM)
        .fill(accent.alpha(0.22))
        .border(1.0, accent)
        .hover_fill(accent.alpha(0.32))
        .on_press(move |s: &mut S| on_clean_section(s, GuiSection::Disk))
        .child(
            text("Trash Selected")
                .key("disk-clean-large-btn-label")
                .font(type_::LABEL)
                .color(t.text),
        );

    let summary_card = col()
        .key("disk-summary")
        .role("region")
        .label(tree_summary.clone())
        .w_full()
        .padding(12.0)
        .gap(10.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .gap(12.0)
                .child(
                    text(tree_summary)
                        .key("disk-summary-text")
                        .font(type_::BODY)
                        .color(t.text)
                        .wrap(),
                )
                .child(trash_btn),
        )
        .child(threshold_row);

    let mut container = col().gap(12.0).child(summary_card);

    if let Some(clean) = &state.clean_summary {
        let clean_msg = format!(
            "Last Clean ({}): {} freed ({} ok, {} skipped, {} failed)",
            format_deletion_mode(clean.mode),
            format_bytes(clean.freed_bytes),
            clean.succeeded_count,
            clean.skipped_count,
            clean.failed_count
        );
        container = container.child(
            col()
                .key("disk-clean-result")
                .role("status")
                .label(clean_msg.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(clean_msg)
                        .key("disk-clean-result-text")
                        .font(type_::LABEL)
                        .color(t.text_secondary),
                ),
        );
    }

    if let Some(treemap) = render_disk_treemap(state, t) {
        container = container.child(treemap);
    }

    let media_card = render_media_duplicates_card(state, t, accent, handlers);
    let broken_card = render_broken_files_card(state, t, accent, handlers);

    if state.disk_tree.is_none()
        && state.large_files.is_empty()
        && state.hidden_space_insights.is_empty()
    {
        return container
            .child(
                text("No disk scan results yet.")
                    .key("disk-empty")
                    .font(type_::BODY)
                    .color(t.text_secondary),
            )
            .child(media_card)
            .child(broken_card);
    }

    let mut large_col = col().key("disk-large-files").w_full().gap(6.0).child(
        text(format!("Large Files (>= {} MiB)", state.large_min_size_mb))
            .key("disk-large-files-title")
            .font(type_::SECTION)
            .color(t.text),
    );

    if state.large_files.is_empty() {
        large_col = large_col.child(
            text("No files match the current size threshold.")
                .key("disk-large-empty")
                .font(type_::LABEL)
                .color(t.text_secondary),
        );
    } else {
        for (idx, entry) in state.large_files.iter().enumerate() {
            let selected = state.is_large_file_selected(&entry.path);
            let check = if selected { "[x]" } else { "[ ]" };
            let file_name = entry
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| entry.path.to_string_lossy().into_owned());
            let title = format!("{check} {file_name}");
            let meta = format!("{} • {}d", format_bytes(entry.size_bytes), entry.age_days);
            let path_text = entry.path.to_string_lossy().into_owned();
            let a11y = format!("{title} ({meta}) {path_text}");
            let toggle_path = entry.path.clone();

            large_col = large_col.child(
                col()
                    .key(format!("large-file-{idx}"))
                    .role("listitem")
                    .label(a11y)
                    .focusable(true)
                    .w_full()
                    .padding(10.0)
                    .gap(4.0)
                    .radius(radius::SM)
                    .fill(if selected { accent.alpha(0.08) } else { t.card })
                    .border(1.0, if selected { accent } else { t.card_border })
                    .hover_fill(t.hover)
                    .on_press(move |s: &mut S| on_toggle_large_file(s, toggle_path.clone()))
                    .child(
                        row()
                            .w_full()
                            .justify_between()
                            .center_y()
                            .gap(8.0)
                            .child(
                                text(title)
                                    .key(format!("large-file-{idx}-label"))
                                    .font(type_::BODY)
                                    .color(t.text),
                            )
                            .child(
                                text(meta)
                                    .key(format!("large-file-{idx}-meta"))
                                    .font(type_::LABEL)
                                    .color(t.text_secondary),
                            ),
                    )
                    .child(
                        text(path_text)
                            .key(format!("large-file-{idx}-path"))
                            .font(type_::MONO_CAPTION)
                            .color(t.text_secondary)
                            .wrap(),
                    ),
            );
        }
    }
    container = container.child(large_col);

    if !state.hidden_space_insights.is_empty() {
        let mut insights_col = col()
            .key("disk-hidden-insights")
            .role("region")
            .label(format!(
                "Hidden Space Insights ({})",
                state.hidden_space_insights.len()
            ))
            .w_full()
            .padding(12.0)
            .gap(8.0)
            .radius(radius::MD)
            .fill(t.card)
            .border(1.0, t.card_border)
            .child(
                text(format!(
                    "Hidden Space Insights ({})",
                    state.hidden_space_insights.len()
                ))
                .key("disk-hidden-insights-title")
                .font(type_::SECTION)
                .color(t.text),
            );

        for (idx, insight) in state.hidden_space_insights.iter().enumerate() {
            let size_text = format_bytes(insight.size_bytes);
            let path_text = insight.path.to_string_lossy().into_owned();
            let a11y = format!(
                "{} • {} • {} — {}",
                insight.label, size_text, path_text, insight.hint
            );
            insights_col = insights_col.child(
                col()
                    .key(format!("disk-hidden-insight-{idx}"))
                    .role("listitem")
                    .label(a11y)
                    .w_full()
                    .padding(10.0)
                    .gap(4.0)
                    .radius(radius::SM)
                    .fill(t.control_track)
                    .border(1.0, t.card_border)
                    .child(
                        row()
                            .w_full()
                            .justify_between()
                            .center_y()
                            .gap(8.0)
                            .child(
                                text(insight.label.clone())
                                    .key(format!("disk-hidden-insight-{idx}-label"))
                                    .font(type_::BODY)
                                    .color(t.text),
                            )
                            .child(
                                text(size_text)
                                    .key(format!("disk-hidden-insight-{idx}-size"))
                                    .font(type_::LABEL)
                                    .color(accent),
                            ),
                    )
                    .child(
                        text(path_text)
                            .key(format!("disk-hidden-insight-{idx}-path"))
                            .font(type_::MONO_CAPTION)
                            .color(t.text_secondary)
                            .wrap(),
                    )
                    .child(
                        text(insight.hint.clone())
                            .key(format!("disk-hidden-insight-{idx}-hint"))
                            .font(type_::LABEL)
                            .color(t.text_secondary)
                            .wrap(),
                    ),
            );
        }
        container = container.child(insights_col);
    }

    if let Some(tree) = &state.disk_tree {
        let mut dirs_col = col().key("disk-tree-dirs").w_full().gap(6.0).child(
            text(format!(
                "Top Directories ({}, {} files, {} dirs)",
                format_bytes(tree.size_bytes),
                tree.file_count,
                tree.dir_count
            ))
            .key("disk-tree-dirs-title")
            .font(type_::SECTION)
            .color(t.text),
        );
        for (idx, child) in tree.children.iter().take(15).enumerate() {
            let line = format!(
                "{} — {} ({} files, {} dirs) • {}",
                child.name,
                format_bytes(child.size_bytes),
                child.file_count,
                child.dir_count,
                child.path.to_string_lossy()
            );
            dirs_col = dirs_col.child(
                col()
                    .key(format!("disk-tree-dir-{idx}"))
                    .role("listitem")
                    .label(line.clone())
                    .w_full()
                    .padding(10.0)
                    .radius(radius::SM)
                    .fill(t.card)
                    .border(1.0, t.card_border)
                    .child(
                        text(line)
                            .key(format!("disk-tree-dir-{idx}-text"))
                            .font(type_::LABEL)
                            .color(t.text)
                            .wrap(),
                    ),
            );
        }
        container = container.child(dirs_col);
    }

    container.child(media_card).child(broken_card)
}

fn render_opt_confirm_modal<S: 'static>(
    pending: &OptimizationRecommendation,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let on_confirm = handlers.on_confirm_apply_opt;
    let on_cancel = handlers.on_cancel_apply_opt;
    let (cmd_line, elev_note) = match &pending.action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => (
            format_opt_command(program, args),
            if requires_elevation.is_some() {
                "Administrator elevation will be requested after confirmation."
            } else {
                "Runs as current user without elevation."
            },
        ),
        OptimizationAction::Advisory { .. } => {
            (String::new(), "Advisory only; manual steps required.")
        }
    };
    let confirm_desc = format!(
        "Explicit Consent Required: Apply \"{}\" — command `{cmd_line}`. {elev_note}",
        pending.title
    );
    col()
        .key("opt-confirm-box")
        .role("dialog")
        .label(confirm_desc.clone())
        .w(540.0)
        .max_w(600.0)
        .padding(20.0)
        .gap(12.0)
        .radius(radius::LG)
        .fill(t.card)
        .border(1.5, accent)
        .modal(true, move |s: &mut S| on_cancel(s))
        .child(
            text("Confirm Optimization Execution")
                .key("opt-confirm-title")
                .font(type_::TITLE)
                .color(t.text),
        )
        .child(
            text(confirm_desc)
                .key("opt-confirm-desc")
                .font(type_::BODY)
                .color(t.text_secondary)
                .wrap(),
        )
        .child(
            row()
                .key("opt-confirm-actions")
                .w_full()
                .justify_end()
                .gap(8.0)
                .child(
                    row()
                        .key("opt-confirm-apply")
                        .role("button")
                        .label("Confirm & Apply")
                        .focusable(true)
                        .h(32.0)
                        .px(14.0)
                        .center_y()
                        .radius(radius::SM)
                        .fill(accent.alpha(0.28))
                        .border(1.0, accent)
                        .hover_fill(accent.alpha(0.38))
                        .on_press(move |s: &mut S| on_confirm(s))
                        .child(
                            text("Confirm & Apply")
                                .key("opt-confirm-apply-label")
                                .font(type_::LABEL)
                                .color(t.text),
                        ),
                )
                .child(
                    row()
                        .key("opt-confirm-cancel")
                        .role("button")
                        .label("Cancel")
                        .focusable(true)
                        .h(32.0)
                        .px(14.0)
                        .center_y()
                        .radius(radius::SM)
                        .fill(t.control_track)
                        .border(1.0, t.card_border)
                        .hover_fill(t.hover)
                        .on_press(move |s: &mut S| on_cancel(s))
                        .child(
                            text("Cancel")
                                .key("opt-confirm-cancel-label")
                                .font(type_::LABEL)
                                .color(t.text_secondary),
                        ),
                ),
        )
}

fn render_orphans_and_outdated_card<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let on_scan = handlers.on_scan_orphans_and_outdated;
    let orphan_bytes: u64 = state
        .orphaned_app_data
        .iter()
        .fold(0u64, |acc, entry| acc.saturating_add(entry.size_bytes));
    let outdated_count = state
        .outdated_report
        .as_ref()
        .map_or(0, |report| report.packages.len());
    let summary_text = match &state.outdated_report {
        Some(report) => format!(
            "Orphaned App Data: {} entry(s) ({}) • Outdated Packages: {} update(s) across {} manager(s) ({} ms)",
            state.orphaned_app_data.len(),
            format_bytes(orphan_bytes),
            report.packages.len(),
            report.checked_managers.len(),
            report.duration_ms
        ),
        None if !state.orphaned_app_data.is_empty() => format!(
            "Orphaned App Data: {} entry(s) ({}) • Outdated Packages: not scanned yet",
            state.orphaned_app_data.len(),
            format_bytes(orphan_bytes),
        ),
        None => {
            "Check for leftover uninstalled app data and outdated system/dev packages.".to_string()
        }
    };

    let scan_btn = row()
        .key("opt-scan-orphans-outdated-btn")
        .role("button")
        .label("Scan Orphans & Outdated")
        .focusable(true)
        .h(28.0)
        .px(10.0)
        .center_y()
        .radius(radius::SM)
        .fill(accent.alpha(0.20))
        .border(1.0, accent)
        .hover_fill(accent.alpha(0.32))
        .on_press(move |s: &mut S| on_scan(s))
        .child(
            text("Scan Orphans & Outdated")
                .key("opt-scan-orphans-outdated-btn-label")
                .font(type_::LABEL)
                .color(t.text),
        );

    let mut card = col()
        .key("opt-orphans-outdated")
        .role("region")
        .label(format!(
            "Orphaned App Data & Outdated Packages — {summary_text}"
        ))
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .gap(12.0)
                .child(
                    text("Orphaned App Data & Outdated Packages")
                        .key("opt-orphans-outdated-title")
                        .font(type_::SECTION)
                        .color(t.text),
                )
                .child(scan_btn),
        )
        .child(
            text(summary_text)
                .key("opt-orphans-outdated-summary")
                .font(type_::LABEL)
                .color(t.text_secondary)
                .wrap(),
        );

    if !state.orphaned_app_data.is_empty() {
        let mut orphans_col = col().key("opt-orphans-list").w_full().gap(6.0);
        for (idx, entry) in state.orphaned_app_data.iter().take(5).enumerate() {
            let line = format!(
                "{} • {} ({}) • {}",
                entry.app_guess,
                format_remnant_kind(entry.kind),
                format_remnant_confidence(entry.confidence),
                format_bytes(entry.size_bytes)
            );
            let path_text = entry.path.to_string_lossy().into_owned();
            orphans_col = orphans_col.child(
                col()
                    .key(format!("opt-orphan-{idx}"))
                    .role("listitem")
                    .label(format!("{line} — {path_text}"))
                    .w_full()
                    .padding(8.0)
                    .gap(2.0)
                    .radius(radius::SM)
                    .fill(t.control_track)
                    .border(1.0, t.card_border)
                    .child(
                        text(line)
                            .key(format!("opt-orphan-{idx}-label"))
                            .font(type_::LABEL)
                            .color(t.text),
                    )
                    .child(
                        text(path_text)
                            .key(format!("opt-orphan-{idx}-path"))
                            .font(type_::MONO_CAPTION)
                            .color(t.text_secondary)
                            .wrap(),
                    ),
            );
        }
        card = card.child(orphans_col);
    }

    if let Some(report) = &state.outdated_report
        && outdated_count > 0
    {
        let mut pkg_col = col().key("opt-outdated-list").w_full().gap(6.0);
        for (idx, pkg) in report.packages.iter().take(5).enumerate() {
            let line = format!(
                "[{}] {} ({} -> {})",
                pkg.manager, pkg.name, pkg.current_version, pkg.latest_version
            );
            pkg_col = pkg_col.child(
                col()
                    .key(format!("opt-outdated-{idx}"))
                    .role("listitem")
                    .label(format!("{line} • {}", pkg.update_command))
                    .w_full()
                    .padding(8.0)
                    .gap(2.0)
                    .radius(radius::SM)
                    .fill(t.control_track)
                    .border(1.0, t.card_border)
                    .child(
                        text(line)
                            .key(format!("opt-outdated-{idx}-label"))
                            .font(type_::LABEL)
                            .color(t.text),
                    )
                    .child(
                        text(pkg.update_command.clone())
                            .key(format!("opt-outdated-{idx}-cmd"))
                            .font(type_::MONO_CAPTION)
                            .color(t.text_secondary)
                            .wrap(),
                    ),
            );
        }
        card = card.child(pkg_col);
    }

    card
}

fn render_optimize<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let orphans_outdated_card = render_orphans_and_outdated_card(state, t, accent, handlers);
    let Some(report) = &state.optimizations else {
        return col()
            .gap(12.0)
            .child(
                text(
                    "No optimization scan results yet. Click Refresh to inspect system optimizations.",
                )
                .key("opt-empty")
                .font(type_::BODY)
                .color(t.text_secondary),
            )
            .child(orphans_outdated_card);
    };

    let command_count = report
        .recommendations
        .iter()
        .filter(|r| matches!(r.action, OptimizationAction::Command { .. }))
        .count();
    let advisory_count = report.recommendations.len().saturating_sub(command_count);
    let summary_text = format!(
        "Recommendations: {} ({} actionable, {} advisory) • Rules scanned: {} ({} ms)",
        report.recommendations.len(),
        command_count,
        advisory_count,
        report.scanned_rules,
        report.duration_ms
    );

    let mut container = col().gap(12.0).child(
        col()
            .key("opt-summary")
            .role("region")
            .label(summary_text.clone())
            .w_full()
            .padding(12.0)
            .radius(radius::MD)
            .fill(t.card)
            .border(1.0, t.card_border)
            .child(
                text(summary_text)
                    .key("opt-summary-text")
                    .font(type_::BODY)
                    .color(t.text),
            ),
    );

    if let Some(last_res) = &state.last_opt_result {
        let result_color = match last_res.outcome {
            OptimizationOutcome::Failed => tok::accent(2, true),
            OptimizationOutcome::Attention | OptimizationOutcome::Unavailable => {
                tok::accent(3, true)
            }
            OptimizationOutcome::Applied => tok::accent(1, true),
            _ => t.text_secondary,
        };
        let result_msg = format!(
            "Last Result — {} ({}): {}",
            last_res.title,
            format_optimization_outcome(last_res.outcome),
            last_res.detail
        );
        container = container.child(
            col()
                .key("opt-last-result")
                .role("status")
                .label(result_msg.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, result_color)
                .child(
                    text(result_msg)
                        .key("opt-last-result-text")
                        .font(type_::LABEL)
                        .color(result_color)
                        .wrap(),
                ),
        );
    }

    if report.recommendations.is_empty() {
        return container
            .child(
                text("No optimization recommendations detected for this host.")
                    .key("opt-empty")
                    .font(type_::BODY)
                    .color(t.text_secondary),
            )
            .child(orphans_outdated_card);
    }

    let on_select_opt = handlers.on_select_opt;
    let selected_id = state.selected_optimization().map(|r| r.id.as_str());
    let mut list_col = col().key("opt-list").w_full().gap(6.0);

    for (idx, rec) in report.recommendations.iter().enumerate() {
        let is_selected = selected_id == Some(rec.id.as_str());
        let severity_label = format_opt_severity(rec.severity);
        let severity_color = match rec.severity {
            OptimizationSeverity::Critical => tok::accent(2, true),
            OptimizationSeverity::Warning => tok::accent(3, true),
            OptimizationSeverity::Info => accent,
        };
        let action_badge = match &rec.action {
            OptimizationAction::Command {
                requires_elevation: Some(_),
                ..
            } => "[Admin]",
            OptimizationAction::Command {
                requires_elevation: None,
                ..
            } => "[Command]",
            OptimizationAction::Advisory { .. } => "[Advisory]",
        };
        let badge_line = format!(
            "[{severity_label}] {} • {action_badge}",
            format_optimization_category(rec.category)
        );
        let a11y = format!("{badge_line} {}", rec.title);
        let rec_id = rec.id.clone();

        list_col = list_col.child(
            col()
                .key(format!("opt-item-{idx}"))
                .role("listitem")
                .label(a11y)
                .focusable(true)
                .w_full()
                .padding(12.0)
                .gap(4.0)
                .radius(radius::SM)
                .fill(if is_selected {
                    accent.alpha(0.10)
                } else {
                    t.card
                })
                .border(1.0, if is_selected { accent } else { t.card_border })
                .hover_fill(t.hover)
                .on_press(move |s: &mut S| on_select_opt(s, rec_id.clone()))
                .child(
                    row()
                        .w_full()
                        .justify_between()
                        .center_y()
                        .gap(8.0)
                        .child(
                            text(rec.title.clone())
                                .key(format!("opt-item-{idx}-title"))
                                .font(type_::BODY)
                                .color(t.text)
                                .wrap(),
                        )
                        .child(
                            text(badge_line)
                                .key(format!("opt-item-{idx}-badge"))
                                .font(type_::LABEL)
                                .color(severity_color),
                        ),
                ),
        );
    }

    container = container.child(list_col);

    if let Some(rec) = state.selected_optimization() {
        let on_request_apply = handlers.on_request_apply_opt;
        let action_badge = match &rec.action {
            OptimizationAction::Command {
                requires_elevation: Some(_),
                ..
            } => "[Admin]",
            OptimizationAction::Command {
                requires_elevation: None,
                ..
            } => "[Command]",
            OptimizationAction::Advisory { .. } => "[Advisory]",
        };
        let meta_line = format!(
            "[{}] {} • Risk: {} • Reversible: {} • {action_badge}",
            format_opt_severity(rec.severity),
            format_optimization_category(rec.category),
            format_optimization_risk(rec.risk),
            if rec.reversible { "Yes" } else { "No" }
        );
        let evidence_text = if rec.summary.evidence.is_empty() {
            "None".to_string()
        } else {
            rec.summary
                .evidence
                .iter()
                .map(|item| format!("• {item}"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let rollback_text = rec
            .summary
            .rollback_note
            .as_deref()
            .unwrap_or("No additional rollback note provided.");

        let mut detail = col()
            .key("opt-detail")
            .role("region")
            .label(format!(
                "{} — Root Cause: {} Evidence: {} Why It Matters: {} Expected Outcome: {}",
                rec.title,
                rec.summary.root_cause,
                evidence_text,
                rec.summary.why_it_matters,
                rec.summary.expected_outcome
            ))
            .w_full()
            .padding(14.0)
            .gap(10.0)
            .radius(radius::MD)
            .fill(t.card)
            .border(1.0, t.card_border)
            .child(
                text(rec.title.clone())
                    .key("opt-detail-title")
                    .font(type_::SECTION)
                    .color(t.text)
                    .wrap(),
            )
            .child(
                text(meta_line)
                    .key("opt-detail-meta")
                    .font(type_::LABEL)
                    .color(t.text_secondary)
                    .wrap(),
            )
            .child(opt_summary_block(
                "opt-detail-root-cause",
                "Root Cause",
                &rec.summary.root_cause,
                t,
            ))
            .child(opt_summary_block(
                "opt-detail-evidence",
                "Evidence",
                &evidence_text,
                t,
            ))
            .child(opt_summary_block(
                "opt-detail-why",
                "Why It Matters",
                &rec.summary.why_it_matters,
                t,
            ))
            .child(opt_summary_block(
                "opt-detail-outcome",
                "Expected Outcome",
                &rec.summary.expected_outcome,
                t,
            ))
            .child(opt_summary_block(
                "opt-detail-rollback",
                "Rollback Note",
                rollback_text,
                t,
            ));

        match &rec.action {
            OptimizationAction::Command {
                program,
                args,
                requires_elevation,
            } => {
                let cmd_display = format_opt_command(program, args);
                let elev_hint = if requires_elevation.is_some() {
                    "Requires Administrator Privileges (Explicit Consent + Elevation Prompt)"
                } else {
                    "User-level Command (Explicit Consent Required)"
                };
                let apply_id = rec.id.clone();
                detail = detail
                    .child(
                        col()
                            .key("opt-detail-command")
                            .w_full()
                            .padding(10.0)
                            .gap(4.0)
                            .radius(radius::SM)
                            .fill(t.control_track)
                            .border(1.0, t.card_border)
                            .child(
                                text("Exact Command")
                                    .key("opt-detail-command-title")
                                    .font(type_::LABEL)
                                    .color(t.text),
                            )
                            .child(
                                text(cmd_display)
                                    .key("opt-detail-command-text")
                                    .font(type_::MONO_CAPTION)
                                    .color(t.text_secondary)
                                    .wrap(),
                            )
                            .child(
                                text(elev_hint)
                                    .key("opt-detail-command-elev")
                                    .font(type_::LABEL)
                                    .color(t.text_secondary)
                                    .wrap(),
                            ),
                    )
                    .child(
                        row().w_full().justify_end().child(
                            row()
                                .key("opt-apply-btn")
                                .role("button")
                                .label("Apply Optimization")
                                .focusable(true)
                                .h(32.0)
                                .px(14.0)
                                .center_y()
                                .radius(radius::SM)
                                .fill(accent.alpha(0.24))
                                .border(1.0, accent)
                                .hover_fill(accent.alpha(0.34))
                                .on_press(move |s: &mut S| on_request_apply(s, apply_id.clone()))
                                .child(
                                    text("Apply Optimization")
                                        .key("opt-apply-btn-label")
                                        .font(type_::LABEL)
                                        .color(t.text),
                                ),
                        ),
                    );
            }
            OptimizationAction::Advisory {
                manual_steps,
                docs_hint,
            } => {
                let steps_text = if manual_steps.is_empty() {
                    "No manual steps listed.".to_string()
                } else {
                    manual_steps
                        .iter()
                        .enumerate()
                        .map(|(i, step)| format!("{}. {step}", i + 1))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                let mut advisory_box = col()
                    .key("opt-detail-advisory")
                    .w_full()
                    .padding(10.0)
                    .gap(4.0)
                    .radius(radius::SM)
                    .fill(t.control_track)
                    .border(1.0, t.card_border)
                    .child(
                        text("Manual Steps (Advisory — Never Auto-Executed)")
                            .key("opt-detail-advisory-title")
                            .font(type_::LABEL)
                            .color(t.text),
                    )
                    .child(
                        text(steps_text)
                            .key("opt-detail-advisory-steps")
                            .font(type_::BODY)
                            .color(t.text_secondary)
                            .wrap(),
                    );
                if let Some(hint) = docs_hint {
                    advisory_box = advisory_box.child(
                        text(hint.clone())
                            .key("opt-detail-advisory-docs")
                            .font(type_::LABEL)
                            .color(t.text_secondary)
                            .wrap(),
                    );
                }
                detail = detail.child(advisory_box);
            }
        }

        container = container.child(detail);
    }

    container.child(orphans_outdated_card)
}

fn opt_summary_block(key: &str, heading: &str, body: &str, t: Theme) -> El {
    col()
        .key(key)
        .w_full()
        .gap(2.0)
        .child(
            text(heading)
                .key(format!("{key}-title"))
                .font(type_::LABEL)
                .color(t.text),
        )
        .child(
            text(body)
                .key(format!("{key}-body"))
                .font(type_::BODY)
                .color(t.text_secondary)
                .wrap(),
        )
}

fn render_logs<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> El {
    let counts = state.diagnostic_counts();
    let summary_label = format!(
        "Errors: {} • Warnings: {} • Info: {}",
        counts.errors, counts.warnings, counts.infos
    );

    let on_set_log_filter = handlers.on_set_log_filter;
    let on_select_log = handlers.on_select_log;
    let on_clear_logs = handlers.on_clear_logs;

    let filter_specs = [
        (GuiLogFilter::All, "log-filter-all", "All"),
        (GuiLogFilter::Errors, "log-filter-errors", "Errors"),
        (GuiLogFilter::Warnings, "log-filter-warnings", "Warnings"),
    ];

    let mut controls_row = row().key("logs-controls").center_y().gap(6.0);
    for (filter, key_name, label) in filter_specs {
        let active = state.log_filter == filter;
        controls_row = controls_row.child(
            row()
                .key(key_name)
                .role("button")
                .label(label)
                .focusable(true)
                .h(28.0)
                .px(10.0)
                .center_y()
                .radius(radius::SM)
                .fill(if active {
                    accent.alpha(0.22)
                } else {
                    t.control_track
                })
                .border(1.0, if active { accent } else { t.card_border })
                .hover_fill(t.hover)
                .on_press(move |s: &mut S| on_set_log_filter(s, filter))
                .child(
                    text(label)
                        .key(format!("{key_name}-label"))
                        .font(type_::LABEL)
                        .color(if active { t.text } else { t.text_secondary }),
                ),
        );
    }

    let clear_btn = row()
        .key("log-clear-btn")
        .role("button")
        .label("Clear")
        .focusable(true)
        .h(28.0)
        .px(12.0)
        .center_y()
        .radius(radius::SM)
        .fill(t.control_track)
        .border(1.0, t.card_border)
        .hover_fill(t.hover)
        .on_press(move |s: &mut S| on_clear_logs(s))
        .child(
            text("Clear")
                .key("log-clear-btn-label")
                .font(type_::LABEL)
                .color(t.text_secondary),
        );

    let summary_card = row()
        .key("logs-summary")
        .role("region")
        .label(summary_label.clone())
        .w_full()
        .justify_between()
        .center_y()
        .gap(12.0)
        .padding(12.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(summary_label)
                .key("logs-summary-text")
                .font(type_::BODY)
                .color(t.text),
        )
        .child(controls_row.child(clear_btn));

    let filtered = state.filtered_diagnostics();
    let mut entries_col = col()
        .key("log-entries")
        .w_full()
        .max_h(340.0)
        .gap(6.0)
        .scroll(ScrollSpec::default());

    if filtered.is_empty() {
        entries_col = entries_col.child(
            text("No diagnostic entries match the active filter.")
                .key("logs-empty")
                .font(type_::BODY)
                .color(t.text_secondary),
        );
    } else {
        for (idx, entry) in filtered.iter().enumerate() {
            let level_color = diagnostic_level_color(entry.level, t);
            let selected = state.selected_log_id == Some(entry.id);
            let ts = entry.timestamp.format("%Y-%m-%d %H:%M:%S UTC");
            let header = format!("[{}] {} • {}", entry.level.as_str(), ts, entry.source);
            let a11y = format!("{header} — {}", entry.message);
            let entry_id = entry.id;

            entries_col = entries_col.child(
                col()
                    .key(format!("log-entry-{idx}"))
                    .role("listitem")
                    .label(a11y)
                    .focusable(true)
                    .w_full()
                    .padding(10.0)
                    .gap(4.0)
                    .radius(radius::SM)
                    .fill(if selected { accent.alpha(0.1) } else { t.card })
                    .border(1.0, if selected { accent } else { t.card_border })
                    .hover_fill(t.hover)
                    .on_press(move |s: &mut S| on_select_log(s, entry_id))
                    .child(
                        text(header)
                            .key(format!("log-entry-{idx}-header"))
                            .font(type_::LABEL)
                            .color(level_color),
                    )
                    .child(
                        text(entry.message.clone())
                            .key(format!("log-entry-{idx}-msg"))
                            .font(type_::BODY)
                            .color(t.text)
                            .wrap(),
                    ),
            );
        }
    }

    let selected_entry = state
        .selected_log_id
        .and_then(|id| {
            filtered
                .iter()
                .copied()
                .find(|entry| entry.id == id)
                .or_else(|| state.diagnostic_logs.iter().find(|entry| entry.id == id))
        })
        .or_else(|| filtered.first().copied());

    let detail_panel = match selected_entry {
        Some(entry) => {
            let bug_report = format_bug_report(entry, &state.profile);
            let mut panel = col()
                .key("log-detail-panel")
                .role("region")
                .label(format!("Diagnostic details: {}", entry.message))
                .w_full()
                .padding(12.0)
                .gap(8.0)
                .radius(radius::MD)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(format!(
                        "[{}] {} • {}",
                        entry.level.as_str(),
                        entry.timestamp.to_rfc3339(),
                        entry.source
                    ))
                    .key("log-detail-meta")
                    .font(type_::LABEL)
                    .color(diagnostic_level_color(entry.level, t))
                    .wrap(),
                )
                .child(
                    text(entry.message.clone())
                        .key("log-detail-message")
                        .font(type_::BODY)
                        .color(t.text)
                        .wrap(),
                );
            if let Some(detail) = &entry.detail {
                panel = panel.child(
                    text(detail.clone())
                        .key("log-detail-body")
                        .font(type_::MONO_CAPTION)
                        .color(t.text_secondary)
                        .wrap(),
                );
            }
            panel.child(
                col()
                    .key("log-bug-report-preview")
                    .w_full()
                    .padding(10.0)
                    .gap(4.0)
                    .radius(radius::SM)
                    .fill(t.control_track)
                    .border(1.0, t.card_border)
                    .child(
                        text("Bug Report Preview")
                            .key("log-bug-report-title")
                            .font(type_::LABEL)
                            .color(t.text),
                    )
                    .child(
                        text(bug_report)
                            .key("log-bug-report-text")
                            .font(type_::MONO_CAPTION)
                            .color(t.text_secondary)
                            .wrap(),
                    ),
            )
        }
        None => col()
            .key("log-detail-panel")
            .role("region")
            .label("Diagnostic details")
            .w_full()
            .padding(12.0)
            .radius(radius::MD)
            .fill(t.card)
            .border(1.0, t.card_border)
            .child(
                text("Select a log entry to inspect full details and bug-report preview.")
                    .key("log-detail-placeholder")
                    .font(type_::LABEL)
                    .color(t.text_secondary),
            ),
    };

    col()
        .gap(12.0)
        .child(summary_card)
        .child(entries_col)
        .child(detail_panel)
}

fn render_toast_stack<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    handlers: &GuiViewHandlers<S>,
) -> Option<El> {
    if state.toasts.is_empty() {
        return None;
    }

    let on_dismiss_toast = handlers.on_dismiss_toast;
    let on_open_logs_from_toast = handlers.on_open_logs_from_toast;

    let mut stack = col()
        .key("toast-stack")
        .role("region")
        .label("Notifications")
        .pin(None, Some(16.0), Some(16.0), None)
        .w(380.0)
        .gap(8.0);

    for toast in state.toasts.iter().rev().take(3) {
        let level_color = match toast.level {
            GuiToastLevel::Error => tok::accent(2, true),
            GuiToastLevel::Warn => tok::accent(3, true),
            GuiToastLevel::Success => tok::accent(1, true),
            GuiToastLevel::Info => accent,
        };
        let title = if toast.repeat_count > 1 {
            format!("{} (x{})", toast.source, toast.repeat_count)
        } else {
            toast.source.clone()
        };
        let toast_id = toast.id;

        let mut actions = row().center_y().gap(6.0);
        if toast.level == GuiToastLevel::Error {
            actions = actions.child(
                row()
                    .key(format!("toast-open-logs-{toast_id}"))
                    .role("button")
                    .label("Open Logs")
                    .focusable(true)
                    .h(24.0)
                    .px(8.0)
                    .center_y()
                    .radius(radius::SM)
                    .fill(level_color.alpha(0.2))
                    .border(1.0, level_color)
                    .hover_fill(level_color.alpha(0.32))
                    .on_press(move |s: &mut S| on_open_logs_from_toast(s, toast_id))
                    .child(
                        text("Open Logs")
                            .key(format!("toast-open-logs-{toast_id}-label"))
                            .font(type_::LABEL)
                            .color(t.text),
                    ),
            );
        }
        actions = actions.child(
            row()
                .key(format!("toast-dismiss-{toast_id}"))
                .role("button")
                .label("Dismiss")
                .focusable(true)
                .h(24.0)
                .px(8.0)
                .center_y()
                .radius(radius::SM)
                .fill(t.control_track)
                .border(1.0, t.card_border)
                .hover_fill(t.hover)
                .on_press(move |s: &mut S| on_dismiss_toast(s, toast_id))
                .child(
                    text("×")
                        .key(format!("toast-dismiss-{toast_id}-label"))
                        .font(type_::LABEL)
                        .color(t.text_secondary),
                ),
        );

        let a11y = format!("{title}: {}", toast.message);
        stack = stack.child(
            col()
                .key(format!("toast-{toast_id}"))
                .role("status")
                .label(a11y)
                .w_full()
                .padding(12.0)
                .gap(6.0)
                .radius(radius::MD)
                .fill(t.card)
                .border(1.5, level_color)
                .child(
                    row()
                        .w_full()
                        .justify_between()
                        .center_y()
                        .gap(8.0)
                        .child(
                            text(title)
                                .key(format!("toast-{toast_id}-title"))
                                .font(type_::LABEL)
                                .color(level_color),
                        )
                        .child(actions),
                )
                .child(
                    text(toast.message.clone())
                        .key(format!("toast-{toast_id}-msg"))
                        .font(type_::BODY)
                        .color(t.text)
                        .wrap(),
                ),
        );
    }

    Some(stack)
}

fn diagnostic_level_color(level: DiagnosticLevel, t: Theme) -> Color {
    match level {
        DiagnosticLevel::Error => tok::accent(2, true),
        DiagnosticLevel::Warn => tok::accent(3, true),
        DiagnosticLevel::Info => t.text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_coordinator_increments_generation_and_cancels_prior_request() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let latest_gen = Arc::new(AtomicU64::new(0));
        let coordinator = RefreshCoordinator::new(tx, Arc::clone(&latest_gen));

        let g1 = coordinator
            .enqueue(GuiWorkerRequest::Refresh(GuiSection::Dashboard))
            .expect("gen 1");
        let g2 = coordinator
            .enqueue(GuiWorkerRequest::Refresh(GuiSection::Monitor))
            .expect("gen 2");
        assert_eq!(g1, 1);
        assert_eq!(g2, 2);
        assert_eq!(latest_gen.load(Ordering::SeqCst), 2);

        let r1 = rx.try_recv().expect("req 1");
        let r2 = rx.try_recv().expect("req 2");
        assert_eq!(r1.gen_id, 1);
        assert!(matches!(
            r1.request,
            GuiWorkerRequest::Refresh(GuiSection::Dashboard)
        ));
        assert!(r1.cancel.is_cancelled());
        assert_eq!(r2.gen_id, 2);
        assert!(matches!(
            r2.request,
            GuiWorkerRequest::Refresh(GuiSection::Monitor)
        ));
        assert!(!r2.cancel.is_cancelled());
    }

    #[tokio::test]
    async fn refresh_snapshot_preserves_open_elevation_prompt_and_error() {
        let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend.clone());
        let mut gui = adapter.initial_state();
        let mut snapshot = adapter.initial_state();

        let existing_scan = broomie_core::ScanSummary {
            profile: broomie_core::ScanProfile::Quick,
            items: Vec::new(),
            total_bytes: 12_345,
            selected_bytes: 0,
            duration_ms: 1,
        };
        gui.scan_summary = Some(existing_scan);

        gui.elevation_prompt = Some(GuiElevationPrompt {
            items: Vec::new(),
            elevated_items: Vec::new(),
            optimization: None,
            mode: DeletionMode::Trash,
            password_supported: true,
            error: Some("Sorry, try again.".to_string()),
            attempts: 1,
            submitting: true,
        });
        gui.busy = true;
        gui.status_message = "Authenticating elevation...".to_string();

        adapter
            .refresh_section(&mut snapshot, GuiSection::Dashboard)
            .await
            .expect("dashboard snapshot");
        snapshot.status_message = "Background refresh completed".to_string();
        snapshot.busy = false;

        // Stale refresh (is_latest == false) must not wipe ANY state, including resources.
        apply_refresh_snapshot(&mut gui, snapshot.clone(), false);
        let prompt = gui.elevation_prompt.as_ref().expect("prompt preserved");
        assert_eq!(prompt.error.as_deref(), Some("Sorry, try again."));
        assert_eq!(prompt.attempts, 1);
        assert!(prompt.submitting);
        assert!(gui.busy);
        assert_eq!(gui.status_message, "Authenticating elevation...");
        assert_eq!(
            gui.scan_summary.as_ref().map(|s| s.total_bytes),
            Some(12_345)
        );
        assert!(gui.resources.is_none());

        // Even when is_latest == true, open elevation_prompt must keep status_message, busy, and scan_summary intact.
        apply_refresh_snapshot(&mut gui, snapshot, true);
        let prompt = gui.elevation_prompt.as_ref().expect("prompt preserved");
        assert_eq!(prompt.error.as_deref(), Some("Sorry, try again."));
        assert_eq!(prompt.attempts, 1);
        assert!(prompt.submitting);
        assert!(gui.busy);
        assert_eq!(gui.status_message, "Authenticating elevation...");
        assert_eq!(
            gui.scan_summary.as_ref().map(|s| s.total_bytes),
            Some(12_345)
        );
        assert!(gui.resources.is_some());
    }

    #[tokio::test]
    async fn refresh_snapshot_partial_and_stale_never_wipe_loaded_sections() {
        let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend.clone());
        let mut gui = adapter.initial_state();
        adapter
            .refresh_section(&mut gui, GuiSection::Dashboard)
            .await
            .expect("dashboard");
        adapter
            .refresh_section(&mut gui, GuiSection::Disk)
            .await
            .expect("disk");
        adapter
            .refresh_section(&mut gui, GuiSection::JunkRadar)
            .await
            .expect("junk radar");
        let loaded_large_len = gui.large_files.len();
        assert!(gui.resources.is_some());
        assert!(gui.agents.is_some());
        assert!(gui.junk_report.is_some());
        assert!(gui.disk_tree.is_some());
        assert!(loaded_large_len > 0);
        gui.status_message = "Current UI state".to_string();

        // Stale snapshot (is_latest == false) with newer status must be completely ignored.
        let mut stale = adapter.initial_state();
        stale.status_message = "Stale overwrite".to_string();
        stale.section = GuiSection::Disk;
        apply_refresh_snapshot(&mut gui, stale, false);
        assert_eq!(gui.status_message, "Current UI state");
        assert!(gui.resources.is_some());
        assert!(gui.agents.is_some());
        assert!(gui.junk_report.is_some());
        assert!(gui.disk_tree.is_some());
        assert_eq!(gui.large_files.len(), loaded_large_len);

        // Partial unrelated refresh (Monitor) with None/empty fields must not wipe existing loaded sections.
        let mut partial = adapter.initial_state();
        partial.section = GuiSection::Monitor;
        partial.status_message = "Monitor refreshed".to_string();
        apply_refresh_snapshot(&mut gui, partial, true);
        assert_eq!(gui.status_message, "Monitor refreshed");
        assert!(gui.resources.is_some());
        assert!(gui.agents.is_some());
        assert!(gui.junk_report.is_some());
        assert!(gui.disk_tree.is_some());
        assert_eq!(gui.large_files.len(), loaded_large_len);
    }

    #[test]
    fn refresh_snapshot_preserves_live_logs_toasts_filters_and_disk_selection() {
        let backend = broomie_core::MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        gui.set_large_min_size_mb(500);
        gui.set_log_filter(GuiLogFilter::Errors);
        gui.select_log(999);
        gui.push_toast(GuiToastLevel::Warn, "test", "live warning", None);
        gui.apply_event(CoreEvent::Error("live error".to_string()));
        let keep_path = PathBuf::from("/tmp/big.iso");
        gui.toggle_large_file_selection(&keep_path);
        gui.toggle_large_file_selection(&PathBuf::from("/tmp/vanished.iso"));

        let mut snapshot = GuiState::from_backend(&backend);
        snapshot.large_min_size_mb = 50;
        snapshot.large_files = vec![broomie_core::analyzer::LargeFileEntry {
            path: keep_path.clone(),
            size_bytes: 600 * 1024 * 1024,
            age_days: 10,
            modified_at: chrono::Utc::now(),
        }];
        snapshot.diagnostic_logs = vec![DiagnosticEntry {
            id: 42,
            timestamp: chrono::Utc::now(),
            level: DiagnosticLevel::Warn,
            source: "historical".to_string(),
            message: "old warning".to_string(),
            detail: None,
        }];
        snapshot.status_message = "Refreshed".to_string();

        apply_refresh_snapshot(&mut gui, snapshot, true);

        assert_eq!(gui.large_min_size_mb, 500);
        assert_eq!(gui.log_filter, GuiLogFilter::Errors);
        assert_eq!(gui.selected_log_id, Some(999));
        assert_eq!(gui.toasts.len(), 2);
        assert!(gui.is_large_file_selected(&keep_path));
        assert!(!gui.is_large_file_selected(&PathBuf::from("/tmp/vanished.iso")));
        assert_eq!(gui.diagnostic_logs.len(), 2);
        assert!(!gui.busy);
        assert_eq!(gui.status_message, "Refreshed");
    }

    #[test]
    fn refresh_snapshot_preserves_optimizations_selection_and_pending_confirm() {
        let backend = broomie_core::MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        let rec = OptimizationRecommendation {
            id: "opt.test.cmd".to_string(),
            title: "Test Command Optimization".to_string(),
            category: broomie_core::OptimizationCategory::System,
            severity: OptimizationSeverity::Warning,
            risk: broomie_core::OptimizationRisk::Safe,
            summary: broomie_core::OptimizationSummary {
                root_cause: "Root".to_string(),
                evidence: vec!["Ev".to_string()],
                why_it_matters: "Why".to_string(),
                expected_outcome: "Outcome".to_string(),
                rollback_note: None,
            },
            action: OptimizationAction::Command {
                program: "echo".to_string(),
                args: vec!["ok".to_string()],
                requires_elevation: None,
            },
            reversible: true,
        };
        let report = broomie_core::OptimizationReport {
            recommendations: vec![rec.clone()],
            scanned_rules: 1,
            duration_ms: 5,
        };
        gui.apply_event(CoreEvent::OptimizationsReady(report.clone()));
        assert_eq!(
            gui.request_apply_optimization("opt.test.cmd"),
            GuiOptimizeAction::NeedsConfirmation
        );

        // Unrelated section refresh with `optimizations: None` must preserve everything.
        let mut unrelated_snapshot = GuiState::from_backend(&backend);
        unrelated_snapshot.status_message = "Dashboard refreshed".to_string();
        apply_refresh_snapshot(&mut gui, unrelated_snapshot, true);

        assert!(gui.optimizations.is_some());
        assert_eq!(gui.selected_opt_id.as_deref(), Some("opt.test.cmd"));
        assert_eq!(
            gui.pending_opt_confirm.as_ref().map(|r| r.id.as_str()),
            Some("opt.test.cmd")
        );

        // Optimize refresh containing the same recommendation keeps selection and pending_opt_confirm.
        let mut opt_snapshot = GuiState::from_backend(&backend);
        opt_snapshot.optimizations = Some(report);
        opt_snapshot.status_message = "Optimize refreshed".to_string();
        apply_refresh_snapshot(&mut gui, opt_snapshot, true);

        assert_eq!(gui.selected_opt_id.as_deref(), Some("opt.test.cmd"));
        assert_eq!(
            gui.pending_opt_confirm.as_ref().map(|r| r.id.as_str()),
            Some("opt.test.cmd")
        );
    }

    #[test]
    fn refresh_snapshot_preserves_hidden_insights_and_uninstall_refs() {
        let backend = broomie_core::MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        let insight = broomie_core::analyzer::HiddenSpaceInsight {
            id: "old_downloads".to_string(),
            label: "Old Downloads (90d+)".to_string(),
            path: PathBuf::from("/tmp/Downloads"),
            size_bytes: 512 * 1024 * 1024,
            hint: "Review old archives".to_string(),
        };
        let cfg_ref = broomie_core::analyzer::ConfigReference {
            file: PathBuf::from("/tmp/.zshrc"),
            line: 12,
            matched_token: "GhostApp".to_string(),
        };
        gui.apply_event(CoreEvent::HiddenSpaceInsightsReady(vec![insight.clone()]));
        gui.apply_event(CoreEvent::UninstallConfigRefsReady {
            app_identifier: "GhostApp".to_string(),
            refs: vec![cfg_ref.clone()],
            official_warning: None,
        });

        // Unrelated section refresh (Dashboard) with empty insights and None uninstall refs must preserve both.
        let mut unrelated_snapshot = GuiState::from_backend(&backend);
        unrelated_snapshot.section = GuiSection::Dashboard;
        apply_refresh_snapshot(&mut gui, unrelated_snapshot, true);

        assert_eq!(gui.hidden_space_insights, vec![insight]);
        assert_eq!(
            gui.last_uninstall_refs,
            Some(("GhostApp".to_string(), vec![cfg_ref], None))
        );

        // A Disk refresh snapshot with updated empty insights clears stale insights while keeping uninstall refs.
        let mut disk_snapshot = GuiState::from_backend(&backend);
        disk_snapshot.section = GuiSection::Disk;
        apply_refresh_snapshot(&mut gui, disk_snapshot, true);
        assert!(gui.hidden_space_insights.is_empty());
        assert!(gui.last_uninstall_refs.is_some());
    }

    #[test]
    fn refresh_snapshot_preserves_smart_care_report_and_result() {
        let backend = broomie_core::MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        let report = broomie_core::SmartCareReport {
            pre_health: None,
            safe_clean_items: Vec::new(),
            safe_reclaimable_bytes: 128 * 1024,
            skipped_non_safe_count: 3,
            optimizations: broomie_core::OptimizationReport {
                recommendations: Vec::new(),
                scanned_rules: 7,
                duration_ms: 4,
            },
            agent_anomalies: 1,
            hygiene_count: 2,
            duration_ms: 9,
        };
        let apply_res = broomie_core::SmartCareApplyResult {
            clean_summary: broomie_core::CleanSummary {
                session_id: "smart-care-test".to_string(),
                mode: DeletionMode::Trash,
                freed_bytes: 128 * 1024,
                succeeded_count: 1,
                skipped_count: 0,
                failed_count: 0,
                outcomes: Vec::new(),
            },
            skipped_non_safe_or_elevated: 2,
            post_health: None,
            dry_run: false,
        };
        gui.apply_event(CoreEvent::SmartCareReady(report));
        gui.apply_event(CoreEvent::SmartCareApplied(apply_res));

        let mut refresh_snapshot = GuiState::from_backend(&backend);
        refresh_snapshot.section = GuiSection::Dashboard;
        apply_refresh_snapshot(&mut gui, refresh_snapshot, true);

        let preserved_report = gui
            .smart_care_report
            .as_ref()
            .expect("smart_care_report preserved");
        assert_eq!(preserved_report.safe_reclaimable_bytes, 128 * 1024);
        assert_eq!(preserved_report.skipped_non_safe_count, 3);
        let preserved_result = gui
            .last_smart_care_result
            .as_ref()
            .expect("last_smart_care_result preserved");
        assert_eq!(preserved_result.clean_summary.freed_bytes, 128 * 1024);
        assert_eq!(preserved_result.skipped_non_safe_or_elevated, 2);
    }

    #[test]
    fn refresh_snapshot_preserves_m2_hardware_network_orphaned_and_outdated() {
        let backend = broomie_core::MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        let hw = HardwareHealthSnapshot {
            battery: None,
            smart_disks: vec![broomie_core::monitor::DiskSmartHealth {
                device: "/dev/nvme0n1".to_string(),
                model: Some("Test NVMe".to_string()),
                wear_percent_used: Some(4),
                temperature_celsius: Some(36.0),
                power_on_hours: Some(100),
                data_units_written_tb: Some(1.5),
                healthy: Some(true),
                detail: "Healthy (4% wear)".to_string(),
            }],
        };
        let net = vec![ProcessSocketSummary {
            pid: 9001,
            process_name: "curl".to_string(),
            tcp_established: 1,
            tcp_listen: 0,
            udp_sockets: 0,
            local_ports: vec![50100],
            remote_endpoints: vec!["1.1.1.1:443".to_string()],
        }];
        let orphans = vec![broomie_core::analyzer::OrphanedAppEntry {
            id: "orphan:test".to_string(),
            app_guess: "GhostApp".to_string(),
            path: PathBuf::from("/tmp/ghost"),
            size_bytes: 1024,
            kind: broomie_core::analyzer::RemnantKind::Config,
            confidence: broomie_core::analyzer::RemnantConfidence::High,
            reason: "No installed match".to_string(),
            selected_by_default: true,
        }];
        let outdated = broomie_core::analyzer::OutdatedReport {
            packages: vec![broomie_core::analyzer::OutdatedPackage {
                manager: "brew".to_string(),
                name: "fd".to_string(),
                current_version: "10.0.0".to_string(),
                latest_version: "10.2.0".to_string(),
                update_command: "brew upgrade fd".to_string(),
            }],
            checked_managers: vec!["brew".to_string()],
            duration_ms: 15,
        };

        gui.apply_event(CoreEvent::HardwareHealthReady(hw));
        gui.apply_event(CoreEvent::ProcessNetworkReady(net));
        gui.apply_event(CoreEvent::OrphanedAppDataReady(orphans));
        gui.apply_event(CoreEvent::OutdatedPackagesReady(outdated));

        let mut unrelated_snapshot = GuiState::from_backend(&backend);
        unrelated_snapshot.section = GuiSection::Optimize;
        apply_refresh_snapshot(&mut gui, unrelated_snapshot, true);

        assert!(gui.hardware_health.is_some());
        assert_eq!(gui.process_network.len(), 1);
        assert_eq!(gui.orphaned_app_data.len(), 1);
        assert!(gui.outdated_report.is_some());
    }

    #[test]
    fn refresh_snapshot_preserves_m3_media_broken_and_sentinel() {
        let backend = broomie_core::MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);

        let keep_path = PathBuf::from("/tmp/media/keep.png");
        let dup_path = PathBuf::from("/tmp/media/dup.jpg");
        let media_report = broomie_core::analyzer::MediaDuplicateReport {
            scanned_images: 4,
            scanned_audio: 0,
            scanned_video: 0,
            cache_hits: 1,
            video_skipped_no_ffmpeg: false,
            groups: vec![broomie_core::analyzer::MediaDuplicateGroup {
                kind: broomie_core::analyzer::MediaKind::Image,
                group_key: "dhash:1234".to_string(),
                max_hamming_distance: 1,
                items: vec![
                    broomie_core::analyzer::MediaItem {
                        path: keep_path.clone(),
                        kind: broomie_core::analyzer::MediaKind::Image,
                        size_bytes: 2_000_000,
                        width: Some(1920),
                        height: Some(1080),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: true,
                        dhash: Some(0x1234),
                        audio_key: None,
                        is_recommended_keep: true,
                    },
                    broomie_core::analyzer::MediaItem {
                        path: dup_path.clone(),
                        kind: broomie_core::analyzer::MediaKind::Image,
                        size_bytes: 500_000,
                        width: Some(1280),
                        height: Some(720),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: false,
                        dhash: Some(0x1235),
                        audio_key: None,
                        is_recommended_keep: false,
                    },
                ],
                wasted_bytes: 500_000,
            }],
            total_wasted_bytes: 500_000,
        };
        let broken_report = broomie_core::analyzer::BrokenFilesReport {
            scanned_files: 10,
            broken_files: vec![broomie_core::analyzer::BrokenFileEntry {
                path: PathBuf::from("/tmp/bad.pdf"),
                format: "pdf".to_string(),
                reason: "missing %%EOF".to_string(),
                size_bytes: 128,
            }],
            bad_extensions: Vec::new(),
        };
        let sentinel_status = broomie_core::monitor::SentinelStatus {
            watch_paths: vec![PathBuf::from("/tmp/Trash")],
            service_installed: true,
            backend: "systemd-user".to_string(),
            unit_path: None,
            detail: "installed".to_string(),
        };
        let sentinel_event = broomie_core::storage::SentinelEventRecord {
            id: Some(1),
            captured_at: chrono::Utc::now(),
            app_name: "TestApp".to_string(),
            trigger_path: "/tmp/Trash/TestApp.desktop".to_string(),
            event_kind: "app_trashed".to_string(),
            remnant_count: 1,
            remnant_bytes: 4096,
            detail_json: "{}".to_string(),
            acknowledged: false,
        };

        gui.apply_event(CoreEvent::MediaDuplicatesReady(media_report));
        assert!(gui.toggle_media_duplicate_selection(&dup_path));
        gui.apply_event(CoreEvent::BrokenFilesReady(broken_report));
        gui.apply_event(CoreEvent::SentinelStatusReady(sentinel_status));
        gui.apply_event(CoreEvent::SentinelEventsReady(vec![sentinel_event]));

        // Unrelated Disk/Dashboard refresh that did not re-run media/broken/sentinel must preserve all.
        let mut disk_snapshot = GuiState::from_backend(&backend);
        disk_snapshot.section = GuiSection::Disk;
        apply_refresh_snapshot(&mut gui, disk_snapshot, true);

        assert!(gui.media_duplicates.is_some());
        assert!(gui.is_media_duplicate_selected(&dup_path));
        assert!(!gui.is_media_duplicate_selected(&keep_path));
        assert!(gui.broken_files.is_some());
        assert!(
            gui.sentinel_status
                .as_ref()
                .is_some_and(|s| s.service_installed)
        );
        assert_eq!(gui.sentinel_events.len(), 1);

        // Fresh JunkRadar snapshot updates sentinel_status and sentinel_events.
        let mut junk_snapshot = GuiState::from_backend(&backend);
        junk_snapshot.section = GuiSection::JunkRadar;
        junk_snapshot.sentinel_status = Some(broomie_core::monitor::SentinelStatus {
            watch_paths: Vec::new(),
            service_installed: false,
            backend: "systemd-user".to_string(),
            unit_path: None,
            detail: "uninstalled".to_string(),
        });
        junk_snapshot.sentinel_events = Vec::new();
        apply_refresh_snapshot(&mut gui, junk_snapshot, true);

        assert!(
            gui.sentinel_status
                .as_ref()
                .is_some_and(|s| !s.service_installed)
        );
        assert!(gui.sentinel_events.is_empty());
        assert!(gui.media_duplicates.is_some());
        assert!(gui.broken_files.is_some());
    }

    #[test]
    fn refresh_snapshot_preserves_auto_start_status() {
        let backend = broomie_core::MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        let enabled_status = broomie_core::AutoStartStatus {
            enabled: true,
            mode: AutoStartMode::Gui,
            backend: AutoStartBackend::LinuxXdgAutostart,
            command: Some("/usr/bin/broomie".to_string()),
            location: "/home/tester/.config/autostart/broomie.desktop".to_string(),
            detail: "Enabled".to_string(),
        };
        gui.apply_event(CoreEvent::AutoStartStatusReady(enabled_status.clone()));
        assert!(gui.config.start_with_system);

        // An unrelated section refresh without auto_start_status must preserve existing state.
        let mut unrelated_snapshot = GuiState::from_backend(&backend);
        unrelated_snapshot.section = GuiSection::Disk;
        apply_refresh_snapshot(&mut gui, unrelated_snapshot, true);
        assert_eq!(gui.auto_start_status.as_ref(), Some(&enabled_status));
        assert!(gui.config.start_with_system);

        // A Dashboard refresh carrying a newer auto_start_status updates both status and config.
        let mut dashboard_snapshot = GuiState::from_backend(&backend);
        dashboard_snapshot.section = GuiSection::Dashboard;
        let disabled_status = broomie_core::AutoStartStatus {
            enabled: false,
            mode: AutoStartMode::Gui,
            backend: AutoStartBackend::LinuxXdgAutostart,
            command: None,
            location: "/home/tester/.config/autostart/broomie.desktop".to_string(),
            detail: "Disabled".to_string(),
        };
        dashboard_snapshot.auto_start_status = Some(disabled_status.clone());
        apply_refresh_snapshot(&mut gui, dashboard_snapshot, true);
        assert_eq!(gui.auto_start_status.as_ref(), Some(&disabled_status));
        assert!(!gui.config.start_with_system);
    }

    #[test]
    fn refresh_snapshot_preserves_runtime_info() {
        let backend = broomie_core::MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        let daemon_mode = BackendMode::Daemon {
            pid: 4242,
            uptime_secs: 15,
            active_jobs: 1,
            persistent: false,
            socket_path: "/tmp/broomie-test.sock".to_string(),
        };
        gui.runtime_info.mode = daemon_mode.clone();

        // A snapshot from a standalone mock backend must not overwrite daemon runtime_info.
        let standalone_snapshot = GuiState::from_backend(&backend);
        assert_eq!(
            standalone_snapshot.runtime_info.mode,
            BackendMode::Standalone
        );
        apply_refresh_snapshot(&mut gui, standalone_snapshot, true);
        assert_eq!(gui.runtime_info.mode, daemon_mode);
    }
}
