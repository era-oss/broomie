use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use broomie_core::cleaners::CleanItem;
use broomie_core::monitor::AgentState;
use broomie_core::platform::{ElevationCredential, ElevationPassword};
use broomie_core::{
    CoreBackend, CoreEvent, DeletionMode, DiagnosticEntry, DiagnosticLevel, format_bug_report,
    global_diagnostics,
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
    GUI_LARGE_FILE_THRESHOLDS_MB, GuiCleanAction, GuiElevationPrompt, GuiLogFilter, GuiSection,
    GuiState, GuiToastLevel, format_activity, format_agent_state, format_bytes, format_os,
    format_rate, format_signed_bytes, now_epoch_ms,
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
    gui.profile = snapshot.profile;
    gui.config = snapshot.config;
    gui.resources = snapshot.resources;
    gui.agents = snapshot.agents;
    gui.junk_report = snapshot.junk_report;
    gui.disk_tree = snapshot.disk_tree;
    gui.large_files = snapshot.large_files;
    let present_large: std::collections::BTreeSet<PathBuf> =
        gui.large_files.iter().map(|e| e.path.clone()).collect();
    gui.selected_large_paths
        .retain(|path| present_large.contains(path));
    if let Some(scan) = snapshot.scan_summary {
        gui.sync_scan_summary(scan);
    }
    if !snapshot.diagnostic_logs.is_empty() {
        gui.merge_diagnostic_logs(snapshot.diagnostic_logs);
    }
    if is_latest {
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
    on_set_log_filter: fn(&mut S, GuiLogFilter),
    on_select_log: fn(&mut S, u64),
    on_clear_logs: fn(&mut S),
    on_dismiss_toast: fn(&mut S, u64),
    on_open_logs_from_toast: fn(&mut S, u64),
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
                            if section == GuiSection::Logs {
                                shadow_state.mark_logs_read();
                            }
                            let refresh_err = match adapter
                                .refresh_section_cancellable(
                                    &mut shadow_state,
                                    section,
                                    req.cancel.clone(),
                                )
                                .await
                            {
                                Ok(()) => {
                                    shadow_state.busy = false;
                                    None
                                }
                                Err(GuiError::Cancelled) => continue,
                                Err(err) => {
                                    shadow_state.busy = false;
                                    let err_msg = err.to_string();
                                    shadow_state.status_message = format!("Error: {err_msg}");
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
                                if let Some(err_msg) = refresh_err {
                                    app_state.gui.apply_event(CoreEvent::Error(err_msg));
                                }
                                has_toasts_flag.store(
                                    !app_state.gui.toasts.is_empty(),
                                    Ordering::Relaxed,
                                );
                            });
                        }
                        GuiWorkerRequest::Clean { items, mode } => {
                            shadow_state.clean_summary = None;
                            let res = adapter
                                .clean_items_cancellable(
                                    &mut shadow_state,
                                    items,
                                    mode,
                                    false,
                                    req.cancel.clone(),
                                )
                                .await;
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
                            shadow_state.clean_summary = None;
                            let res = adapter
                                .clean_items_elevated_cancellable(
                                    &mut shadow_state,
                                    items,
                                    mode,
                                    false,
                                    credential,
                                    req.cancel.clone(),
                                )
                                .await;
                            let live_entries = drain_live_diagnostics(&mut last_diag_id);
                            apply_clean_result_to_ui(
                                res,
                                &shadow_state,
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
    let items = prompt.items.clone();
    let mode = prompt.mode;
    prompt.submitting = true;
    prompt.error = None;
    s.gui.busy = true;
    s.gui.status_message = "Authenticating elevation...".to_string();

    if let Err(msg) = s.coordinator.enqueue(GuiWorkerRequest::CleanElevated {
        items,
        mode,
        credential,
    }) {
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
    let items = prompt.items.clone();
    let mode = prompt.mode;
    prompt.submitting = true;
    prompt.error = None;
    s.gui.busy = true;
    s.gui.status_message = "Waiting for native OS elevation prompt...".to_string();

    if let Err(msg) = s.coordinator.enqueue(GuiWorkerRequest::CleanElevated {
        items,
        mode,
        credential: ElevationCredential::NativePrompt,
    }) {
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
        .children(modal_overlay)
}

fn render_sidebar<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    on_nav: fn(GuiSection, &mut S),
) -> El {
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
        );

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
        GuiSection::Dashboard => render_dashboard(state, t, accent),
        GuiSection::Cleaner => render_cleaner(state, t, accent, handlers),
        GuiSection::DevCaches => render_dev_caches(state, t, accent, handlers),
        GuiSection::Disk => render_disk(state, t, accent, handlers),
        GuiSection::Monitor => render_monitor(state, t),
        GuiSection::Agents => render_agents(state, t),
        GuiSection::JunkRadar => render_junk_radar(state, t),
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

fn render_dashboard(state: &GuiState, t: Theme, accent: Color) -> El {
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
        "Host: {} • OS: {} ({}) • Privilege: {:?} • Default Profile: {:?}",
        state.profile.hostname,
        format_os(&state.profile.os),
        state.profile.arch,
        state.profile.privilege,
        state.config.default_profile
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

    col()
        .gap(12.0)
        .child(metrics_row_1)
        .child(metrics_row_2)
        .child(platform_card)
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
            "Last Clean ({:?}): {} freed ({} ok, {} skipped, {} failed)",
            clean.mode,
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
                "{:?} • [{}] • {}{}",
                item.category,
                format_activity(item.activity.as_ref()),
                format_bytes(item.size_bytes),
                elev
            ),
            _ => format!(
                "{:?} • {:?} • {}{}",
                item.category,
                item.risk,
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
            text(format!(
                "{} item(s) selected ({} require admin privileges) • Mode: {:?}",
                prompt.items.len(),
                prompt.elevated_items.len(),
                prompt.mode
            ))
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

    col()
        .gap(12.0)
        .child(top_row)
        .child(temps_card)
        .child(disks_col)
        .child(procs_col)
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

fn render_junk_radar(state: &GuiState, t: Theme) -> El {
    let Some(report) = &state.junk_report else {
        return col().gap(10.0).child(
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
        .child(summary)
        .child(writers_col)
        .child(dirs_col)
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
            "Last Clean ({:?}): {} freed ({} ok, {} skipped, {} failed)",
            clean.mode,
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

    if state.disk_tree.is_none() && state.large_files.is_empty() {
        return container.child(
            text("No disk scan results yet.")
                .key("disk-empty")
                .font(type_::BODY)
                .color(t.text_secondary),
        );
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

    container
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

    #[test]
    fn refresh_snapshot_preserves_open_elevation_prompt_and_error() {
        let backend = broomie_core::MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        let snapshot = GuiState::from_backend(&backend);

        gui.elevation_prompt = Some(GuiElevationPrompt {
            items: Vec::new(),
            elevated_items: Vec::new(),
            mode: DeletionMode::Trash,
            password_supported: true,
            error: Some("Sorry, try again.".to_string()),
            attempts: 1,
            submitting: true,
        });
        gui.busy = true;
        gui.status_message = "Authenticating elevation...".to_string();

        // Stale refresh (is_latest == false) must not wipe prompt, error, busy, or status_message.
        apply_refresh_snapshot(&mut gui, snapshot, false);
        let prompt = gui.elevation_prompt.as_ref().expect("prompt preserved");
        assert_eq!(prompt.error.as_deref(), Some("Sorry, try again."));
        assert_eq!(prompt.attempts, 1);
        assert!(prompt.submitting);
        assert!(gui.busy);
        assert_eq!(gui.status_message, "Authenticating elevation...");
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
}
