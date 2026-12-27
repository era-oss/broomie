use std::path::PathBuf;
use std::time::{Duration, Instant};

use broomie_core::platform::{ElevationCredential, ElevationPassword, OsKind};
use broomie_core::{
    BackendMode, CoreBackend, CoreCommand, DEFAULT_UPDATE_REPO, DaemonEndpoint, DeletionMode,
    DiagnosticEntry, ElevationPreference, UpdateMethod, UpdatePackage, UpdateProgress, UpdateStage,
    clear_persisted_logs, diagnostic_reports_dir, format_bug_report_with_env, format_bundle_report,
    load_logs_cleared_after, prepare_daemon_for_self_update, read_recent_log_file_after,
    redact_diagnostic_text, resolve_daemon_endpoint, save_diagnostic_report_to_dir,
};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};
use rune::Tx;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::app::tasks::{
    SpawnOutcome, TaskSlot, build_section_commands, drain_batched_events, on_slot_cancelled,
};
use crate::app::tray_poll::{
    RuneAppState, WAKE_COMPLETED_NOTICE, WAKE_JOBS_DRAWER, handle_pick_export_report_path,
    handle_pick_file, handle_pick_folder, handle_pick_save_disk_image,
    is_daemon_ipc_disconnect_error, schedule_toast_prune,
};
use crate::state::{
    ElevationTarget, GuiAction, GuiConfirmAction, GuiConfirmModal, GuiElevationPrompt, GuiSection,
    GuiState, GuiToastLevel, PermissionId, PermissionStatus, SystemPermissionProbe,
    baseline_for_profile_with_touchid, build_apply_update_confirm_modal_with_asset,
    grant_all_missing_permissions_with, grant_single_permission_with,
    inspect_system_permissions_with_lang, next_autostart_toggle_target,
};
use crate::theme::theme_color_scheme;

use super::*;

pub(in crate::app) fn resolve_safe_update_release_url(gui: &GuiState) -> String {
    let url = gui
        .update_available_modal
        .as_ref()
        .or(gui.update_check.as_ref())
        .map(|u| u.release_url.trim())
        .filter(|u| !u.is_empty())
        .unwrap_or("https://github.com/era-oss/broomie/releases");
    if url.starts_with("https://") && !url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        url.to_string()
    } else {
        "https://github.com/era-oss/broomie/releases".to_string()
    }
}

pub(in crate::app) fn spawn_open_external_url(url: String) {
    if !url.starts_with("https://") || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return;
    }
    if let Err(err) = std::thread::Builder::new()
        .name("broomie-open-url".to_string())
        .spawn(move || {
            #[cfg(target_os = "macos")]
            let res = std::process::Command::new("open").arg(&url).status();
            #[cfg(target_os = "linux")]
            let res = std::process::Command::new("xdg-open").arg(&url).status();
            #[cfg(target_os = "windows")]
            let res = std::process::Command::new("rundll32.exe")
                .args(["url.dll,FileProtocolHandler", url.as_str()])
                .status();
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            let res: std::io::Result<std::process::ExitStatus> = Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unsupported OS",
            ));
            if let Err(err) = res {
                tracing::debug!(%err, "failed to launch external browser for URL");
            }
        })
    {
        tracing::debug!(%err, "failed to spawn broomie-open-url thread");
    }
}

#[cfg(target_os = "macos")]
pub(in crate::app) fn spawn_open_macos_system_settings(pane_uri: &str) {
    if !pane_uri.starts_with("x-apple.systempreferences:")
        || pane_uri
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return;
    }
    let target = pane_uri.to_string();
    if let Err(err) = std::thread::Builder::new()
        .name("broomie-open-macos-settings".to_string())
        .spawn(move || {
            if let Err(err) = std::process::Command::new("open").arg(&target).status() {
                tracing::debug!(%err, "failed to launch macOS System Settings pane");
            }
        })
    {
        tracing::debug!(%err, "failed to spawn broomie-open-macos-settings thread");
    }
}

pub(in crate::app) fn spawn_reveal_in_file_manager(path: PathBuf) {
    if let Err(err) = std::thread::Builder::new()
        .name("broomie-reveal".to_string())
        .spawn(move || {
            #[cfg(target_os = "macos")]
            {
                let mut cmd = std::process::Command::new("open");
                if path.is_dir() {
                    cmd.arg(&path);
                } else {
                    cmd.arg("-R").arg(&path);
                }
                if let Err(err) = cmd.status() {
                    tracing::debug!(%err, "failed to launch Finder reveal");
                }
            }
            #[cfg(target_os = "linux")]
            {
                let target = if path.is_dir() {
                    path.as_path()
                } else {
                    path.parent().unwrap_or(path.as_path())
                };
                if let Err(err) = std::process::Command::new("xdg-open").arg(target).status() {
                    tracing::debug!(%err, "failed to launch xdg-open");
                }
            }
            #[cfg(target_os = "windows")]
            {
                let mut cmd = std::process::Command::new("explorer");
                if path.is_dir() {
                    cmd.arg(&path);
                } else {
                    cmd.arg("/select,").arg(&path);
                }
                if let Err(err) = cmd.status() {
                    tracing::debug!(%err, "failed to launch explorer");
                }
            }
        })
    {
        tracing::debug!(%err, "failed to spawn broomie-reveal thread");
    }
}

pub(in crate::app) fn submit_daemon_job_helper(
    s: &mut RuneAppState,
    label: String,
    cmd: CoreCommand,
) {
    if let Some(key) = broomie_core::scan_dedup_key(&cmd) {
        let running_locally = s.tasks.has_active_dedup_key(key);
        let running_in_daemon = s.gui.background_jobs.iter().any(|j| {
            j.state == broomie_core::BackgroundJobState::Running
                && j.dedup_key.as_deref() == Some(key)
        });
        if running_locally || running_in_daemon {
            let lang = s.gui.active_lang();
            s.gui.status_message = tr_fmt(lang, "tasks.already_running", &[("label", &label)]);
            return;
        }
    }
    let Some(ctrl) = s.backend.daemon_control() else {
        let lang = s.gui.active_lang();
        s.gui.push_toast(
            GuiToastLevel::Warn,
            tr(lang, "jobs.title"),
            tr(lang, "jobs.daemon_offline"),
            None,
        );
        return;
    };
    let (cmd_module, cmd_feature) = cmd.feature_context();
    let submitted_at = chrono::Utc::now();
    let submitted_label = label.clone();
    let handle = s.app_handle.clone();
    s.rt_handle.spawn(async move {
        match ctrl.submit_background_job(label, cmd).await {
            Ok(info) => {
                let jobs = ctrl.list_background_jobs().await.unwrap_or_default();
                handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                    let lang = app.gui.active_lang();
                    let already_known = app.gui.background_jobs.iter().any(|j| {
                        j.job_id == info.job_id
                            && j.state == broomie_core::BackgroundJobState::Running
                    });
                    let looks_preexisting = info.event_count > 0
                        || info.label != submitted_label
                        || (submitted_at - info.started_at) > chrono::TimeDelta::milliseconds(250);
                    app.gui.background_jobs = jobs;
                    if already_known || looks_preexisting {
                        app.gui.status_message =
                            tr_fmt(lang, "tasks.already_running", &[("label", &info.label)]);
                    } else {
                        app.gui.jobs_drawer_open = true;
                        app.gui.push_toast(
                            GuiToastLevel::Info,
                            tr(lang, "jobs.title"),
                            tr_fmt(lang, "toast.jobs.submitted", &[("label", &info.label)]),
                            None,
                        );
                    }
                    app.sync_tray_menu();
                    if app.window_visible
                        && (app.gui.jobs_drawer_open
                            || app.gui.active_jobs_and_tasks_count() > 0
                            || app.gui.update_applying)
                    {
                        app.tasks.last_jobs_poll = Instant::now();
                        tx.wake_after_key(WAKE_JOBS_DRAWER, Duration::from_secs(1));
                    }
                    schedule_toast_prune(&app.gui, tx);
                });
            }
            Err(err) => {
                let is_disconnect = is_daemon_ipc_disconnect_error(&err);
                let msg = err.to_string();
                handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                    if is_disconnect
                        && !matches!(
                            app.backend.runtime_info().mode,
                            broomie_core::BackendMode::Daemon { .. }
                        )
                    {
                        app.fallback_to_standalone(
                            Some(format!(
                                "Disconnected from daemon ({msg}); switched to standalone mode."
                            )),
                            GuiToastLevel::Warn,
                            tx,
                        );
                    } else {
                        app.gui.runtime_info = app.backend.runtime_info();
                        app.gui.record_command_error(
                            cmd_module,
                            cmd_feature,
                            TaskSlot::DaemonJobs,
                            msg,
                        );
                    }
                    schedule_toast_prune(&app.gui, tx);
                });
            }
        }
    });
}

pub(in crate::app) fn open_gui_elevation_prompt(
    s: &mut RuneAppState,
    mut prompt: GuiElevationPrompt,
    error_note: Option<String>,
) {
    s.gui.clear_pending_passwordless_fallback();
    s.gui.widgets.clear_password();
    if let Some(err) = error_note {
        prompt.error = Some(err);
    }
    s.gui.elevation_prompt = Some(prompt);
    s.gui.status_message = tr(
        s.gui.active_lang(),
        "gui_m.dispatch.admin_elevation_required",
    )
    .to_string();
}

pub(crate) fn apply_elevation_probe_result(s: &mut RuneAppState, probe_gen: u64, active: bool) {
    if s.gui.elevation_probe_gen == probe_gen {
        s.gui.passwordless_elevation_active = active;
    }
}

pub(crate) fn apply_elevation_confirm_resolution(
    s: &mut RuneAppState,
    probe_gen: u64,
    active: bool,
    prompt: GuiElevationPrompt,
) {
    apply_elevation_probe_result(s, probe_gen, active);
    let active_pref = s.gui.active_elevation_preference();
    if active && active_pref.allows_passwordless_sudo() {
        let target = prompt.target.clone();
        let credential = ElevationCredential::Password(ElevationPassword::new(String::new()));
        execute_elevation_target(
            s,
            target,
            credential,
            ElevationLaunchMode::PasswordlessFallback(prompt),
        );
    } else if active_pref != ElevationPreference::NativePrompt
        && prompt.password_supported
        && let Some(cached) = s.gui.cached_session_elevation_password()
    {
        let target = prompt.target.clone();
        execute_elevation_target(
            s,
            target,
            ElevationCredential::Password(cached),
            ElevationLaunchMode::CachedFallback(prompt),
        );
    } else if !prompt.password_supported
        && active_pref == ElevationPreference::Auto
        && !prompt.native_prompt_requires_tty(&s.gui.profile)
    {
        execute_elevation_target(
            s,
            prompt.target,
            ElevationCredential::NativePrompt,
            ElevationLaunchMode::DirectNative,
        );
    } else {
        open_gui_elevation_prompt(s, prompt, None);
    }
}

pub(crate) fn spawn_elevation_status_probe(s: &mut RuneAppState) {
    if !s.gui.profile.supports_password_elevation()
        || !s
            .gui
            .active_elevation_preference()
            .allows_passwordless_sudo()
    {
        s.gui.passwordless_elevation_active = false;
        return;
    }
    s.gui.elevation_probe_gen = s.gui.elevation_probe_gen.wrapping_add(1);
    let probe_gen = s.gui.elevation_probe_gen;
    let backend = s.backend.clone();
    let handle = s.app_handle.clone();
    s.rt_handle.spawn(async move {
        let active = tokio::task::spawn_blocking(move || backend.has_passwordless_elevation())
            .await
            .unwrap_or(false);
        handle.update(move |app: &mut RuneAppState, _tx: &mut Tx| {
            apply_elevation_probe_result(app, probe_gen, active);
        });
    });
}

pub(in crate::app) enum ElevationLaunchMode {
    PasswordlessFallback(GuiElevationPrompt),
    CachedFallback(GuiElevationPrompt),
    PasswordPrompt(ElevationPassword),
    NativeFromModal,
    DirectNative,
}

pub(in crate::app) fn execute_elevation_target(
    s: &mut RuneAppState,
    target: ElevationTarget,
    credential: ElevationCredential,
    launch_mode: ElevationLaunchMode,
) {
    // Cancel any previous Mutation task BEFORE recording new pending elevation auth/fallback state
    // so `on_slot_cancelled(TaskSlot::Mutation)` cannot clear the newly installed attempt state.
    if s.tasks.cancel_slot(TaskSlot::Mutation) {
        on_slot_cancelled(&mut s.gui, TaskSlot::Mutation);
    }
    match launch_mode {
        ElevationLaunchMode::PasswordlessFallback(prompt) => {
            s.gui.clear_pending_elevation_auth();
            s.gui.pending_passwordless_fallback = Some(prompt);
        }
        ElevationLaunchMode::CachedFallback(prompt) => {
            s.gui.clear_pending_passwordless_fallback();
            s.gui.clear_pending_elevation_password_only();
            s.gui.widgets.clear_password();
            s.gui.pending_cached_elevation_fallback = Some(prompt);
        }
        ElevationLaunchMode::PasswordPrompt(pwd) => {
            s.gui.clear_pending_passwordless_fallback();
            s.gui.pending_cached_elevation_fallback = None;
            if !pwd.is_empty() {
                s.gui.pending_elevation_password = Some(pwd);
            } else {
                s.gui.clear_pending_elevation_password_only();
            }
            if let Some(prompt) = &mut s.gui.elevation_prompt {
                prompt.error = None;
                prompt.submitting = true;
            }
        }
        ElevationLaunchMode::NativeFromModal => {
            s.gui.clear_pending_passwordless_fallback();
            s.gui.clear_pending_elevation_auth();
            s.gui.widgets.clear_password();
            if let Some(prompt) = &mut s.gui.elevation_prompt {
                prompt.error = None;
                prompt.submitting = true;
            }
        }
        ElevationLaunchMode::DirectNative => {
            s.gui.clear_pending_passwordless_fallback();
            s.gui.clear_pending_elevation_auth();
        }
    }
    let cmd = match target {
        ElevationTarget::CleanBatch {
            items,
            mode,
            allow_permanent_for_elevated,
            ..
        } => {
            if mode != DeletionMode::DryRun {
                s.gui.last_health_score_before_clean = s.gui.health_score().map(|h| h.score);
            }
            let section = s.gui.section;
            s.gui.record_pending_dev_clean_batch(section, None, &items);
            CoreCommand::CleanItemsElevated {
                items,
                mode,
                allow_active: false,
                credential,
                allow_permanent_for_elevated,
            }
        }
        ElevationTarget::UninstallApp {
            app_identifier,
            remnants_only,
            mode,
            keep_data,
            selected_remnant_paths,
            allow_permanent_for_elevated,
        } => {
            if mode != DeletionMode::DryRun {
                s.gui.last_health_score_before_clean = s.gui.health_score().map(|h| h.score);
            }
            if matches!(mode, DeletionMode::Permanent | DeletionMode::Shred) {
                s.gui.deletion_mode = DeletionMode::Trash;
            }
            CoreCommand::UninstallApp {
                app_identifier,
                remnants_only,
                mode,
                keep_data,
                selected_remnant_paths,
                credential,
                allow_permanent_for_elevated,
            }
        }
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
    let lang = s.gui.active_lang();
    s.gui.status_message = match &cmd {
        CoreCommand::CleanItemsElevated { .. } => {
            tr(lang, "gui.cleaner.cleaning_in_progress").to_string()
        }
        CoreCommand::UninstallApp {
            app_identifier,
            selected_remnant_paths,
            ..
        } => tr_plural_fmt(
            lang,
            "gui_p.confirm_uninstall_status",
            selected_remnant_paths.as_ref().map_or(0, Vec::len),
            &[("app", app_identifier)],
        ),
        CoreCommand::ApplyOptimization { recommendation, .. } => tr_fmt(
            lang,
            "gui_m.dispatch.applying_opt",
            &[("title", &recommendation.title)],
        ),
        CoreCommand::SetTouchId { enabled, .. } => tr(
            lang,
            if *enabled {
                "gui_m.dispatch.touchid_enabling"
            } else {
                "gui_m.dispatch.touchid_disabling"
            },
        )
        .to_string(),
        CoreCommand::SlimUniversalApps { paths, .. } => {
            tr_plural_fmt(lang, "gui_p.slimming_apps", paths.len(), &[])
        }
        _ => String::new(),
    };
    s.spawn_command(TaskSlot::Mutation, cmd);
}

pub(in crate::app) fn dispatch_or_resolve_elevated_prompt(
    s: &mut RuneAppState,
    prompt: GuiElevationPrompt,
) {
    let pref = s.gui.active_elevation_preference();
    let lang = s.gui.active_lang();
    if pref == ElevationPreference::NativePrompt {
        if prompt.native_prompt_requires_tty(&s.gui.profile) {
            let note = tr(lang, "elevation.fallback.tty_required").to_string();
            open_gui_elevation_prompt(s, prompt, Some(note));
        } else {
            execute_elevation_target(
                s,
                prompt.target,
                ElevationCredential::NativePrompt,
                ElevationLaunchMode::DirectNative,
            );
        }
        return;
    }

    if pref.allows_passwordless_sudo() && s.gui.profile.supports_password_elevation() {
        s.gui.elevation_probe_gen = s.gui.elevation_probe_gen.wrapping_add(1);
        let probe_gen = s.gui.elevation_probe_gen;
        let backend = s.backend.clone();
        let handle = s.app_handle.clone();
        s.rt_handle.spawn(async move {
            let active = tokio::task::spawn_blocking(move || backend.has_passwordless_elevation())
                .await
                .unwrap_or(false);
            handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                apply_elevation_confirm_resolution(app, probe_gen, active, prompt);
                app.sync_task_state();
                app.sync_tray_menu();
                schedule_toast_prune(&app.gui, tx);
            });
        });
        return;
    }

    apply_elevation_confirm_resolution(s, s.gui.elevation_probe_gen, false, prompt);
}

pub(in crate::app) fn submit_password_elevation(s: &mut RuneAppState) {
    let target = {
        let Some(prompt) = &s.gui.elevation_prompt else {
            return;
        };
        if prompt.submitting || !prompt.password_supported {
            return;
        }
        prompt.target.clone()
    };
    if s.gui.widgets.password_edit.text.is_empty() {
        if let Some(p) = &mut s.gui.elevation_prompt {
            p.error = Some("Enter your administrator password".to_string());
        }
        return;
    }
    let password = std::mem::take(&mut s.gui.widgets.password_edit.text);
    s.gui.widgets.clear_password();
    let pwd = ElevationPassword::new(password);
    let credential = ElevationCredential::Password(pwd.clone());
    execute_elevation_target(
        s,
        target,
        credential,
        ElevationLaunchMode::PasswordPrompt(pwd),
    );
}

pub(in crate::app) fn submit_native_elevation(s: &mut RuneAppState) {
    let target = {
        let Some(prompt) = &s.gui.elevation_prompt else {
            return;
        };
        if prompt.submitting {
            return;
        }
        prompt.target.clone()
    };
    execute_elevation_target(
        s,
        target,
        ElevationCredential::NativePrompt,
        ElevationLaunchMode::NativeFromModal,
    );
}

pub(in crate::app) enum PermissionsTaskOp {
    GrantOne(PermissionId),
    GrantAll,
}

/// Builds an explicit GUI check that bypasses the release metadata cache.
pub(in crate::app) fn build_manual_update_check_cmd() -> CoreCommand {
    CoreCommand::CheckUpdate {
        repo: DEFAULT_UPDATE_REPO.to_string(),
        target_package: UpdatePackage::Gui,
        force: true,
        current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
    }
}

pub(in crate::app) fn prepare_manual_update_check(
    gui: &mut GuiState,
    prompt_after: bool,
    force_after: bool,
) {
    gui.update_force_after_check = force_after;
    gui.update_prompt_after_check = prompt_after;
    gui.update_checking = true;
    gui.status_message = tr(gui.active_lang(), "update.checking").to_string();
}

fn should_check_or_open_update_prompt(gui: &mut GuiState, force: bool) -> bool {
    if open_update_confirm_if_available(gui, force) || gui.update_applying || gui.update_checking {
        return false;
    }
    if gui.update_method == UpdateMethod::ExternalPackageManager {
        if gui
            .update_check
            .as_ref()
            .is_some_and(|u| u.update_available)
        {
            return false;
        }
        gui.section = GuiSection::Update;
    }
    true
}

fn prepare_update_check_before_apply(gui: &mut GuiState, force: bool) {
    let self_managed = gui.update_method != UpdateMethod::ExternalPackageManager;
    prepare_manual_update_check(gui, self_managed && !force, self_managed && force);
}

/// Opens the self-update confirmation dialog when a newer release is already known.
pub(crate) fn open_update_confirm_if_available(gui: &mut GuiState, force: bool) -> bool {
    if gui.update_applying {
        return false;
    }
    let Some(upd) = gui
        .update_check
        .as_ref()
        .filter(|u| u.update_available)
        .cloned()
    else {
        return false;
    };
    if gui.update_method == UpdateMethod::ExternalPackageManager {
        gui.update_available_modal = Some(upd);
        gui.update_modal_pending = false;
        return false;
    }
    gui.remind_later_update_popup();
    let bg_items = gui.active_background_work_for_update();
    let (planned_asset, _, _) = gui.planned_update_asset_display(&upd);
    gui.confirm_modal = Some(build_apply_update_confirm_modal_with_asset(
        gui.active_lang(),
        &upd,
        gui.update_method,
        planned_asset.as_deref(),
        &bg_items,
        force,
    ));
    true
}

pub(in crate::app) fn start_headless_normal_self_update_from_popup(gui: &mut GuiState) {
    if gui.update_applying
        || !gui
            .update_check
            .as_ref()
            .is_some_and(|u| u.update_available)
    {
        return;
    }
    if gui.update_method == UpdateMethod::ExternalPackageManager {
        gui.update_modal_pending = false;
        return;
    }
    gui.update_available_modal = None;
    gui.update_modal_pending = false;
    let lang = gui.active_lang();
    gui.update_applying = true;
    gui.update_progress = Some(UpdateProgress::stage(
        UpdateStage::Checking,
        tr(lang, "update.stage.checking"),
    ));
    gui.status_message = tr(lang, "update.applying").to_string();
}

pub(in crate::app) fn start_local_normal_self_update(s: &mut RuneAppState) {
    let lang = s.gui.active_lang();
    s.gui.busy = true;
    // Self-update always runs in this GUI process (never a detached daemon) so the
    // install target is the running Broomie executable / `.app` bundle and the
    // relaunch helper can wait on this PID.
    s.spawn_local_command(
        TaskSlot::Update,
        CoreCommand::ApplyUpdate {
            repo: DEFAULT_UPDATE_REPO.to_string(),
            target_package: UpdatePackage::Gui,
            force: false,
        },
    );
    s.gui.update_applying = true;
    s.gui.update_progress = Some(UpdateProgress::stage(
        UpdateStage::Checking,
        tr(lang, "update.stage.checking"),
    ));
    s.gui.status_message = tr(lang, "update.applying").to_string();
}

/// Returns `true` when an async force-update daemon shutdown callback still matches the
/// active force-update request and the user has not cancelled the update.
pub(crate) fn should_proceed_after_force_update_prep(
    current_prep_gen: u64,
    expected_prep_gen: u64,
    update_applying: bool,
) -> bool {
    current_prep_gen == expected_prep_gen && update_applying
}

pub(in crate::app) fn resolve_force_update_daemon_endpoint(
    backend: &dyn CoreBackend,
) -> Option<DaemonEndpoint> {
    let paths = backend.paths();
    if let BackendMode::Daemon { socket_path, .. } = backend.runtime_info().mode
        && !socket_path.is_empty()
    {
        let sock = PathBuf::from(socket_path);
        #[cfg(unix)]
        let lock_path = sock.with_extension("lock");
        #[cfg(not(unix))]
        let lock_path = paths.state_dir.join("daemon.lock");
        return Some(DaemonEndpoint {
            socket_path: sock,
            lock_path,
        });
    }
    resolve_daemon_endpoint(&paths).ok()
}

/// Cancels active non-update background tasks, force-stops any running daemon, and starts
/// `ApplyUpdate { force: true }` cleanly on the local GUI process.
pub(in crate::app) fn execute_force_self_update(s: &mut RuneAppState) {
    let lang = s.gui.active_lang();
    let cancelled_slots = s.tasks.cancel_all();
    for slot in cancelled_slots {
        on_slot_cancelled(&mut s.gui, slot);
    }
    s.sync_task_state();
    s.gui.running_tasks.retain(|t| t.slot == TaskSlot::Update);
    s.gui.hidden_insight_running = None;
    s.gui.disk_drill_scanning_path = None;
    s.gui.busy = true;
    s.gui.update_applying = true;
    s.gui.update_progress = Some(UpdateProgress::stage(
        UpdateStage::Checking,
        tr(lang, "update.stage.checking"),
    ));
    s.gui.status_message = tr(lang, "update.force_applying").to_string();

    if s.backend.daemon_control().is_some() {
        s.force_update_prep_gen = s.force_update_prep_gen.wrapping_add(1);
        let prep_gen = s.force_update_prep_gen;
        s.force_update_detaching_gen = Some(prep_gen);
        let endpoint = resolve_force_update_daemon_endpoint(s.backend.as_ref());
        let handle = s.app_handle.clone();
        s.rt_handle.spawn(async move {
            if let Some(ep) = endpoint {
                let sys = broomie_core::platform::SysProcessBackend::new();
                if let Err(err) =
                    prepare_daemon_for_self_update(&ep, true, Some(&sys), Some(&sys)).await
                {
                    tracing::debug!(%err, "force update daemon preparation returned error");
                }
            }
            handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                let cancelled = !should_proceed_after_force_update_prep(
                    app.force_update_prep_gen,
                    prep_gen,
                    app.gui.update_applying,
                );
                app.fallback_to_standalone(None, GuiToastLevel::Info, tx);
                if app.force_update_detaching_gen == Some(prep_gen) {
                    app.force_update_detaching_gen = None;
                }
                if cancelled {
                    return;
                }
                let lang = app.gui.active_lang();
                app.gui.busy = true;
                app.gui.update_applying = true;
                app.gui.update_progress = Some(UpdateProgress::stage(
                    UpdateStage::Checking,
                    tr(lang, "update.stage.checking"),
                ));
                app.gui.status_message = tr(lang, "update.force_applying").to_string();
                app.spawn_local_command(
                    TaskSlot::Update,
                    CoreCommand::ApplyUpdate {
                        repo: DEFAULT_UPDATE_REPO.to_string(),
                        target_package: UpdatePackage::Gui,
                        force: true,
                    },
                );
            });
        });
    } else {
        s.spawn_local_command(
            TaskSlot::Update,
            CoreCommand::ApplyUpdate {
                repo: DEFAULT_UPDATE_REPO.to_string(),
                target_package: UpdatePackage::Gui,
                force: true,
            },
        );
    }
}

/// Builds the [`StageUpdateRequest`] for pure-Rust self-update trampoline handoff and spawns
/// the trampoline binary from `state_dir/update_handoff.json`.
pub(crate) fn write_and_spawn_update_trampoline(
    paths: &broomie_core::platform::StandardPaths,
    applied: &broomie_core::UpdateApplyResult,
) -> Result<(), broomie_core::BroomieError> {
    use broomie_core::update_handoff::{
        StageUpdateRequest, handoff_manifest_path, spawn_staged_update_trampoline,
        stage_and_verify_update,
    };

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
    let macos_app_bundle = (applied.method == UpdateMethod::MacAppBundle)
        .then(|| applied.relaunch_path.clone())
        .flatten();

    let req = StageUpdateRequest {
        state_dir: paths.state_dir.clone(),
        previous_version: applied.previous_version.clone(),
        target_version: applied.new_version.clone(),
        sha256_verified: applied.sha256_verified.clone(),
        method: applied.method,
        staged_binary: trampoline_bin.clone(),
        target_binary: applied.binary_path.clone(),
        relaunch_target,
        relaunch_args: vec!["--post-update-handoff".to_string()],
        sibling_cli_staged: None,
        sibling_cli_target: None,
        pending_msi: applied.pending_installer.clone(),
        helper_binary_staged: None,
        helper_binary_target: None,
        macos_app_bundle,
        macos_launchctl_label: None,
        run_smoke_probe: false,
        already_swapped: true,
    };
    let _manifest = stage_and_verify_update(&req)?;
    let manifest_path = handoff_manifest_path(&paths.state_dir);
    spawn_staged_update_trampoline(&manifest_path, &trampoline_bin)
}

fn spawn_update_exit_watchdog() {
    drop(
        std::thread::Builder::new()
            .name("broomie-update-exit-watchdog".to_string())
            .spawn(|| {
                std::thread::sleep(Duration::from_millis(1500));
                std::process::exit(0);
            }),
    );
}

/// Executes deterministic update relaunch choreography:
/// 1. Marks `quitting_for_update = true` (bypassing hide-to-tray in `on_close_request`), closes
///    modals/tray overlays, and drops the system tray handle.
/// 2. Stops any active daemon cleanly BEFORE writing `update_handoff.json` and spawning the
///    detached pure-Rust trampoline (`--apply-staged-update --manifest <PATH>`).
/// 3. Requests `tx.quit()` alongside a 1.5s failsafe exit watchdog so the trampoline can hand off
///    single-instance ownership immediately.
pub(in crate::app) fn restart_after_update(s: &mut RuneAppState, tx: &mut Tx) {
    let lang = s.gui.active_lang();
    let Some(applied) = s.gui.last_update_apply.clone() else {
        s.gui.push_toast(
            GuiToastLevel::Warn,
            tr(lang, "nav.section.update"),
            tr(lang, "update.restart_unavailable"),
            None,
        );
        schedule_toast_prune(&s.gui, tx);
        return;
    };
    let has_target = !applied.binary_path.as_os_str().is_empty()
        || applied.relaunch_path.is_some()
        || applied.pending_installer.is_some();
    if !has_target {
        s.gui.push_toast(
            GuiToastLevel::Warn,
            tr(lang, "nav.section.update"),
            tr(lang, "update.restart_unavailable"),
            None,
        );
        schedule_toast_prune(&s.gui, tx);
        return;
    }

    let cancelled_slots = s.tasks.cancel_all();
    for slot in cancelled_slots {
        on_slot_cancelled(&mut s.gui, slot);
    }
    s.sync_task_state();
    s.quitting_for_update = true;
    s.gui.confirm_modal = None;
    s.gui.update_available_modal = None;
    s.gui.update_modal_pending = false;
    s.gui.running_apps_modal = None;
    s.gui.shortcuts_modal_open = false;
    s.gui.onboarding_open = false;
    s.gui.tray_popover_open = false;
    s.tray_overlays.close_all(&mut s.gui);
    s.tray = None;
    s.last_tray_fingerprint = None;
    s.gui.clear_session_elevation_password();
    s.gui.widgets.clear_password();
    s.gui.status_message = tr(lang, "update.restarting").to_string();

    let paths = s.backend.paths();
    let ctrl = s.backend.daemon_control();
    let detached_ep = if ctrl.is_none() {
        resolve_daemon_endpoint(&paths).ok()
    } else {
        None
    };

    if ctrl.is_some() || detached_ep.is_some() {
        let handle = s.app_handle.clone();
        s.rt_handle.spawn(async move {
            if let Some(ctrl) = ctrl {
                match tokio::time::timeout(
                    Duration::from_secs(3),
                    ctrl.request_shutdown(true, true),
                )
                .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        tracing::debug!(%err, "daemon shutdown before trampoline failed")
                    }
                    Err(_) => tracing::debug!("daemon shutdown before trampoline timed out"),
                }
            } else if let Some(ep) = detached_ep {
                let sys = broomie_core::platform::SysProcessBackend::new();
                match tokio::time::timeout(
                    Duration::from_secs(3),
                    broomie_core::force_stop_running_daemon(&ep, Some(&sys), Some(&sys)),
                )
                .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        tracing::debug!(%err, "detached daemon stop before trampoline failed")
                    }
                    Err(_) => tracing::debug!("detached daemon stop before trampoline timed out"),
                }
            }

            let spawn_res = tokio::task::spawn_blocking(move || {
                write_and_spawn_update_trampoline(&paths, &applied)
            })
            .await
            .map_err(|err| broomie_core::BroomieError::Other(err.to_string()))
            .and_then(|inner| inner);

            handle.update(move |app: &mut RuneAppState, tx: &mut Tx| match spawn_res {
                Ok(()) => {
                    app.quitting_for_update = true;
                    spawn_update_exit_watchdog();
                    tx.quit();
                }
                Err(err) => {
                    app.quitting_for_update = false;
                    let lang = app.gui.active_lang();
                    app.gui.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "nav.section.update"),
                        format!("{}: {err}", tr(lang, "update.restart_failed")),
                        None,
                    );
                    schedule_toast_prune(&app.gui, tx);
                }
            });
        });
    } else if let Err(err) = write_and_spawn_update_trampoline(&paths, &applied) {
        s.quitting_for_update = false;
        s.gui.push_toast(
            GuiToastLevel::Error,
            tr(lang, "nav.section.update"),
            format!("{}: {err}", tr(lang, "update.restart_failed")),
            None,
        );
        schedule_toast_prune(&s.gui, tx);
    } else {
        spawn_update_exit_watchdog();
        tx.quit();
    }
}

pub(in crate::app) fn spawn_stabilize_macos_signing(s: &mut RuneAppState) {
    if s.gui.permissions_busy || !matches!(s.gui.profile.os, OsKind::MacOs { .. }) {
        return;
    }
    let lang = s.gui.active_lang();
    let target = match &s.gui.update_install_target {
        broomie_core::UpdateInstallTarget::MacAppBundle { bundle, .. } => bundle.clone(),
        _ => match std::env::current_exe() {
            Ok(p) => p,
            Err(err) => {
                s.gui.status_message = err.to_string();
                return;
            }
        },
    };
    s.gui.permissions_busy = true;
    s.gui.status_message = tr(lang, "permissions.signing_stabilizing").to_string();
    let profile = s.gui.profile.clone();
    let paths = s.backend.paths();
    let backend = s.backend.clone();
    let prev_probed = s.gui.permissions_snapshot.folders_probed;
    let handle = s.app_handle.clone();
    s.rt_handle.spawn(async move {
        let res = tokio::task::spawn_blocking(move || {
            let report = broomie_core::stabilize_installed_target(&target, false, false)?;
            let has_passwordless = backend.has_passwordless_elevation();
            let snap = inspect_system_permissions_with_lang(
                &SystemPermissionProbe,
                &profile,
                &paths,
                has_passwordless,
                prev_probed,
                Some(tr(lang, "permissions.signing_stabilized_ok").to_string()),
                lang,
            );
            Ok::<_, broomie_core::BroomieError>((report, has_passwordless, snap))
        })
        .await;

        handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
            app.gui.permissions_busy = false;
            match res {
                Ok(Ok((_report, has_passwordless, snap))) => {
                    app.gui.passwordless_elevation_active = has_passwordless;
                    app.gui.permissions_snapshot = snap;
                    let msg = tr(lang, "permissions.signing_stabilized_ok").to_string();
                    app.gui.status_message = msg.clone();
                    app.gui.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "permissions.signing_title"),
                        msg,
                        None,
                    );
                }
                Ok(Err(err)) => {
                    let msg = err.to_string();
                    app.gui.status_message = msg.clone();
                    app.gui.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "permissions.signing_title"),
                        msg,
                        None,
                    );
                }
                Err(err) => {
                    app.gui.status_message = tr_fmt(
                        lang,
                        "gui_m.dispatch.signing_task_failed",
                        &[("err", &err.to_string())],
                    );
                }
            }
            schedule_toast_prune(&app.gui, tx);
        });
    });
}

pub(in crate::app) fn spawn_permissions_task(s: &mut RuneAppState, op: PermissionsTaskOp) {
    if s.gui.permissions_busy {
        return;
    }
    s.gui.permissions_busy = true;
    s.gui.elevation_probe_gen = s.gui.elevation_probe_gen.wrapping_add(1);
    let probe_gen = s.gui.elevation_probe_gen;
    let profile = s.gui.profile.clone();
    let paths = s.backend.paths();
    let backend = s.backend.clone();
    let lang = s.gui.active_lang();
    let handle = s.app_handle.clone();
    s.rt_handle.spawn(async move {
        let result = tokio::task::spawn_blocking(move || {
            let has_passwordless = backend.has_passwordless_elevation();
            let snap = match op {
                PermissionsTaskOp::GrantOne(id) => grant_single_permission_with(
                    &SystemPermissionProbe,
                    &profile,
                    &paths,
                    has_passwordless,
                    id,
                    lang,
                ),
                PermissionsTaskOp::GrantAll => grant_all_missing_permissions_with(
                    &SystemPermissionProbe,
                    &profile,
                    &paths,
                    has_passwordless,
                    lang,
                ),
            };
            (has_passwordless, snap)
        })
        .await;

        handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
            app.gui.permissions_busy = false;
            match result {
                Ok((has_passwordless, snap)) => {
                    if app.gui.elevation_probe_gen == probe_gen {
                        app.gui.passwordless_elevation_active = has_passwordless;
                    }
                    let note = snap.last_action_note.clone();
                    let all_ok = snap.all_required_granted();
                    app.gui.permissions_snapshot = snap;
                    if let Some(msg) = note {
                        app.gui.status_message = msg.clone();
                        app.gui.push_toast(
                            if all_ok {
                                GuiToastLevel::Success
                            } else {
                                GuiToastLevel::Info
                            },
                            tr(lang, "gui.state.permissions"),
                            msg,
                            None,
                        );
                    }
                }
                Err(err) => {
                    app.gui.status_message = tr_fmt(
                        lang,
                        "gui_m.dispatch.perm_probe_failed",
                        &[("err", &err.to_string())],
                    );
                }
            }
            schedule_toast_prune(&app.gui, tx);
        });
    });
}

pub(super) fn try_dispatch_headless(
    gui: &mut GuiState,
    tx: &mut Tx,
    action: GuiAction,
) -> DispatchOutcome {
    match action {
        GuiAction::RefreshActiveSection => {
            if matches!(gui.section, GuiSection::Schedules | GuiSection::DevCaches) {
                gui.refresh_dev_sweep_steps();
            }
            let lang = gui.active_lang();
            gui.status_message = tr_fmt(
                lang,
                "gui_m.dispatch.refreshing_section",
                &[("section", gui.section.localized_label(lang))],
            );
        }
        GuiAction::ToggleAutoStart => {
            let (next_enabled, _) = next_autostart_toggle_target(gui);
            gui.status_message = tr(
                gui.active_lang(),
                if next_enabled {
                    "gui_m.dispatch.autostart_enabling"
                } else {
                    "gui_m.dispatch.autostart_disabling"
                },
            )
            .to_string();
        }
        GuiAction::RefreshContextMenus | GuiAction::ToggleContextMenus => {
            gui.context_menu_busy = true;
        }
        GuiAction::CopyText {
            text: payload,
            toast_message,
        } => {
            tx.copy(payload);
            gui.status_message = toast_message;
        }
        GuiAction::CopyBugReport => {
            if let Some(entry) = gui.selected_diagnostic() {
                let env = gui.build_diagnostic_environment();
                let raw = format_bug_report_with_env(entry, &gui.profile, Some(&env));
                let report = redact_diagnostic_text(&raw, true);
                tx.copy(report);
                gui.status_message = tr(gui.active_lang(), "gui.logs.copied_toast").to_string();
            }
        }
        GuiAction::CopyAllBugReports => {
            let entries = gui.filtered_diagnostics();
            let count = entries.len();
            if count > 0 {
                let env = gui.build_diagnostic_environment();
                let filter_summary = format!(
                    "filter={:?}, session={:?}",
                    gui.log_filter, gui.log_session_filter
                );
                let raw =
                    format_bundle_report(&entries, &gui.profile, Some(&env), Some(&filter_summary));
                let report = redact_diagnostic_text(&raw, true);
                tx.copy(report);
                let lang = gui.active_lang();
                let msg = tr_fmt(
                    lang,
                    "logs.copied_all_toast",
                    &[("count", &count.to_string())],
                );
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "nav.section.logs"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::SaveDiagnosticReport => {
            let entries = gui.filtered_diagnostics();
            if !entries.is_empty() {
                let env = gui.build_diagnostic_environment();
                let filter_summary = format!(
                    "filter={:?}, session={:?}",
                    gui.log_filter, gui.log_session_filter
                );
                let raw =
                    format_bundle_report(&entries, &gui.profile, Some(&env), Some(&filter_summary));
                let _redacted = redact_diagnostic_text(&raw, true);
                let lang = gui.active_lang();
                let msg = tr(lang, "logs.save_report_btn").to_string();
                gui.status_message = msg;
            }
        }
        GuiAction::CheckForUpdates => {
            prepare_manual_update_check(gui, false, false);
        }
        GuiAction::OpenUpdateReleaseUrl => {
            let url = resolve_safe_update_release_url(gui);
            tx.copy(url.clone());
            gui.status_message = url;
        }
        GuiAction::CopyExternalUpgradeCommand => {
            if let Some((_, _, cmd)) = gui.external_update_manager_details() {
                tx.copy(cmd);
                let lang = gui.active_lang();
                let msg = tr(lang, "update.external_pkg_copied").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "nav.section.update"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::RefreshPermissions => {
            let mut snap = baseline_for_profile_with_touchid(
                &gui.profile,
                gui.touchid_status.as_ref(),
                gui.active_lang(),
            );
            snap.folders_probed = gui.permissions_snapshot.folders_probed;
            snap.last_action_note = Some(
                tr(
                    gui.active_lang(),
                    "gui.dispatch.refreshed_permission_readiness_status",
                )
                .to_string(),
            );
            gui.permissions_snapshot = snap;
            gui.status_message = gui
                .permissions_snapshot
                .last_action_note
                .clone()
                .unwrap_or_default();
        }
        GuiAction::GrantPermission(id) => {
            if id == PermissionId::TouchIdSudo
                && matches!(gui.profile.os, OsKind::MacOs { .. })
                && !gui.touchid_status.as_ref().is_some_and(|t| t.enabled)
            {
                dispatch_headless(
                    gui,
                    tx,
                    GuiAction::RunTouchId {
                        enabled: true,
                        dry_run: false,
                    },
                );
                return DispatchOutcome::EarlyReturn;
            }
            if matches!(
                id,
                PermissionId::UserFolders | PermissionId::RemovableVolumes
            ) {
                gui.permissions_snapshot.folders_probed = true;
            }
            let lang = gui.active_lang();
            let note = broomie_i18n::tr_args(
                lang,
                "gui.dispatch.requested_permission",
                &[broomie_i18n::permission_title(lang, id)],
            );
            if let Some(entry) = gui
                .permissions_snapshot
                .entries
                .iter_mut()
                .find(|e| e.id == id)
                && matches!(
                    id,
                    PermissionId::UserFolders | PermissionId::RemovableVolumes
                )
                && entry.status == PermissionStatus::PromptOnRequest
            {
                entry.status = PermissionStatus::Granted;
            }
            gui.permissions_snapshot.last_action_note = Some(note.clone());
            gui.status_message = note;
        }
        GuiAction::GrantAllPermissions => {
            gui.permissions_snapshot.folders_probed = true;
            let lang = gui.active_lang();
            for entry in &mut gui.permissions_snapshot.entries {
                if matches!(
                    entry.id,
                    PermissionId::UserFolders | PermissionId::RemovableVolumes
                ) && entry.status == PermissionStatus::PromptOnRequest
                {
                    entry.status = PermissionStatus::Granted;
                }
            }
            let note = broomie_i18n::tr_args(
                lang,
                "gui.dispatch.requested_all_missing_permissions_re",
                &[
                    &gui.permissions_snapshot.granted_count().to_string(),
                    &gui.permissions_snapshot.applicable_count().to_string(),
                ],
            );
            gui.permissions_snapshot.last_action_note = Some(note.clone());
            gui.status_message = note;
        }
        GuiAction::StabilizeMacosSigning => {
            let lang = gui.active_lang();
            gui.status_message = tr(lang, "permissions.signing_stabilizing").to_string();
        }
        GuiAction::ApplyVerifiedUpdate => {
            open_update_confirm_if_available(gui, false);
        }
        GuiAction::ApplyVerifiedUpdateFromPopup => {
            if gui.active_background_work_for_update().is_empty() {
                start_headless_normal_self_update_from_popup(gui);
            } else {
                open_update_confirm_if_available(gui, false);
            }
        }
        action @ (GuiAction::ForceApplyUpdate | GuiAction::CheckAndUpdate) => {
            let force = matches!(action, GuiAction::ForceApplyUpdate);
            if should_check_or_open_update_prompt(gui, force) {
                prepare_update_check_before_apply(gui, force);
            }
        }
        GuiAction::ConfirmForceUpdate => {
            let lang = gui.active_lang();
            if gui
                .confirm_modal
                .as_ref()
                .is_some_and(|m| matches!(m.action, GuiConfirmAction::ApplyUpdate { .. }))
            {
                gui.confirm_modal = None;
                gui.running_tasks.retain(|t| t.slot == TaskSlot::Update);
                gui.hidden_insight_running = None;
                gui.disk_drill_scanning_path = None;
                gui.update_applying = true;
                gui.update_progress = Some(UpdateProgress::stage(
                    UpdateStage::Checking,
                    tr(lang, "update.stage.checking"),
                ));
                gui.status_message = tr(lang, "update.force_applying").to_string();
            }
        }
        GuiAction::RestartAfterUpdate => {
            gui.status_message = tr(gui.active_lang(), "update.restarting").to_string();
        }
        GuiAction::CopyPathToClipboard(path) => {
            let value = path.display().to_string();
            tx.copy(value.clone());
            let lang = gui.active_lang();
            gui.status_message = tr_fmt(lang, "gui_m.dispatch.copied_value", &[("value", &value)]);
            gui.push_toast(
                GuiToastLevel::Success,
                tr(lang, "dev.inspector.copy_path"),
                value,
                None,
            );
        }
        GuiAction::RevealPath(path) => {
            gui.status_message = tr_fmt(
                gui.active_lang(),
                "gui_m.dispatch.reveal_path",
                &[("path", &path.display().to_string())],
            );
        }
        GuiAction::CancelBackgroundJob(job_id) => {
            if let Some(job) = gui.background_jobs.iter_mut().find(|j| j.job_id == job_id) {
                job.state = broomie_core::BackgroundJobState::Cancelled;
            }
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}

pub(super) fn try_dispatch_live(
    s: &mut RuneAppState,
    tx: &mut Tx,
    action: GuiAction,
) -> DispatchOutcome {
    match action {
        GuiAction::RefreshActiveSection => {
            let section = s.gui.section;
            if section == GuiSection::Update {
                if s.try_spawn_scan_cmd(TaskSlot::Update, build_manual_update_check_cmd(), true)
                    == SpawnOutcome::Spawned
                {
                    s.gui.mark_section_dirty(section);
                    prepare_manual_update_check(&mut s.gui, false, false);
                }
                s.refresh_daemon_jobs_async();
                s.gui.active_slot_count = s.tasks.active_count();
            } else if section == GuiSection::About {
                s.gui.runtime_info = s.backend.runtime_info();
                s.refresh_daemon_jobs_async();
                s.gui.mark_section_loaded(section);
                let lang = s.gui.active_lang();
                s.gui.status_message = tr_fmt(
                    lang,
                    "gui_m.dispatch.refreshing_section",
                    &[("section", section.localized_label(lang))],
                );
                s.gui.active_slot_count = s.tasks.active_count();
            } else if section == GuiSection::Disk {
                if spawn_disk_section_tasks(s, true) {
                    s.gui.mark_section_dirty(section);
                    let lang = s.gui.active_lang();
                    s.gui.status_message = tr_fmt(
                        lang,
                        "gui_m.dispatch.refreshing_section",
                        &[("section", section.localized_label(lang))],
                    );
                }
                s.gui.active_slot_count = s.tasks.active_count();
            } else {
                let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, section);
                if !cmds.is_empty() && s.try_spawn_scan(slot, cmds, true) == SpawnOutcome::Spawned {
                    s.gui.mark_section_dirty(section);
                    if matches!(section, GuiSection::Cleaner | GuiSection::DevCaches) {
                        s.gui.clean_banner_visible = false;
                        s.gui.cleaner_item_outcomes.clear();
                    }
                    if section == GuiSection::DevCaches {
                        s.gui.clear_dev_clean_report();
                    }
                    let lang = s.gui.active_lang();
                    s.gui.status_message = tr_fmt(
                        lang,
                        "gui_m.dispatch.refreshing_section",
                        &[("section", section.localized_label(lang))],
                    );
                    if section == GuiSection::Settings {
                        s.refresh_daemon_jobs_async();
                        if s.gui.settings_tab == crate::state::SettingsTab::Permissions {
                            s.gui.permissions_busy = true;
                            let _ = s.try_spawn_scan_cmd(
                                TaskSlot::Startup,
                                CoreCommand::ProbeSystemPermissions,
                                true,
                            );
                        }
                    }
                }
                s.gui.active_slot_count = s.tasks.active_count();
            }
        }
        GuiAction::CancelActiveSlot => {
            s.force_update_prep_gen = s.force_update_prep_gen.wrapping_add(1);
            for slot in s.tasks.cancel_all() {
                on_slot_cancelled(&mut s.gui, slot);
            }
            for slot in [
                TaskSlot::Update,
                TaskSlot::RecoveryScan,
                TaskSlot::RecoveryImage,
                TaskSlot::RecoveryExport,
                TaskSlot::Mutation,
                TaskSlot::ConfigSave,
            ] {
                on_slot_cancelled(&mut s.gui, slot);
            }
            s.sync_task_state();
            s.gui.disk_drill_scanning_path = None;
            s.gui.busy = !s.gui.running_tasks.is_empty();
            s.gui.status_message =
                tr(s.gui.active_lang(), "gui_m.dispatch.cancelled_all").to_string();
        }
        GuiAction::CancelRunningTask(slot) => {
            if slot == TaskSlot::DiskTree {
                s.gui.disk_drill_scanning_path = None;
            }
            s.cancel_slot(slot);
            if let Some(notice) = &s.gui.last_completed_job {
                let remaining_ms = notice
                    .expires_at_ms
                    .saturating_sub(crate::state::now_epoch_ms());
                if remaining_ms > 0 {
                    tx.wake_after_key(WAKE_COMPLETED_NOTICE, Duration::from_millis(remaining_ms));
                } else {
                    tx.cancel_wake(WAKE_COMPLETED_NOTICE);
                }
            } else {
                tx.cancel_wake(WAKE_COMPLETED_NOTICE);
            }
            let lang = s.gui.active_lang();
            s.gui.status_message = tr_fmt(
                lang,
                "gui_m.dispatch.cancelled_slot",
                &[("label", slot.default_label(lang))],
            );
        }
        GuiAction::ToggleJobsDrawer | GuiAction::OpenJobsDrawer | GuiAction::CloseJobsDrawer => {
            if s.gui.jobs_drawer_open {
                s.tasks.last_jobs_poll = Instant::now();
                s.refresh_daemon_jobs_async();
                tx.wake_after_key(WAKE_JOBS_DRAWER, Duration::from_secs(1));
            } else if s.gui.active_jobs_and_tasks_count() == 0 && !s.gui.update_applying {
                tx.cancel_wake(WAKE_JOBS_DRAWER);
            }
        }
        GuiAction::SetThemePreview(tk) => {
            tx.set_color_scheme(theme_color_scheme(tk));
        }
        GuiAction::ResetSettingsDraft => {
            tx.set_color_scheme(theme_color_scheme(s.gui.config.theme));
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
        GuiAction::SubmitPasswordElevation => {
            submit_password_elevation(s);
        }
        GuiAction::SubmitNativeElevation => {
            submit_native_elevation(s);
        }
        GuiAction::CopyText {
            text: payload,
            toast_message,
        } => {
            tx.copy(payload);
            let lang = s.gui.active_lang();
            s.gui.push_toast(
                GuiToastLevel::Info,
                tr(lang, "toast.source.clipboard"),
                toast_message,
                None,
            );
        }
        GuiAction::CopyBugReport => {
            if let Some(entry) = s.gui.selected_diagnostic() {
                let env = s.gui.build_diagnostic_environment();
                let raw = format_bug_report_with_env(entry, &s.gui.profile, Some(&env));
                let report = redact_diagnostic_text(&raw, true);
                tx.copy(report);
                let lang = s.gui.active_lang();
                s.gui.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "nav.section.logs"),
                    tr(lang, "gui.logs.copied_toast"),
                    None,
                );
            }
        }
        GuiAction::CopyAllBugReports => {
            let entries = s.gui.filtered_diagnostics();
            let count = entries.len();
            if count > 0 {
                let env = s.gui.build_diagnostic_environment();
                let filter_summary = format!(
                    "filter={:?}, session={:?}",
                    s.gui.log_filter, s.gui.log_session_filter
                );
                let raw = format_bundle_report(
                    &entries,
                    &s.gui.profile,
                    Some(&env),
                    Some(&filter_summary),
                );
                let report = redact_diagnostic_text(&raw, true);
                tx.copy(report);
                let lang = s.gui.active_lang();
                let msg = tr_fmt(
                    lang,
                    "logs.copied_all_toast",
                    &[("count", &count.to_string())],
                );
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "nav.section.logs"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::SaveDiagnosticReport => {
            let owned_entries: Vec<DiagnosticEntry> =
                s.gui.filtered_diagnostics().into_iter().cloned().collect();
            if !owned_entries.is_empty() {
                let profile = s.gui.profile.clone();
                let env = s.gui.build_diagnostic_environment();
                let filter_summary = format!(
                    "filter={:?}, session={:?}",
                    s.gui.log_filter, s.gui.log_session_filter
                );
                let paths = s.backend.paths();
                let handle = s.app_handle.clone();
                s.rt_handle.spawn_blocking(move || {
                    let refs: Vec<&DiagnosticEntry> = owned_entries.iter().collect();
                    let raw =
                        format_bundle_report(&refs, &profile, Some(&env), Some(&filter_summary));
                    let redacted = redact_diagnostic_text(&raw, true);
                    let dir = diagnostic_reports_dir(&paths);
                    let saved = save_diagnostic_report_to_dir(&dir, &redacted, chrono::Utc::now());
                    handle.update(move |st: &mut RuneAppState, _tx: &mut Tx| {
                        let lang = st.gui.active_lang();
                        match saved {
                            Ok(path) => {
                                let path_str = path.display().to_string();
                                let msg =
                                    tr_fmt(lang, "logs.saved_report_toast", &[("path", &path_str)]);
                                st.gui.status_message = msg.clone();
                                st.gui.push_toast(
                                    GuiToastLevel::Success,
                                    tr(lang, "nav.section.logs"),
                                    msg,
                                    None,
                                );
                            }
                            Err(err) => {
                                st.gui.push_toast(
                                    GuiToastLevel::Error,
                                    tr(lang, "nav.section.logs"),
                                    err.to_string(),
                                    None,
                                );
                            }
                        }
                    });
                });
            }
        }
        GuiAction::PickFolder(target) => handle_pick_folder(s, tx, target),
        GuiAction::PickFile(target) => handle_pick_file(s, tx, target),
        GuiAction::PickSaveDiskImage => handle_pick_save_disk_image(s, tx),
        GuiAction::PickExportReportPath => handle_pick_export_report_path(s, tx),
        GuiAction::ToggleAutoStart => {
            let (enabled, mode) = next_autostart_toggle_target(&s.gui);
            s.spawn_command(
                TaskSlot::Startup,
                CoreCommand::SetAutoStart { enabled, mode },
            );
        }
        GuiAction::RefreshContextMenus => {
            let paths = s.backend.paths();
            let exe = std::env::current_exe()
                .map(|p| broomie_core::platform::context_menus::resolve_broomie_cli_exe(&p))
                .unwrap_or_else(|_| PathBuf::from("broomie"));
            let handle = s.app_handle.clone();
            s.rt_handle.spawn_blocking(move || {
                let res = broomie_core::platform::context_menus::context_menu_status(&paths, &exe);
                handle.update(move |st: &mut RuneAppState, _tx: &mut Tx| {
                    st.gui.context_menu_busy = false;
                    if let Ok(status) = res {
                        st.gui.context_menu_status = Some(status);
                    }
                });
            });
        }
        GuiAction::ToggleContextMenus => {
            if s.backend.is_read_only() {
                s.gui.context_menu_busy = false;
                let lang = s.gui.active_lang();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "settings.context_menus_section"),
                    tr(lang, "cli.integrations.read_only_refused"),
                    None,
                );
                return DispatchOutcome::Handled;
            }
            let target_install = !s
                .gui
                .context_menu_status
                .as_ref()
                .is_some_and(|st| st.installed);
            let paths = s.backend.paths();
            let exe = std::env::current_exe()
                .map(|p| broomie_core::platform::context_menus::resolve_broomie_cli_exe(&p))
                .unwrap_or_else(|_| PathBuf::from("broomie"));
            let handle = s.app_handle.clone();
            s.rt_handle.spawn_blocking(move || {
                let res = if target_install {
                    broomie_core::platform::context_menus::install_context_menus(
                        &paths, &exe, false,
                    )
                } else {
                    broomie_core::platform::context_menus::uninstall_context_menus(
                        &paths, &exe, false,
                    )
                };
                handle.update(move |st: &mut RuneAppState, _tx: &mut Tx| {
                    st.gui.context_menu_busy = false;
                    let lang = st.gui.active_lang();
                    match res {
                        Ok(status) => {
                            let installed = status.installed;
                            st.gui.context_menu_status = Some(status);
                            let msg = tr(
                                lang,
                                if installed {
                                    "settings.context_menus_installed_toast"
                                } else {
                                    "settings.context_menus_uninstalled_toast"
                                },
                            )
                            .to_string();
                            st.gui.status_message = msg.clone();
                            st.gui.push_toast(
                                GuiToastLevel::Success,
                                tr(lang, "settings.context_menus_section"),
                                msg,
                                None,
                            );
                        }
                        Err(err) => {
                            st.gui.push_toast(
                                GuiToastLevel::Error,
                                tr(lang, "settings.context_menus_section"),
                                err.to_string(),
                                None,
                            );
                        }
                    }
                });
            });
        }
        GuiAction::SaveSettings => {
            let cfg = s.gui.settings_draft.clone();
            s.gui.widgets.clear_vt_api_key();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            s.gui.settings_save_pending = true;
            s.gui.settings_save_gen = s.tasks.slot_gen(TaskSlot::ConfigSave);
        }
        GuiAction::SetDeletionMode(DeletionMode::Shred) => {
            if s.gui.volume_sanitization.is_none() {
                s.spawn_command(
                    TaskSlot::Privacy,
                    CoreCommand::ProbeVolumeSanitization {
                        path: s.home_dir.clone(),
                    },
                );
            }
        }
        GuiAction::SkipUpdateVersion
        | GuiAction::ResetSkippedUpdateVersion
        | GuiAction::ToggleAutoCheckUpdates => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
        }
        GuiAction::OpenUpdateReleaseUrl => {
            let url = resolve_safe_update_release_url(&s.gui);
            tx.copy(url.clone());
            s.gui.status_message = url.clone();
            spawn_open_external_url(url);
        }
        GuiAction::CopyExternalUpgradeCommand => {
            if let Some((_, _, cmd)) = s.gui.external_update_manager_details() {
                tx.copy(cmd);
                let lang = s.gui.active_lang();
                let msg = tr(lang, "update.external_pkg_copied").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "nav.section.update"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::CheckForUpdates => {
            if s.try_spawn_scan_cmd(TaskSlot::Update, build_manual_update_check_cmd(), true)
                == SpawnOutcome::Spawned
            {
                prepare_manual_update_check(&mut s.gui, false, false);
            }
        }
        GuiAction::RefreshPermissions => {
            s.gui.permissions_busy = true;
            s.try_spawn_scan(
                TaskSlot::Startup,
                vec![
                    CoreCommand::GetTouchIdStatus,
                    CoreCommand::ProbeSystemPermissions,
                ],
                true,
            );
            s.gui.status_message = tr(
                s.gui.active_lang(),
                "gui.dispatch.checking_system_permissions",
            )
            .to_string();
        }
        GuiAction::GrantPermission(id) => {
            if id == PermissionId::TouchIdSudo
                && matches!(s.gui.profile.os, OsKind::MacOs { .. })
                && !s.gui.touchid_status.as_ref().is_some_and(|t| t.enabled)
            {
                dispatch_live(
                    s,
                    tx,
                    GuiAction::RunTouchId {
                        enabled: true,
                        dry_run: false,
                    },
                );
            } else if id == PermissionId::CodeSigning {
                spawn_stabilize_macos_signing(s);
            } else if id == PermissionId::HelperService {
                let _ = s.try_spawn_scan_cmd(TaskSlot::Startup, CoreCommand::GetHelperStatus, true);
            } else {
                spawn_permissions_task(s, PermissionsTaskOp::GrantOne(id));
            }
        }
        GuiAction::GrantAllPermissions => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::GetTouchIdStatus);
            spawn_permissions_task(s, PermissionsTaskOp::GrantAll);
        }
        GuiAction::StabilizeMacosSigning => {
            spawn_stabilize_macos_signing(s);
        }
        GuiAction::ApplyVerifiedUpdate => {
            open_update_confirm_if_available(&mut s.gui, false);
        }
        GuiAction::ApplyVerifiedUpdateFromPopup => {
            if s.gui.active_background_work_for_update().is_empty() {
                if !s.gui.update_applying
                    && s.gui
                        .update_check
                        .as_ref()
                        .is_some_and(|u| u.update_available)
                {
                    if s.gui.update_method == UpdateMethod::ExternalPackageManager {
                        s.gui.update_modal_pending = false;
                    } else {
                        s.gui.update_available_modal = None;
                        s.gui.update_modal_pending = false;
                        start_local_normal_self_update(s);
                    }
                }
            } else {
                open_update_confirm_if_available(&mut s.gui, false);
            }
        }
        action @ (GuiAction::ForceApplyUpdate | GuiAction::CheckAndUpdate) => {
            let force = matches!(action, GuiAction::ForceApplyUpdate);
            if should_check_or_open_update_prompt(&mut s.gui, force)
                && s.try_spawn_scan_cmd(TaskSlot::Update, build_manual_update_check_cmd(), true)
                    == SpawnOutcome::Spawned
            {
                prepare_update_check_before_apply(&mut s.gui, force);
            }
        }
        GuiAction::ConfirmForceUpdate => {
            if s.gui
                .confirm_modal
                .as_ref()
                .is_some_and(|m| matches!(m.action, GuiConfirmAction::ApplyUpdate { .. }))
            {
                s.gui.confirm_modal = None;
                execute_force_self_update(s);
            }
        }
        GuiAction::RestartAfterUpdate => {
            restart_after_update(s, tx);
        }
        GuiAction::RefreshDaemonJobs => {
            s.refresh_daemon_jobs_async();
        }
        GuiAction::AttachBackgroundJob(job_id) => {
            let Some(ctrl) = s.backend.daemon_control() else {
                return DispatchOutcome::EarlyReturn;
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
                                app.gui.apply_event(
                                    crate::app::tasks::reconcile_live_update_event(
                                        ev,
                                        env!("CARGO_PKG_VERSION"),
                                    ),
                                );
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
                        if is_disconnect
                            && !matches!(
                                app.backend.runtime_info().mode,
                                broomie_core::BackendMode::Daemon { .. }
                            )
                        {
                            app.fallback_to_standalone(
                                Some(format!(
                                    "Disconnected from daemon ({msg}); switched to standalone mode."
                                )),
                                GuiToastLevel::Warn,
                                tx,
                            );
                        } else {
                            app.gui.runtime_info = app.backend.runtime_info();
                            app.gui.record_command_error(
                                "broomie_core::daemon",
                                "Daemon -> AttachBackgroundJob",
                                TaskSlot::DaemonJobs,
                                msg,
                            );
                        }
                        schedule_toast_prune(&app.gui, tx);
                    });
                }
            });
        }
        GuiAction::CancelBackgroundJob(job_id) => {
            let Some(ctrl) = s.backend.daemon_control() else {
                return DispatchOutcome::EarlyReturn;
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
            let lang = s.gui.active_lang();
            s.gui.confirm_modal = Some(GuiConfirmModal {
                title: tr(lang, "jobs.stop_daemon").to_string(),
                message: tr(lang, "gui_m.dispatch.stop_daemon_prompt").to_string(),
                is_danger: true,
                requires_checkbox: false,
                danger_acknowledged: false,
                item_count: 0,
                total_bytes: 0,
                mode: None,
                action: GuiConfirmAction::StopDaemon,
            });
        }
        GuiAction::ClearLogs => {
            let cleared_at = s.gui.logs_cleared_after.unwrap_or_else(chrono::Utc::now);
            let paths = s.backend.paths();
            let backend = std::sync::Arc::clone(&s.backend);
            let handle = s.app_handle.clone();
            s.rt_handle.spawn(async move {
                let (ev_tx, mut ev_rx) = mpsc::channel(8);
                if let Err(err) = backend
                    .execute(
                        CoreCommand::ClearDiagnosticLogs {
                            cleared_after: Some(cleared_at),
                        },
                        ev_tx,
                        CancellationToken::new(),
                    )
                    .await
                {
                    tracing::debug!(%err, "failed to clear diagnostic logs on backend");
                }
                while ev_rx.recv().await.is_some() {}
                let local_paths = paths.clone();
                if let Ok(Err(err)) = tokio::task::spawn_blocking(move || {
                    if load_logs_cleared_after(&local_paths).is_none_or(|ts| ts < cleared_at) {
                        clear_persisted_logs(&local_paths, cleared_at)
                    } else {
                        Ok(())
                    }
                })
                .await
                {
                    tracing::debug!(%err, "failed to persist diagnostic clear watermark locally");
                }
                handle.update(move |_app: &mut RuneAppState, _tx: &mut Tx| {});
            });
        }
        GuiAction::ReloadFileLogs => {
            let paths = s.backend.paths();
            let log_path = paths.broomie_log_file();
            let handle = s.app_handle.clone();
            s.rt_handle.spawn(async move {
                let (cleared_after, entries) = tokio::task::spawn_blocking(move || {
                    let cleared_after = load_logs_cleared_after(&paths);
                    let entries = read_recent_log_file_after(&log_path, 200, cleared_after)
                        .into_iter()
                        .filter(|e| e.level >= broomie_core::DiagnosticLevel::Warn)
                        .map(|mut e| {
                            e.id = 0;
                            e
                        })
                        .collect::<Vec<_>>();
                    (cleared_after, entries)
                })
                .await
                .unwrap_or_default();
                handle.update(move |app: &mut RuneAppState, _tx: &mut Tx| {
                    if let Some(ts) = cleared_after {
                        app.gui.logs_cleared_after = Some(
                            app.gui
                                .logs_cleared_after
                                .map_or(ts, |existing| existing.max(ts)),
                        );
                    }
                    app.gui.merge_diagnostic_logs(entries);
                });
            });
        }
        GuiAction::CompleteOnboarding | GuiAction::SkipOnboarding => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
        }
        GuiAction::CopyPathToClipboard(path) => {
            let value = path.display().to_string();
            tx.copy(value.clone());
            let lang = s.gui.active_lang();
            s.gui.status_message =
                tr_fmt(lang, "gui_m.dispatch.copied_value", &[("value", &value)]);
            s.gui.push_toast(
                GuiToastLevel::Success,
                tr(lang, "dev.inspector.copy_path"),
                value,
                None,
            );
        }
        GuiAction::RevealPath(path) => {
            s.gui.status_message = tr_fmt(
                s.gui.active_lang(),
                "gui_m.dispatch.revealing_path",
                &[("path", &path.display().to_string())],
            );
            spawn_reveal_in_file_manager(path);
        }
        GuiAction::OpenPrivacySettings => {
            #[cfg(target_os = "macos")]
            spawn_open_macos_system_settings(crate::state::MACOS_SETTINGS_FULL_DISK_ACCESS);
            #[cfg(not(target_os = "macos"))]
            dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Settings));
        }
        GuiAction::ToggleTrayPopover => {
            s.tray_overlays.ensure_prewarmed(&s.app_handle, &s.gui);
            if s.gui.tray_popover_open {
                s.tray_overlays.show_popover(&mut s.gui);
            } else {
                s.tray_overlays.hide_popover(&mut s.gui);
            }
            s.sync_tray_menu();
            crate::app::tray_poll::sync_live_or_tray_wakes(s, tx, std::time::Instant::now());
        }
        GuiAction::ShowTrayPopover => {
            s.tray_overlays.ensure_prewarmed(&s.app_handle, &s.gui);
            s.tray_overlays.show_popover(&mut s.gui);
            s.sync_tray_menu();
            crate::app::tray_poll::sync_live_or_tray_wakes(s, tx, std::time::Instant::now());
        }
        GuiAction::HideTrayPopover => {
            s.tray_overlays.hide_popover(&mut s.gui);
            s.sync_tray_menu();
            crate::app::tray_poll::sync_live_or_tray_wakes(s, tx, std::time::Instant::now());
        }
        GuiAction::ToggleTrayPopoverEnabled | GuiAction::ToggleTrayFloatingWidget => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            s.tray_overlays.ensure_prewarmed(&s.app_handle, &s.gui);
            s.tray_overlays.sync_from_gui(&s.gui);
        }
        GuiAction::ToggleMenuBarVisible => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            s.ensure_tray();
            s.tray_overlays.sync_from_gui(&s.gui);
            s.sync_tray_menu();
            crate::app::tray_poll::sync_live_or_tray_wakes(s, tx, std::time::Instant::now());
        }
        GuiAction::ToggleMenuBarModule(_)
        | GuiAction::MoveMenuBarModule { .. }
        | GuiAction::SetMenuBarWidgetStyle(_)
        | GuiAction::ToggleMenuBarTitleText
        | GuiAction::ToggleMenuBarSeparators
        | GuiAction::SetMenuBarTempUnit(_)
        | GuiAction::SetMenuBarSpeedUnit(_)
        | GuiAction::SetMenuBarUpdateInterval(_)
        | GuiAction::ToggleMenuBarPaused
        | GuiAction::ToggleMenuBarWeekNumbers
        | GuiAction::AddWorldClock(_)
        | GuiAction::RemoveWorldClock(_)
        | GuiAction::ToggleMenuBarAlerts
        | GuiAction::ToggleMenuBarLatencyProbe
        | GuiAction::SetMenuBarModuleSpacing(_)
        | GuiAction::SetMenuBarTopProcessCount(_)
        | GuiAction::SetMenuBarNetResetSchedule(_)
        | GuiAction::AdjustMenuBarAlertThreshold { .. } => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            s.tray_overlays.sync_from_gui(&s.gui);
            s.sync_tray_menu();
            crate::app::tray_poll::sync_live_or_tray_wakes(s, tx, std::time::Instant::now());
        }
        GuiAction::ToggleMenuBarPublicIp => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            if s.gui.config.menubar_stats.show_public_ip {
                if s.try_spawn_scan_cmd(
                    TaskSlot::MonitorProbe,
                    CoreCommand::SamplePublicIp { force: true },
                    false,
                ) == SpawnOutcome::Spawned
                {
                    s.gui.public_ip_refreshing = true;
                }
            } else {
                s.gui.public_ip_refreshing = false;
            }
            s.tray_overlays.sync_from_gui(&s.gui);
            s.sync_tray_menu();
            crate::app::tray_poll::sync_live_or_tray_wakes(s, tx, std::time::Instant::now());
        }
        GuiAction::RefreshPublicIp => {
            let outcome = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SamplePublicIp { force: true },
                true,
            );
            if outcome == SpawnOutcome::Spawned {
                s.gui.public_ip_refreshing = true;
                s.tray_overlays.sync_from_gui(&s.gui);
            } else if outcome == SpawnOutcome::AlreadyRunning {
                let lang = s.gui.active_lang();
                s.gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "menubar.net.public_ip"),
                    s.gui.status_message.clone(),
                    None,
                );
            }
        }
        GuiAction::PromptResetNetworkUsage => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "menubar.net.usage_title"),
                    msg,
                    None,
                );
            } else {
                s.gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(lang, "menubar.net.usage_title").to_string(),
                    message: tr(lang, "menubar.net.reset_confirm").to_string(),
                    is_danger: true,
                    requires_checkbox: false,
                    danger_acknowledged: false,
                    item_count: 0,
                    total_bytes: 0,
                    mode: None,
                    action: GuiConfirmAction::ResetNetworkUsage,
                });
            }
        }
        GuiAction::ResetNetworkUsage => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "menubar.net.usage_title"),
                    msg,
                    None,
                );
            } else if s.try_spawn_scan_cmd(
                TaskSlot::MonitorExport,
                CoreCommand::ResetNetworkUsage,
                true,
            ) == SpawnOutcome::AlreadyRunning
            {
                s.gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "menubar.net.usage_title"),
                    s.gui.status_message.clone(),
                    None,
                );
            }
        }
        GuiAction::ExportNetworkUsage(format) => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "menubar.net.usage_title"),
                    msg,
                    None,
                );
            } else {
                let downloads = s.home_dir.join("Downloads");
                let base_dir = if downloads.is_dir() {
                    downloads
                } else if !s.home_dir.as_os_str().is_empty() {
                    s.home_dir.clone()
                } else {
                    std::env::temp_dir()
                };
                let ext = format.extension();
                let now = chrono::Local::now();
                let date = now.format("%Y-%m-%d");
                let mut path = base_dir.join(format!("broomie-network-usage-{date}.{ext}"));
                if path.exists() {
                    let hms = now.format("%H%M%S");
                    path = base_dir.join(format!("broomie-network-usage-{date}-{hms}.{ext}"));
                    let mut suffix = 2u32;
                    while path.exists() {
                        path = base_dir
                            .join(format!("broomie-network-usage-{date}-{hms}-{suffix}.{ext}"));
                        suffix = suffix.saturating_add(1);
                    }
                }
                if s.try_spawn_scan_cmd(
                    TaskSlot::MonitorExport,
                    CoreCommand::ExportNetworkUsageReport { path, format },
                    true,
                ) == SpawnOutcome::AlreadyRunning
                {
                    s.gui.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "menubar.net.usage_title"),
                        s.gui.status_message.clone(),
                        None,
                    );
                }
            }
        }
        GuiAction::StartScreenCleanMode => {
            s.tray_overlays.ensure_prewarmed(&s.app_handle, &s.gui);
            s.tray_overlays.start_screen_clean(&mut s.gui);
        }
        GuiAction::StopScreenCleanMode { cancelled } => {
            s.tray_overlays.stop_screen_clean(&mut s.gui);
            let lang = s.gui.active_lang();
            let msg = tr(
                lang,
                if cancelled {
                    "screen_clean.cancelled"
                } else {
                    "screen_clean.completed"
                },
            )
            .to_string();
            s.gui.status_message = msg.clone();
            s.gui.push_toast(
                GuiToastLevel::Info,
                tr(lang, "screen_clean.title"),
                msg,
                None,
            );
        }
        GuiAction::PlanRemoteUpgrade => {
            let hosts: Vec<String> = s
                .gui
                .remote_upgrade_hosts
                .split(',')
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(str::to_string)
                .collect();
            if !hosts.is_empty()
                && s.try_spawn_scan_cmd(
                    TaskSlot::Plan,
                    CoreCommand::PlanRemoteUpgrade {
                        hosts,
                        pre_hook: None,
                        post_hook: None,
                    },
                    true,
                ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::ApplyRemoteUpgrade { dry_run: true } => {
            let hosts: Vec<String> = s
                .gui
                .remote_upgrade_hosts
                .split(',')
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(str::to_string)
                .collect();
            if !hosts.is_empty() {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ApplyRemoteUpgrade {
                        hosts,
                        pre_hook: None,
                        post_hook: None,
                        confirmed: false,
                        dry_run: true,
                    },
                );
            }
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}
