use std::sync::Arc;
use std::time::Duration;

use broomie_core::cleaners::{CleanItem, CleanMethod, ProjectActivityStatus};
use broomie_core::events::BackendMode;
use broomie_core::platform::{
    PlatformProfile, PrivilegeLevel, StandardPaths, SysProcessBackend, is_cloud_placeholder,
};
use broomie_core::{
    BackgroundJobInfo, CoreBackend, CoreCommand, CoreEvent, DaemonControl, DaemonStatusInfo,
    DaemonUpdatePrepOutcome, Language, RealCoreBackend, SafetyError, SafetyGuard,
    ensure_daemon_pid_stopped, force_stop_running_daemon, resolve_daemon_endpoint,
};
use tokio::sync::mpsc;

use crate::app::state::{AppState, LogsJobsOverlayTab, StatusLevel};
use crate::components::widgets::{format_bytes_for, format_mode_label};
use crate::i18n::{format_datetime, format_number, tr, tr_fmt};

use super::AsyncUiMsg;
use super::task_tracker::{SpawnOutcome, TaggedCoreMsg, TaskKind, TaskTracker};

pub(super) fn clear_task_pending_flags(state: &mut AppState, kind: TaskKind) {
    state.clear_pending_flags_for_task(kind);
}

pub(in crate::app) fn apply_tagged_core_msg(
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
                        review.error =
                            Some(tr(state.language, "tui_m.basket_risk_incomplete").to_string());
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

pub(in crate::app) const FAST_UI_TICK: Duration = Duration::from_millis(150);
pub(in crate::app) const IDLE_UI_TICK: Duration = Duration::from_millis(750);
pub(super) const DAEMON_JOBS_POLL_INTERVAL: Duration = Duration::from_secs(2);

pub(in crate::app) struct DaemonJobsPollResult {
    pub(in crate::app) status_info: Option<DaemonStatusInfo>,
    pub(in crate::app) jobs: Option<Vec<BackgroundJobInfo>>,
}

/// Returns `true` when the background daemon jobs snapshot should be polled periodically:
/// either at least one detached daemon job is currently `Running`, or the Jobs overlay tab is open.
pub(in crate::app) fn should_poll_daemon_jobs(state: &AppState) -> bool {
    state.has_running_daemon_jobs()
        || (state.show_logs_jobs_overlay && state.logs_jobs_tab == LogsJobsOverlayTab::Jobs)
}

pub(in crate::app) async fn poll_daemon_jobs_once(dc: &dyn DaemonControl) -> DaemonJobsPollResult {
    let (status_res, jobs_res) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(2), dc.daemon_status()),
        tokio::time::timeout(Duration::from_secs(2), dc.list_background_jobs()),
    );
    DaemonJobsPollResult {
        status_info: status_res.ok().and_then(Result::ok),
        jobs: jobs_res.ok().and_then(Result::ok),
    }
}

pub(in crate::app) fn apply_daemon_jobs_poll_result(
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

pub(super) fn spawn_daemon_jobs_poll_unconditional(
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

pub(in crate::app) fn maybe_spawn_daemon_jobs_poll(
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

pub(in crate::app) fn dispatch_core_command_in_tui(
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
    tracker.set_language(state.language);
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

pub(super) struct DaemonShutdownOutcome {
    accepted: bool,
    detail: Result<String, String>,
    runtime_info: broomie_core::BackendRuntimeInfo,
}

pub(super) async fn perform_daemon_shutdown_rpc(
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

pub(super) fn apply_daemon_shutdown_outcome(state: &mut AppState, outcome: DaemonShutdownOutcome) {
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
pub(in crate::app) async fn handle_shutdown_daemon_effect(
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

pub(super) fn render_clean_report_markdown(state: &AppState) -> String {
    let lang = state.language;
    let ts = format_datetime(lang, chrono::Utc::now());
    let mode_label = format_mode_label(state.cleaner_deletion_mode, lang);
    let mut lines = vec![
        tr(lang, "tui_m.clean_report_title").to_string(),
        String::new(),
        tr_fmt(lang, "tui_m.clean_report_generated", &[("ts", &ts)]),
        tr_fmt(
            lang,
            "tui_m.clean_report_deletion_mode",
            &[("mode", mode_label)],
        ),
    ];
    if let Some(summary) = &state.last_clean_summary {
        let freed_raw = format_number(lang, summary.freed_bytes);
        let freed_human = format_bytes_for(lang, summary.freed_bytes);
        let ok_s = format_number(lang, summary.succeeded_count);
        let fail_s = format_number(lang, summary.failed_count);
        let skip_s = format_number(lang, summary.skipped_count);
        lines.push(tr_fmt(
            lang,
            "tui_m.clean_report_session",
            &[("id", &summary.session_id)],
        ));
        lines.push(tr_fmt(
            lang,
            "tui_m.clean_report_freed_bytes",
            &[("bytes", &freed_raw), ("human", &freed_human)],
        ));
        lines.push(tr_fmt(
            lang,
            "tui_m.clean_report_outcomes_summary",
            &[("ok", &ok_s), ("failed", &fail_s), ("skipped", &skip_s)],
        ));
        lines.push(String::new());
        lines.push(tr(lang, "tui_m.clean_report_outcomes_header").to_string());
        for o in summary.outcomes.iter().take(200) {
            lines.push(format!(
                "- [{}] `{}` ({}){}",
                o.outcome,
                o.path.display(),
                format_bytes_for(lang, o.size_bytes),
                o.error
                    .as_deref()
                    .map(|e| format!(" — {e}"))
                    .unwrap_or_default()
            ));
        }
    } else if let Some(scan) = &state.scan_summary {
        let items_s = format_number(lang, scan.items.len());
        let total_raw = format_number(lang, scan.total_bytes);
        let total_human = format_bytes_for(lang, scan.total_bytes);
        lines.push(tr_fmt(
            lang,
            "tui_m.clean_report_pending_items",
            &[("count", &items_s)],
        ));
        lines.push(tr_fmt(
            lang,
            "tui_m.clean_report_total_reclaimable",
            &[("bytes", &total_raw), ("human", &total_human)],
        ));
    } else {
        lines.push(tr(lang, "tui_m.clean_report_empty").to_string());
    }
    lines.push(String::new());
    lines.join("\n")
}

/// Builds an in-process [`RealCoreBackend`] for normal `ApplyUpdate { force: false }` when the
/// TUI is connected to a daemon, preventing daemon IPC from trying to shut itself down mid-update.
pub(super) async fn prepare_normal_update_backend_only(
    backend: Arc<dyn CoreBackend>,
) -> Option<Arc<dyn CoreBackend>> {
    backend.daemon_control()?;
    let paths = backend.paths();
    tokio::task::spawn_blocking(move || RealCoreBackend::new_with_paths(paths))
        .await
        .ok()
        .and_then(|res| res.ok())
        .map(|local| Arc::new(local.with_async_staging(true)) as Arc<dyn CoreBackend>)
}

pub(super) async fn prepare_force_update_backend_only(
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
            .map(|l| Arc::new(l.with_async_staging(true)) as Arc<dyn CoreBackend>)?;
    Some(local)
}

pub(super) fn apply_force_update_backend_result(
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
pub(in crate::app) async fn prepare_force_update_backend(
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

#[cfg(test)]
pub(crate) fn filter_cleanup_script_items_with(
    paths: &StandardPaths,
    profile: &PlatformProfile,
    items: Vec<CleanItem>,
) -> Result<(Vec<CleanItem>, usize), String> {
    filter_cleanup_script_items_with_lang(paths, profile, items, Language::En)
}

pub(crate) fn filter_cleanup_script_items_with_lang(
    paths: &StandardPaths,
    profile: &PlatformProfile,
    items: Vec<CleanItem>,
    lang: Language,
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
                    return Err(tr_fmt(
                        lang,
                        "tui_m.safety_violation",
                        &[("err", &err.to_string())],
                    ));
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

pub(super) fn spawn_detach_stopped_daemon_backend(
    backend: Arc<dyn CoreBackend>,
    async_ui_tx: &mpsc::Sender<AsyncUiMsg>,
) {
    if backend.daemon_control().is_none() {
        return;
    }
    // After `CoreEvent::UpdateApplied`, the binary on disk has been swapped to a newer version
    // and the old daemon was stopped for the swap. Detach directly to an in-process local
    // backend instead of probing `daemon_status()`, which would reconnect, spawn the new
    // binary's daemon, and log a spurious "running daemon is newer than client" warning.
    let tx = async_ui_tx.clone();
    tokio::spawn(async move {
        let paths = backend.paths();
        let local = tokio::task::spawn_blocking(move || RealCoreBackend::new_with_paths(paths))
            .await
            .ok()
            .and_then(Result::ok)
            .map(|l| Arc::new(l.with_async_staging(true)) as Arc<dyn CoreBackend>);
        drop(
            tx.send(AsyncUiMsg::DaemonBackendDetached {
                local_backend: local,
            })
            .await,
        );
    });
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use broomie_core::{
        BackendRuntimeInfo, BackgroundJobInfo, BroomieConfig, BroomieError, CoreBackend,
        CoreCommand, CoreEvent, DaemonControl, DaemonStatusInfo, MockCoreBackend,
        platform::{PlatformProfile, StandardPaths},
    };
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    use super::{AsyncUiMsg, spawn_detach_stopped_daemon_backend};

    struct PanicDaemonControl {
        status_calls: Arc<AtomicUsize>,
    }

    impl DaemonControl for PanicDaemonControl {
        fn daemon_status<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<
            Box<dyn Future<Output = Result<DaemonStatusInfo, BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let calls = Arc::clone(&self.status_calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(BroomieError::Other("unexpected daemon_status probe".into()))
            })
        }

        fn list_background_jobs<'life0, 'async_trait>(
            &'life0 self,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<Vec<BackgroundJobInfo>, BroomieError>>
                    + Send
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
        ) -> Pin<
            Box<dyn Future<Output = Result<BackgroundJobInfo, BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("unused".into())) })
        }

        fn attach_background_job<'life0, 'async_trait>(
            &'life0 self,
            _job_id: String,
            _events: mpsc::Sender<CoreEvent>,
            _cancel: CancellationToken,
        ) -> Pin<
            Box<dyn Future<Output = Result<BackgroundJobInfo, BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("unused".into())) })
        }

        fn cancel_background_job<'life0, 'async_trait>(
            &'life0 self,
            _job_id: String,
        ) -> Pin<Box<dyn Future<Output = Result<bool, BroomieError>> + Send + 'async_trait>>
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
        ) -> Pin<Box<dyn Future<Output = Result<(bool, String), BroomieError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok((false, String::new())) })
        }
    }

    struct StubDaemonBackend {
        inner: MockCoreBackend,
        paths: StandardPaths,
        dc: Arc<PanicDaemonControl>,
    }

    impl CoreBackend for StubDaemonBackend {
        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }
        fn paths(&self) -> StandardPaths {
            self.paths.clone()
        }
        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }
        fn runtime_info(&self) -> BackendRuntimeInfo {
            self.inner.runtime_info()
        }
        fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> {
            Some(self.dc.clone())
        }
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> Pin<Box<dyn Future<Output = Result<(), BroomieError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(self.inner.execute(cmd, events, cancel))
        }
    }

    #[tokio::test]
    async fn detach_after_update_switches_to_local_without_probing_daemon_status() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let status_calls = Arc::new(AtomicUsize::new(0));
        let backend: Arc<dyn CoreBackend> = Arc::new(StubDaemonBackend {
            inner: MockCoreBackend::new(),
            paths: StandardPaths::for_home(tmp.path().to_path_buf()),
            dc: Arc::new(PanicDaemonControl {
                status_calls: Arc::clone(&status_calls),
            }),
        });
        let (tx, mut rx) = mpsc::channel(4);
        spawn_detach_stopped_daemon_backend(backend, &tx);

        let msg = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("detach timed out")
            .expect("channel closed");
        assert_eq!(status_calls.load(Ordering::SeqCst), 0);
        assert!(matches!(
            msg,
            AsyncUiMsg::DaemonBackendDetached {
                local_backend: Some(_)
            }
        ));
    }
}
