use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use broomie_analyzer::{
    AppRemnant, AppSource, BadExtensionEntry, BrokenFileEntry, BrokenFilesReport, ConfigReference,
    DiskTreeNode, DuplicateGroup, DuplicateReport, HiddenSpaceInsight, HygieneScanReport,
    InstalledApp, LargeFileEntry, MediaDuplicateGroup, MediaDuplicateReport, MediaItem, MediaKind,
    OrphanedAppEntry, OutdatedPackage, OutdatedReport, RemnantConfidence, RemnantKind,
    StartupBackend, StartupEntry, collect_hidden_space_insights, collect_outdated_packages,
    find_app_remnants, find_broken_and_mismatched_files, find_duplicates, find_empty_and_broken,
    find_large_old_files, find_media_duplicates, find_orphaned_app_data,
    is_personal_user_data_remnant, list_installed_apps, list_startup_entries,
    official_uninstaller_warning, scan_config_references, scan_disk_tree, set_startup_enabled,
};
use broomie_cleaners::dev::docker::{
    DOCKER_SYSTEM_PRUNE_ID, PODMAN_SYSTEM_PRUNE_ID, conflicting_prune_item_ids,
};
use broomie_cleaners::{
    CleanItem, CleanMethod, CleanerCategory, CleanerProgress, CleanerRegistry,
    ProjectActivityStatus, RiskLevel, ScanContext, ScanFilter, cargo_sweep_items_for_target,
    scan_external_volume,
};
use broomie_monitor::{
    AgentNode, AgentReaper, AgentRole, AgentSignatures, AgentState, AgentTreeSnapshot,
    BatteryHealth, ClassifierThresholds, DiskSmartHealth, DiskStats, HardwareHealthSnapshot,
    IoTracker, JunkReport, OsTimerCommandRunner, ProcessSocketSummary, ReapAction, ReapReport,
    ResourceMonitor, ResourceSnapshot, SentinelStatus, SystemHealthScore, TimerStatus,
    TopProcessEntry, build_junk_report, capture_hot_dir_snapshots,
    compute_health_score_with_hardware, install_radar_timer, install_sentinel_service,
    radar_timer_status, sample_hardware_health, sample_process_network_connections,
    scan_agent_tree, sentinel_service_status, uninstall_radar_timer, uninstall_sentinel_service,
};
use broomie_platform::{
    DevToolchain, ElevationCredential, ElevationExecOutcome, ElevationPlan, ElevationRunner,
    ElevationTool, LinuxDistro, OsKind, PackageManager, PlatformProfile, PrivilegeLevel,
    ProcessInspector, ProcessSignaler, StandardPaths, SysProcessBackend, SystemElevationRunner,
};
use broomie_storage::{
    AuditRecord, DirGrowthRecord, ProcessWriteSummary, SentinelEventRecord, StorageDb,
};
use chrono::{Duration as ChronoDuration, Utc};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::autostart::{
    AutoStartBackend, AutoStartMode, AutoStartStatus, autostart_status, resolve_autostart_command,
    set_autostart,
};
use crate::config::{BroomieConfig, DeletionMode, ScanProfile};
use crate::diagnostics::{
    DiagnosticEntry, DiagnosticLevel, DiagnosticLogStore, global_diagnostics, read_recent_log_file,
};
use crate::error::BroomieError;
use crate::events::{
    CleanItemOutcome, CleanSummary, CoreBackend, CoreCommand, CoreEvent, ScanSummary,
};
use crate::hygiene::{
    hygiene_timer_status, install_hygiene_timer_with_runner, select_hygiene_items,
    uninstall_hygiene_timer, validate_hygiene_profile_name,
};
use crate::media_cache::StorageMediaHashCache;
use crate::optimizer::{
    OptimizationAction, OptimizationApplyResult, OptimizationCategory, OptimizationOutcome,
    OptimizationRecommendation, OptimizationRegistry, OptimizationReport, OptimizationRisk,
    OptimizationSeverity, OptimizationSummary, OptimizeContext, verify_sqlite_vacuum_safe_at_apply,
};
use crate::recovery_bridge::{execute_mock_recovery_command, execute_real_recovery_command};
use crate::safety::{
    DEFAULT_CLI_TIMEOUT, ELEVATION_TIMEOUT, ELEVATION_VALIDATE_TIMEOUT, SafetyGuard,
    clean_item_from_remnant, run_bounded_cli_command,
};
use crate::slim::{
    SlimExecutionOutcome, build_slim_execution_plan, execute_bundle_slim_with_runner,
    scan_universal_apps,
};
use crate::smart_care::{SmartCareApplyResult, SmartCareReport, filter_smart_care_safe_items};
use crate::touchid::{
    TouchIdStatus, build_touchid_elevation_plan, inspect_touchid_status, render_sudo_local_with_tid,
};
use crate::update::{
    UPDATE_CHECK_INTERVAL_SECS, UpdateApplyResult, UpdateCheckResult, UpdatePackage,
    apply_github_release_update_for_package, check_github_release_cached,
    check_github_release_for_package,
};

type MonitorReq = tokio::sync::oneshot::Sender<Result<ResourceSnapshot, BroomieError>>;

/// Production [`CoreBackend`] wiring `broomie-platform`, `broomie-storage`, `broomie-cleaners`,
/// `broomie-monitor`, `broomie-analyzer`, and [`SafetyGuard`].
pub struct RealCoreBackend {
    profile: PlatformProfile,
    paths: StandardPaths,
    config: RwLock<BroomieConfig>,
    config_save_lock: Arc<tokio::sync::Mutex<()>>,
    storage: Option<Arc<StorageDb>>,
    read_only: bool,
    registry: Arc<CleanerRegistry>,
    monitor_tx: Mutex<Option<std::sync::mpsc::Sender<MonitorReq>>>,
    io_tracker: Arc<Mutex<IoTracker>>,
    inspector: Arc<dyn ProcessInspector>,
    signaler: Arc<dyn ProcessSignaler>,
    elevation_runner: Arc<dyn ElevationRunner>,
    guard: SafetyGuard,
}

impl RealCoreBackend {
    /// Initializes a live [`RealCoreBackend`] using resolved OS paths, detected platform profile,
    /// persisted `config.toml`, and `telemetry.db`.
    pub fn new() -> Result<Self, BroomieError> {
        let paths = StandardPaths::resolve()?;
        let profile = PlatformProfile::detect();
        let config = BroomieConfig::load_or_default(&paths)?;
        let storage = StorageDb::open(&paths.broomie_telemetry_db())?;
        Self::with_context(profile, paths, config, Some(storage))
    }

    /// Initializes a strict read-only [`RealCoreBackend`] (for `broomie mcp`) that never creates
    /// or writes to `telemetry.db` or records process write samples.
    pub fn new_read_only() -> Result<Self, BroomieError> {
        let paths = StandardPaths::resolve()?;
        Self::new_read_only_with_paths(paths)
    }

    /// Initializes a strict read-only [`RealCoreBackend`] using explicit [`StandardPaths`]
    /// (never creates or writes to `telemetry.db` or records process write samples).
    pub fn new_read_only_with_paths(paths: StandardPaths) -> Result<Self, BroomieError> {
        let profile = PlatformProfile::detect();
        let config = BroomieConfig::load_or_default(&paths)?;
        let storage = StorageDb::open_read_only(&paths.broomie_telemetry_db())?;
        Ok(Self::with_context(profile, paths, config, storage)?.with_read_only(true))
    }

    /// Constructs a [`RealCoreBackend`] with explicit context (useful for isolated tests).
    pub fn with_context(
        profile: PlatformProfile,
        paths: StandardPaths,
        config: BroomieConfig,
        storage: Option<StorageDb>,
    ) -> Result<Self, BroomieError> {
        let registry = Arc::new(CleanerRegistry::with_builtins(&paths)?);
        let guard = SafetyGuard::new(&paths, profile.privilege);
        let sys = Arc::new(SysProcessBackend::new());
        Ok(Self {
            profile,
            paths,
            config: RwLock::new(config),
            config_save_lock: Arc::new(tokio::sync::Mutex::new(())),
            storage: storage.map(Arc::new),
            read_only: false,
            registry,
            monitor_tx: Mutex::new(None),
            io_tracker: Arc::new(Mutex::new(IoTracker::new())),
            inspector: sys.clone(),
            signaler: sys,
            elevation_runner: Arc::new(SystemElevationRunner),
            guard,
        })
    }

    /// Marks this backend as read-only, disabling telemetry writes on `SampleResources`.
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Overrides the elevation runner (e.g. with [`broomie_platform::MockElevationRunner`]).
    pub fn with_elevation_runner(mut self, runner: Arc<dyn ElevationRunner>) -> Self {
        self.elevation_runner = runner;
        self
    }

    fn reset_monitor_sender(&self) {
        if let Ok(mut guard) = self.monitor_tx.lock() {
            *guard = None;
        }
    }

    fn ensure_monitor_sender(&self) -> Result<std::sync::mpsc::Sender<MonitorReq>, BroomieError> {
        let mut guard = self
            .monitor_tx
            .lock()
            .map_err(|_| BroomieError::Other("monitor channel mutex poisoned".to_string()))?;
        if let Some(tx) = guard.as_ref() {
            return Ok(tx.clone());
        }

        // `ResourceMonitor` owns `sysinfo::Gpus` (which holds a `!Send` NVML handle on Linux),
        // so it lives exclusively on a dedicated worker thread.
        let (tx, rx) = std::sync::mpsc::channel::<MonitorReq>();
        std::thread::Builder::new()
            .name("broomie-resource-monitor".to_string())
            .spawn(move || {
                let mut monitor: Option<ResourceMonitor> = None;
                while let Ok(reply) = rx.recv() {
                    let res = match monitor.as_mut() {
                        Some(m) => Ok(m.sample()),
                        None => match ResourceMonitor::new() {
                            Ok(mut m) => {
                                let snap = m.sample();
                                monitor = Some(m);
                                Ok(snap)
                            }
                            Err(err) => Err(BroomieError::Monitor(err)),
                        },
                    };
                    if reply.send(res).is_err() {
                        tracing::debug!("resource monitor caller dropped before reply");
                    }
                }
            })?;
        *guard = Some(tx.clone());
        Ok(tx)
    }

    /// Overrides the process inspector and signaler (e.g. with [`broomie_platform::MockProcessBackend`]).
    pub fn with_process_backends(
        mut self,
        inspector: Arc<dyn ProcessInspector>,
        signaler: Arc<dyn ProcessSignaler>,
    ) -> Self {
        self.inspector = inspector;
        self.signaler = signaler;
        self
    }

    /// Returns a reference to the backing [`StorageDb`], if configured.
    pub fn storage(&self) -> Option<&StorageDb> {
        self.storage.as_deref()
    }

    /// Returns a cloned handle to the writable backing [`StorageDb`], if configured and not read-only.
    pub(crate) fn storage_arc(&self) -> Option<Arc<StorageDb>> {
        if self.read_only {
            None
        } else {
            self.storage.clone()
        }
    }

    /// Returns a reference to the [`SafetyGuard`].
    pub fn safety_guard(&self) -> &SafetyGuard {
        &self.guard
    }

    fn read_config(&self) -> BroomieConfig {
        self.config.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn write_config(&self, new_cfg: BroomieConfig) {
        if let Ok(mut guard) = self.config.write() {
            *guard = new_cfg;
        }
    }

    fn scan_params(profile: ScanProfile, filter: Option<ScanFilter>) -> (ScanFilter, bool) {
        match filter {
            Some(f) => {
                let scan_home = profile != ScanProfile::Quick
                    || f.categories
                        .as_ref()
                        .is_none_or(|cats| cats.contains(&CleanerCategory::DevProject));
                (f, scan_home)
            }
            None => match profile {
                ScanProfile::Quick => (
                    ScanFilter {
                        categories: Some(vec![
                            CleanerCategory::System,
                            CleanerCategory::Browser,
                            CleanerCategory::App,
                            CleanerCategory::Privacy,
                        ]),
                        only_ids: None,
                        include_elevation_locked: true,
                    },
                    false,
                ),
                ScanProfile::Dev => (
                    ScanFilter {
                        categories: Some(vec![
                            CleanerCategory::DevGlobal,
                            CleanerCategory::DevProject,
                            CleanerCategory::AiAgent,
                        ]),
                        only_ids: None,
                        include_elevation_locked: false,
                    },
                    true,
                ),
                ScanProfile::Deep => (
                    ScanFilter {
                        categories: None,
                        only_ids: None,
                        include_elevation_locked: true,
                    },
                    true,
                ),
            },
        }
    }

    async fn emit(events: &mpsc::Sender<CoreEvent>, event: CoreEvent) {
        if let Err(err) = events.send(event).await {
            tracing::debug!(%err, "core event receiver dropped");
        }
    }

    pub(crate) async fn sample_resources_snapshot(&self) -> Result<ResourceSnapshot, BroomieError> {
        let tx = self.ensure_monitor_sender()?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let reply_rx = match tx.send(reply_tx) {
            Ok(()) => reply_rx,
            Err(send_err) => {
                self.reset_monitor_sender();
                let fresh_tx = self.ensure_monitor_sender()?;
                let (retry_tx, retry_rx) = tokio::sync::oneshot::channel();
                drop(send_err);
                fresh_tx.send(retry_tx).map_err(|_| {
                    BroomieError::Other("resource monitor worker thread terminated".to_string())
                })?;
                retry_rx
            }
        };

        let snapshot = reply_rx.await.map_err(|_| {
            BroomieError::Other("resource monitor reply channel closed".to_string())
        })??;

        let tracker_arc = self.io_tracker.clone();
        let inspector = self.inspector.clone();
        let storage = self.storage.clone();
        if !self.read_only
            && let Some(db) = storage
            && let Err(err) = tokio::task::spawn_blocking(move || {
                if let Ok(procs) = inspector.list_processes_light()
                    && let Ok(mut tracker) = tracker_arc.lock()
                {
                    let samples = tracker.tick(&procs);
                    if !samples.is_empty()
                        && let Err(err) = db.record_process_write_samples(&samples)
                    {
                        tracing::debug!(%err, "failed to record process write samples");
                    }
                }
            })
            .await
        {
            tracing::debug!(%err, "io tracker task join error");
        }

        Ok(snapshot)
    }

    async fn count_agent_anomalies(&self) -> usize {
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let inspector = self.inspector.clone();
        match tokio::task::spawn_blocking(move || -> Result<usize, BroomieError> {
            let sigs = AgentSignatures::load(&paths)?;
            let thresholds = ClassifierThresholds {
                runaway_cpu_percent: cfg.runaway_cpu_percent,
                runaway_rss_bytes: cfg.runaway_rss_mb.saturating_mul(1024 * 1024),
                min_runaway_age_secs: 60,
            };
            let snap = scan_agent_tree(inspector.as_ref(), &sigs, &thresholds)?;
            Ok(snap.zombie_count + snap.orphan_count + snap.runaway_count)
        })
        .await
        {
            Ok(Ok(count)) => count,
            Ok(Err(err)) => {
                tracing::debug!(%err, "agent anomaly scan unavailable");
                0
            }
            Err(err) => {
                tracing::debug!(%err, "agent anomaly scan join error");
                0
            }
        }
    }

    async fn sample_health_and_anomalies(&self) -> (Option<SystemHealthScore>, usize) {
        let (agent_anomalies, hw_res, snap_res) = tokio::join!(
            self.count_agent_anomalies(),
            tokio::task::spawn_blocking(sample_hardware_health),
            self.sample_resources_snapshot(),
        );
        let hw = hw_res.ok();
        let health = match snap_res {
            Ok(snap) => Some(compute_health_score_with_hardware(
                &snap,
                agent_anomalies,
                hw.as_ref(),
            )),
            Err(err) => {
                tracing::debug!(%err, "resource monitor unavailable while sampling health score");
                None
            }
        };
        (health, agent_anomalies)
    }

    async fn run_clean_with_progress(
        &self,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
        events: &mpsc::Sender<CoreEvent>,
        cancel: &CancellationToken,
    ) -> Result<CleanSummary, BroomieError> {
        let guard = self.guard.clone();
        let inspector = self.inspector.clone();
        let storage = self.storage.clone();
        let cancel_bg = cancel.clone();
        let events_bg = events.clone();

        tokio::task::spawn_blocking(move || {
            guard.execute_clean_with_progress(
                &items,
                mode,
                allow_active,
                inspector.as_ref(),
                storage.as_deref(),
                &cancel_bg,
                Some(&|completed, total, freed_bytes| {
                    if let Err(err) = events_bg.try_send(CoreEvent::CleanProgress {
                        completed,
                        total,
                        freed_bytes,
                    }) {
                        tracing::trace!(%err, "clean progress event dropped");
                    }
                }),
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("clean task join error: {e}")))?
    }
}

#[async_trait]
impl CoreBackend for RealCoreBackend {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        match cmd {
            CoreCommand::DetectPlatform => {
                Self::emit(&events, CoreEvent::PlatformDetected(self.profile.clone())).await;
                Ok(())
            }

            CoreCommand::ScanCleaners {
                profile,
                filter,
                idle_days_override,
                include_recent_projects,
                sweep_days,
            } => {
                let started = Instant::now();
                let cfg = self.read_config();
                let idle_days = idle_days_override.unwrap_or(cfg.idle_days);
                let (effective_filter, scan_home_projects) = Self::scan_params(profile, filter);

                let (prog_tx, mut prog_rx) = mpsc::unbounded_channel::<CleanerProgress>();
                let events_fwd = events.clone();
                let forwarder = tokio::spawn(async move {
                    while let Some(prog) = prog_rx.recv().await {
                        if events_fwd
                            .send(CoreEvent::ScanProgress {
                                module_id: prog.module_id,
                                scanned_files: prog.scanned_files,
                                found_bytes: prog.found_bytes,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });

                let mut items = {
                    let ctx = ScanContext {
                        profile: &self.profile,
                        paths: &self.paths,
                        inspector: self.inspector.as_ref(),
                        idle_days_threshold: idle_days,
                        excludes: &cfg.excludes,
                        whitelist_domains: &cfg.whitelist_domains,
                        scan_home_projects,
                        include_recent_projects,
                        progress_tx: Some(prog_tx),
                    };
                    self.registry
                        .scan_all(&ctx, &effective_filter, &cancel)
                        .await?
                };

                if let Err(err) = forwarder.await {
                    tracing::debug!(%err, "scan progress forwarder ended unexpectedly");
                }

                if let Some(max_age_days) = sweep_days {
                    let rust_roots = collect_rust_roots_with_active_pids(&items);
                    items.retain(|i| i.cleaner_id != "dev.rust.sweep");
                    if !rust_roots.is_empty() {
                        let guard = self.guard.clone();
                        let excludes = cfg.excludes.clone();
                        let sweep_items = tokio::task::spawn_blocking(move || {
                            let mut collected = Vec::new();
                            for (root, active_pids) in rust_roots {
                                for mut sweep_item in
                                    cargo_sweep_items_for_target(&root, max_age_days)
                                {
                                    if guard.is_protected_path(&sweep_item.path)
                                        || is_path_excluded(&sweep_item.path, &excludes)
                                    {
                                        continue;
                                    }
                                    if !active_pids.is_empty() {
                                        sweep_item.active_pids = active_pids.clone();
                                        sweep_item.selected_by_default = false;
                                        sweep_item.activity = Some(ProjectActivityStatus::Active {
                                            pids: active_pids.clone(),
                                        });
                                        let note = format!(
                                            "Active build process detected (PIDs: {:?})",
                                            active_pids
                                        );
                                        sweep_item.notes = Some(match sweep_item.notes {
                                            Some(existing) => format!("{existing}; {note}"),
                                            None => note,
                                        });
                                    }
                                    collected.push(sweep_item);
                                }
                            }
                            collected
                        })
                        .await
                        .map_err(|e| {
                            BroomieError::Other(format!("cargo sweep task join error: {e}"))
                        })?;

                        let mut seen: HashSet<(String, PathBuf)> = items
                            .iter()
                            .map(|i| (i.id.clone(), i.path.clone()))
                            .collect();
                        for sweep_item in sweep_items {
                            if seen.insert((sweep_item.id.clone(), sweep_item.path.clone())) {
                                items.push(sweep_item);
                            }
                        }
                    }
                }

                let (total_bytes, selected_bytes) = compute_scan_totals(&items);
                let duration_ms = started.elapsed().as_millis() as u64;

                Self::emit(
                    &events,
                    CoreEvent::ScanCompleted(ScanSummary {
                        profile,
                        items,
                        total_bytes,
                        selected_bytes,
                        duration_ms,
                    }),
                )
                .await;
                Ok(())
            }

            CoreCommand::CleanItems {
                items,
                mode,
                allow_active,
            } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let summary = self
                    .run_clean_with_progress(items, mode, allow_active, &events, &cancel)
                    .await?;
                Self::emit(&events, CoreEvent::CleanCompleted(summary)).await;
                Ok(())
            }

            CoreCommand::CleanItemsElevated {
                items,
                mode,
                allow_active,
                credential,
            } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }

                let guard = self.guard.clone();
                let elevation_runner = self.elevation_runner.clone();
                let inspector = self.inspector.clone();
                let storage = self.storage.clone();
                let cancel_bg = cancel.clone();
                let events_bg = events.clone();

                let res = tokio::task::spawn_blocking(move || {
                    guard.execute_clean_elevated_with_progress(
                        &items,
                        mode,
                        allow_active,
                        &credential,
                        elevation_runner.as_ref(),
                        inspector.as_ref(),
                        storage.as_deref(),
                        &cancel_bg,
                        Some(&|completed, total, freed_bytes| {
                            if let Err(err) = events_bg.try_send(CoreEvent::CleanProgress {
                                completed,
                                total,
                                freed_bytes,
                            }) {
                                tracing::trace!(%err, "clean progress event dropped");
                            }
                        }),
                    )
                })
                .await
                .map_err(|e| BroomieError::Other(format!("elevated clean task join error: {e}")))?;

                match res {
                    Ok(summary) => {
                        Self::emit(&events, CoreEvent::CleanCompleted(summary)).await;
                        Ok(())
                    }
                    Err(BroomieError::ElevationAuthFailed(msg)) => {
                        Self::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone())).await;
                        Err(BroomieError::ElevationAuthFailed(msg))
                    }
                    Err(err) => Err(err),
                }
            }

            CoreCommand::RecordElevatedAudit {
                item,
                outcome,
                error,
            } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                if let Some(db) = self.storage.clone() {
                    tokio::task::spawn_blocking(move || -> Result<(), BroomieError> {
                        let record = AuditRecord {
                            id: None,
                            session_id: format!("elevated-{}", Utc::now().timestamp_millis()),
                            timestamp: Utc::now(),
                            cleaner_id: item.cleaner_id,
                            path: item.path.to_string_lossy().into_owned(),
                            size_bytes: item.size_bytes,
                            deletion_mode: "Elevated".to_string(),
                            risk_level: format!("{:?}", item.risk),
                            outcome,
                            error_msg: error,
                        };
                        db.record_audit(&record)?;
                        Ok(())
                    })
                    .await
                    .map_err(|e| BroomieError::Other(format!("audit task join error: {e}")))??;
                }
                Ok(())
            }

            CoreCommand::SampleResources => {
                let snapshot = self.sample_resources_snapshot().await?;
                Self::emit(&events, CoreEvent::ResourceTick(snapshot)).await;
                Ok(())
            }

            CoreCommand::ScanAgents => {
                let cfg = self.read_config();
                let paths = self.paths.clone();
                let inspector = self.inspector.clone();
                let snapshot = tokio::task::spawn_blocking(
                    move || -> Result<AgentTreeSnapshot, BroomieError> {
                        let sigs = AgentSignatures::load(&paths)?;
                        let thresholds = ClassifierThresholds {
                            runaway_cpu_percent: cfg.runaway_cpu_percent,
                            runaway_rss_bytes: cfg.runaway_rss_mb.saturating_mul(1024 * 1024),
                            min_runaway_age_secs: 60,
                        };
                        Ok(scan_agent_tree(inspector.as_ref(), &sigs, &thresholds)?)
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("scan agents join error: {e}")))??;
                Self::emit(&events, CoreEvent::AgentTick(snapshot)).await;
                Ok(())
            }

            CoreCommand::ReapAgents { action, dry_run } => {
                if self.read_only && !dry_run {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let cfg = self.read_config();
                let paths = self.paths.clone();
                let inspector = self.inspector.clone();
                let signaler = self.signaler.clone();

                let report =
                    tokio::task::spawn_blocking(move || -> Result<ReapReport, BroomieError> {
                        let sigs = AgentSignatures::load(&paths)?;
                        let thresholds = ClassifierThresholds {
                            runaway_cpu_percent: cfg.runaway_cpu_percent,
                            runaway_rss_bytes: cfg.runaway_rss_mb.saturating_mul(1024 * 1024),
                            min_runaway_age_secs: 60,
                        };
                        let snapshot = scan_agent_tree(inspector.as_ref(), &sigs, &thresholds)?;
                        let reaper = AgentReaper::default();
                        Ok(reaper.execute(
                            &action,
                            &snapshot,
                            inspector.as_ref(),
                            signaler.as_ref(),
                            dry_run,
                        )?)
                    })
                    .await
                    .map_err(|e| BroomieError::Other(format!("reap task join error: {e}")))??;

                Self::emit(&events, CoreEvent::AgentsReaped(report)).await;
                Ok(())
            }

            CoreCommand::ScanDisk { root, max_depth } => {
                let cancel_bg = cancel.clone();
                let tree = tokio::task::spawn_blocking(move || {
                    scan_disk_tree(&root, max_depth, &cancel_bg)
                })
                .await
                .map_err(|e| BroomieError::Other(format!("disk scan join error: {e}")))??;
                Self::emit(&events, CoreEvent::DiskTreeReady(tree)).await;
                Ok(())
            }

            CoreCommand::ListHiddenSpaceInsights => {
                let paths = self.paths.clone();
                let insights =
                    tokio::task::spawn_blocking(move || collect_hidden_space_insights(&paths))
                        .await
                        .map_err(|e| {
                            BroomieError::Other(format!("hidden space insights join error: {e}"))
                        })?;
                Self::emit(&events, CoreEvent::HiddenSpaceInsightsReady(insights)).await;
                Ok(())
            }

            CoreCommand::FindLargeOld { root, filter } => {
                let cancel_bg = cancel.clone();
                let entries = tokio::task::spawn_blocking(move || {
                    find_large_old_files(&root, &filter, &cancel_bg)
                })
                .await
                .map_err(|e| BroomieError::Other(format!("large/old join error: {e}")))??;
                Self::emit(&events, CoreEvent::LargeOldReady(entries)).await;
                Ok(())
            }

            CoreCommand::FindDuplicates {
                root,
                min_size_bytes,
                include_empty_broken,
            } => {
                let cancel_bg = cancel.clone();
                let (duplicates, hygiene) = tokio::task::spawn_blocking(
                    move || -> Result<(DuplicateReport, HygieneScanReport), BroomieError> {
                        let dupes = find_duplicates(&root, min_size_bytes, &cancel_bg)?;
                        let hyg = if include_empty_broken {
                            find_empty_and_broken(&root, &cancel_bg)?
                        } else {
                            HygieneScanReport::default()
                        };
                        Ok((dupes, hyg))
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("duplicates join error: {e}")))??;

                Self::emit(
                    &events,
                    CoreEvent::DuplicatesReady {
                        duplicates,
                        hygiene,
                    },
                )
                .await;
                Ok(())
            }

            CoreCommand::FindMediaDuplicates {
                root,
                max_hamming_distance,
                include_video,
            } => {
                let existing_storage = self.storage.clone();
                let read_only = self.read_only;
                let db_path = self.paths.broomie_telemetry_db();
                let cancel_bg = cancel.clone();
                let report = tokio::task::spawn_blocking(
                    move || -> Result<MediaDuplicateReport, BroomieError> {
                        let storage = if let Some(db) = existing_storage {
                            Some(db)
                        } else if read_only {
                            StorageDb::open_read_only(&db_path)?.map(Arc::new)
                        } else {
                            Some(Arc::new(StorageDb::open(&db_path)?))
                        };
                        let cache = StorageMediaHashCache::new(storage, read_only);
                        Ok(find_media_duplicates(
                            &root,
                            max_hamming_distance,
                            include_video,
                            Some(&cache),
                            &cancel_bg,
                        )?)
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("media duplicates join error: {e}")))??;

                Self::emit(&events, CoreEvent::MediaDuplicatesReady(report)).await;
                Ok(())
            }

            CoreCommand::ScanBrokenFiles {
                root,
                check_bad_extensions,
            } => {
                let cancel_bg = cancel.clone();
                let report = tokio::task::spawn_blocking(
                    move || -> Result<BrokenFilesReport, BroomieError> {
                        Ok(find_broken_and_mismatched_files(
                            &root,
                            check_bad_extensions,
                            &cancel_bg,
                        )?)
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("broken files join error: {e}")))??;

                Self::emit(&events, CoreEvent::BrokenFilesReady(report)).await;
                Ok(())
            }

            CoreCommand::ListSentinelEvents { limit } => {
                let existing_storage = self.storage.clone();
                let db_path = self.paths.broomie_telemetry_db();
                let sentinel_events = tokio::task::spawn_blocking(
                    move || -> Result<Vec<SentinelEventRecord>, BroomieError> {
                        let storage = if let Some(db) = existing_storage {
                            Some(db)
                        } else {
                            StorageDb::open_read_only(&db_path)?.map(Arc::new)
                        };
                        if let Some(db) = storage {
                            Ok(db.list_sentinel_events(limit)?)
                        } else {
                            Ok(Vec::new())
                        }
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("sentinel events join error: {e}")))??;
                Self::emit(&events, CoreEvent::SentinelEventsReady(sentinel_events)).await;
                Ok(())
            }

            CoreCommand::SentinelStatus => {
                let paths = self.paths.clone();
                let status = tokio::task::spawn_blocking(move || sentinel_service_status(&paths))
                    .await
                    .map_err(|e| BroomieError::Other(format!("sentinel status join error: {e}")))?;
                Self::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
                Ok(())
            }

            CoreCommand::InstallSentinelService => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let paths = self.paths.clone();
                let status =
                    tokio::task::spawn_blocking(move || -> Result<SentinelStatus, BroomieError> {
                        let exe =
                            std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie"));
                        Ok(install_sentinel_service(
                            &paths,
                            &exe,
                            &OsTimerCommandRunner,
                        )?)
                    })
                    .await
                    .map_err(|e| {
                        BroomieError::Other(format!("install sentinel join error: {e}"))
                    })??;
                Self::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
                Ok(())
            }

            CoreCommand::UninstallSentinelService => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let paths = self.paths.clone();
                let status =
                    tokio::task::spawn_blocking(move || -> Result<SentinelStatus, BroomieError> {
                        Ok(uninstall_sentinel_service(&paths, &OsTimerCommandRunner)?)
                    })
                    .await
                    .map_err(|e| {
                        BroomieError::Other(format!("uninstall sentinel join error: {e}"))
                    })??;
                Self::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
                Ok(())
            }

            CoreCommand::TakeJunkSnapshot => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let paths = self.paths.clone();
                let profile = self.profile.clone();
                let storage = self.storage.clone();

                let count = tokio::task::spawn_blocking(move || -> Result<usize, BroomieError> {
                    let snapshots = capture_hot_dir_snapshots(&paths, &profile);
                    let count = snapshots.len();
                    if let Some(db) = storage.as_deref() {
                        let session_id = format!("radar-{}", Utc::now().timestamp_millis());
                        db.record_dir_snapshots(&session_id, Utc::now(), &snapshots)?;
                    }
                    Ok(count)
                })
                .await
                .map_err(|e| BroomieError::Other(format!("snapshot join error: {e}")))??;

                Self::emit(&events, CoreEvent::JunkSnapshotSaved { count }).await;
                Ok(())
            }

            CoreCommand::GenerateJunkReport { since_hours } => {
                let since = safe_since_timestamp(since_hours);
                let report = if let Some(db) = self.storage.clone() {
                    tokio::task::spawn_blocking(move || -> Result<JunkReport, BroomieError> {
                        Ok(build_junk_report(&db, since, 15)?)
                    })
                    .await
                    .map_err(|e| BroomieError::Other(format!("junk report join error: {e}")))??
                } else {
                    JunkReport {
                        generated_at: Utc::now(),
                        since,
                        top_writers: Vec::new(),
                        dir_growth: Vec::new(),
                        total_growth_bytes: 0,
                    }
                };
                Self::emit(&events, CoreEvent::JunkReportReady(report)).await;
                Ok(())
            }

            CoreCommand::InstallRadarTimer { interval_minutes } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let status =
                    tokio::task::spawn_blocking(move || -> Result<TimerStatus, BroomieError> {
                        let exe =
                            std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie"));
                        Ok(install_radar_timer(
                            interval_minutes,
                            &profile,
                            &paths,
                            &exe,
                            &OsTimerCommandRunner,
                        )?)
                    })
                    .await
                    .map_err(|e| BroomieError::Other(format!("install timer join error: {e}")))??;
                Self::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
                Ok(())
            }

            CoreCommand::UninstallRadarTimer => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let status =
                    tokio::task::spawn_blocking(move || -> Result<TimerStatus, BroomieError> {
                        Ok(uninstall_radar_timer(
                            &profile,
                            &paths,
                            &OsTimerCommandRunner,
                        )?)
                    })
                    .await
                    .map_err(|e| {
                        BroomieError::Other(format!("uninstall timer join error: {e}"))
                    })??;
                Self::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
                Ok(())
            }

            CoreCommand::ListAuditLogs { limit } => {
                let logs = if let Some(db) = self.storage.clone() {
                    tokio::task::spawn_blocking(
                        move || -> Result<Vec<AuditRecord>, BroomieError> {
                            Ok(db.list_audit_logs(limit)?)
                        },
                    )
                    .await
                    .map_err(|e| BroomieError::Other(format!("audit list join error: {e}")))??
                } else {
                    Vec::new()
                };
                Self::emit(&events, CoreEvent::AuditLogsReady(logs)).await;
                Ok(())
            }

            CoreCommand::ListDiagnosticLogs { limit } => {
                let effective_limit = limit.clamp(1, 500);
                let mut entries = global_diagnostics().snapshot();
                let log_path = self.paths.broomie_log_file();
                let persisted = tokio::task::spawn_blocking(move || {
                    if !log_path.exists() {
                        return Vec::new();
                    }
                    read_recent_log_file(&log_path, 500)
                        .into_iter()
                        .filter(|e| e.level >= DiagnosticLevel::Warn)
                        .map(|mut e| {
                            e.id = 0;
                            e
                        })
                        .collect::<Vec<DiagnosticEntry>>()
                })
                .await
                .map_err(|e| BroomieError::Other(format!("diagnostic list join error: {e}")))?;

                let mut seen: HashSet<(DiagnosticLevel, String, String)> = entries
                    .iter()
                    .map(|e| (e.level, e.source.clone(), e.message.clone()))
                    .collect();

                for entry in persisted {
                    let key = (entry.level, entry.source.clone(), entry.message.clone());
                    if seen.insert(key) {
                        entries.push(entry);
                    }
                }

                entries.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
                entries.truncate(effective_limit);

                Self::emit(&events, CoreEvent::DiagnosticLogsReady(entries)).await;
                Ok(())
            }

            CoreCommand::ListStartup => {
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let entries = tokio::task::spawn_blocking(
                    move || -> Result<Vec<StartupEntry>, BroomieError> {
                        Ok(list_startup_entries(&profile, &paths)?)
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("list startup join error: {e}")))??;
                Self::emit(&events, CoreEvent::StartupListReady(entries)).await;
                Ok(())
            }

            CoreCommand::SetStartupEnabled { entry, enabled } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let entry_id = entry.id.clone();
                tokio::task::spawn_blocking(move || -> Result<(), BroomieError> {
                    set_startup_enabled(&entry, enabled)?;
                    Ok(())
                })
                .await
                .map_err(|e| BroomieError::Other(format!("set startup join error: {e}")))??;
                Self::emit(
                    &events,
                    CoreEvent::StartupUpdated {
                        id: entry_id,
                        enabled,
                    },
                )
                .await;
                Ok(())
            }

            CoreCommand::GetAutoStartStatus => {
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let status =
                    tokio::task::spawn_blocking(move || autostart_status(&profile, &paths))
                        .await
                        .map_err(|e| {
                            BroomieError::Other(format!("get autostart status join error: {e}"))
                        })??;
                Self::emit(&events, CoreEvent::AutoStartStatusReady(status)).await;
                Ok(())
            }

            CoreCommand::SetAutoStart { enabled, mode } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let status = tokio::task::spawn_blocking(move || {
                    let current_exe =
                        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie"));
                    set_autostart(&profile, &paths, &current_exe, enabled, mode)
                })
                .await
                .map_err(|e| BroomieError::Other(format!("set autostart join error: {e}")))??;

                {
                    let _save_guard = self.config_save_lock.lock().await;
                    let mut cfg = self.read_config();
                    if cfg.start_with_system != status.enabled {
                        cfg.start_with_system = status.enabled;
                        self.write_config(cfg.clone());
                        let paths = self.paths.clone();
                        let save_res = tokio::task::spawn_blocking(move || cfg.save(&paths))
                            .await
                            .map_err(|e| {
                                BroomieError::Other(format!("save config join error: {e}"))
                            })
                            .and_then(|res| res);
                        if let Err(err) = save_res {
                            tracing::warn!(
                                %err,
                                "failed to persist start_with_system config after autostart update"
                            );
                        }
                    }
                }

                Self::emit(&events, CoreEvent::AutoStartStatusReady(status)).await;
                Ok(())
            }

            CoreCommand::ListInstalledApps => {
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let apps = tokio::task::spawn_blocking(
                    move || -> Result<Vec<InstalledApp>, BroomieError> {
                        Ok(list_installed_apps(&profile, &paths)?)
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("list apps join error: {e}")))??;
                Self::emit(
                    &events,
                    CoreEvent::UninstallerReady {
                        apps,
                        remnants: Vec::new(),
                    },
                )
                .await;
                Ok(())
            }

            CoreCommand::FindAppRemnants { app_filter } => {
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let (apps, remnants) = tokio::task::spawn_blocking(
                    move || -> Result<(Vec<InstalledApp>, Vec<AppRemnant>), BroomieError> {
                        let apps = list_installed_apps(&profile, &paths)?;
                        let remnants = find_app_remnants(&paths, &apps, app_filter.as_deref())?;
                        Ok((apps, remnants))
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("find remnants join error: {e}")))??;
                Self::emit(&events, CoreEvent::UninstallerReady { apps, remnants }).await;
                Ok(())
            }

            CoreCommand::UninstallApp {
                app_identifier,
                remnants_only,
                mode,
                keep_data,
            } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let guard = self.guard.clone();
                let inspector = self.inspector.clone();
                let storage = self.storage.clone();
                let cancel_bg = cancel.clone();
                let events_bg = events.clone();
                let app_id_for_task = app_identifier.clone();

                let (summary, refs, official_warning) = tokio::task::spawn_blocking(
                    move || -> Result<(CleanSummary, Vec<ConfigReference>, Option<String>), BroomieError> {
                        let apps = list_installed_apps(&profile, &paths)?;
                        let matched_app = apps.iter().find(|a| {
                            a.identifier.eq_ignore_ascii_case(&app_id_for_task)
                                || a.name.eq_ignore_ascii_case(&app_id_for_task)
                        });
                        let official_warning = matched_app
                            .and_then(|app| {
                                official_uninstaller_warning(&app.name, Some(&app.identifier))
                            })
                            .or_else(|| {
                                official_uninstaller_warning(
                                    &app_id_for_task,
                                    Some(&app_id_for_task),
                                )
                            })
                            .map(str::to_string);

                        let mut tokens = vec![app_id_for_task.clone()];
                        if let Some(app) = matched_app {
                            if !tokens.iter().any(|t| t.eq_ignore_ascii_case(&app.name)) {
                                tokens.push(app.name.clone());
                            }
                            if !tokens
                                .iter()
                                .any(|t| t.eq_ignore_ascii_case(&app.identifier))
                            {
                                tokens.push(app.identifier.clone());
                            }
                            if let Some(stem) = app
                                .install_path
                                .as_ref()
                                .and_then(|p| p.file_stem())
                                .and_then(|s| s.to_str())
                                && !tokens.iter().any(|t| t.eq_ignore_ascii_case(stem))
                            {
                                tokens.push(stem.to_string());
                            }
                        }

                        if let Some(ref warning) = official_warning
                            && !remnants_only
                            && mode != DeletionMode::DryRun
                        {
                            let target_path = matched_app
                                .and_then(|a| a.install_path.clone())
                                .unwrap_or_else(|| PathBuf::from(&app_id_for_task));
                            let session_id =
                                format!("uninstall-refused-{}", Utc::now().timestamp_millis());
                            if let Some(db) = storage.as_deref() {
                                let record = AuditRecord {
                                    id: None,
                                    session_id: session_id.clone(),
                                    timestamp: Utc::now(),
                                    cleaner_id: "uninstaller.app".to_string(),
                                    path: target_path.to_string_lossy().into_owned(),
                                    size_bytes: 0,
                                    deletion_mode: format!("{mode:?}"),
                                    risk_level: "Caution".to_string(),
                                    outcome: "Skipped".to_string(),
                                    error_msg: Some(warning.clone()),
                                };
                                db.record_audit(&record)?;
                            }
                            let summary = CleanSummary {
                                session_id,
                                mode,
                                freed_bytes: 0,
                                succeeded_count: 0,
                                failed_count: 0,
                                skipped_count: 1,
                                outcomes: vec![CleanItemOutcome {
                                    item_id: format!(
                                        "app.official_uninstaller:{app_id_for_task}"
                                    ),
                                    path: target_path,
                                    size_bytes: 0,
                                    outcome: "Skipped".to_string(),
                                    error: Some(warning.clone()),
                                }],
                            };
                            let refs = scan_config_references(&paths.home, &tokens);
                            return Ok((summary, refs, official_warning));
                        }

                        let remnants =
                            find_app_remnants(&paths, &apps, Some(app_id_for_task.as_str()))?;
                        let filtered_remnants: Vec<AppRemnant> = if keep_data {
                            remnants
                                .into_iter()
                                .filter(|r| !is_personal_user_data_remnant(&r.path, r.kind))
                                .collect()
                        } else {
                            remnants
                        };

                        let mut items: Vec<CleanItem> = filtered_remnants
                            .iter()
                            .map(clean_item_from_remnant)
                            .collect();

                        if !remnants_only
                            && let Some(app) = matched_app
                            && let Some(app_item) = build_app_uninstall_item(app, &profile, &paths)
                        {
                            items.push(app_item);
                        }

                        let summary = guard.execute_clean_with_progress(
                            &items,
                            mode,
                            false,
                            inspector.as_ref(),
                            storage.as_deref(),
                            &cancel_bg,
                            Some(&|completed, total, freed_bytes| {
                                if let Err(err) = events_bg.try_send(CoreEvent::CleanProgress {
                                    completed,
                                    total,
                                    freed_bytes,
                                }) {
                                    tracing::trace!(%err, "clean progress event dropped");
                                }
                            }),
                        )?;
                        let refs = scan_config_references(&paths.home, &tokens);
                        Ok((summary, refs, official_warning))
                    },
                )
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("uninstall task join error: {e}"))
                })??;

                Self::emit(&events, CoreEvent::CleanCompleted(summary)).await;
                Self::emit(
                    &events,
                    CoreEvent::UninstallConfigRefsReady {
                        app_identifier,
                        refs,
                        official_warning,
                    },
                )
                .await;
                Ok(())
            }

            CoreCommand::ScanOrphanedAppData => {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let entries = tokio::task::spawn_blocking(
                    move || -> Result<Vec<OrphanedAppEntry>, BroomieError> {
                        let apps = list_installed_apps(&profile, &paths)?;
                        Ok(find_orphaned_app_data(&profile, &paths, &apps))
                    },
                )
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("scan orphaned app data join error: {e}"))
                })??;
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                Self::emit(&events, CoreEvent::OrphanedAppDataReady(entries)).await;
                Ok(())
            }

            CoreCommand::ScanOutdatedPackages => {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                let profile = self.profile.clone();
                let cancel_bg = cancel.clone();
                let report = tokio::task::spawn_blocking(move || {
                    collect_outdated_packages(&profile, &cancel_bg)
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("scan outdated packages join error: {e}"))
                })?;
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                Self::emit(&events, CoreEvent::OutdatedPackagesReady(report)).await;
                Ok(())
            }

            CoreCommand::SampleHardwareHealth => {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                let snapshot = tokio::task::spawn_blocking(sample_hardware_health)
                    .await
                    .map_err(|e| {
                        BroomieError::Other(format!("sample hardware health join error: {e}"))
                    })?;
                Self::emit(&events, CoreEvent::HardwareHealthReady(snapshot)).await;
                Ok(())
            }

            CoreCommand::SampleProcessNetwork { top } => {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                let inspector = self.inspector.clone();
                let summaries = tokio::task::spawn_blocking(move || {
                    sample_process_network_connections(inspector.as_ref(), top)
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("sample process network join error: {e}"))
                })?;
                Self::emit(&events, CoreEvent::ProcessNetworkReady(summaries)).await;
                Ok(())
            }

            CoreCommand::ScanOptimizations => {
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let report = tokio::task::spawn_blocking(move || {
                    let ctx = OptimizeContext {
                        profile: &profile,
                        paths: &paths,
                    };
                    OptimizationRegistry::with_builtins().scan(&ctx)
                })
                .await
                .map_err(|e| BroomieError::Other(format!("optimization scan join error: {e}")))?;
                Self::emit(&events, CoreEvent::OptimizationsReady(report)).await;
                Ok(())
            }

            CoreCommand::ApplyOptimization {
                recommendation,
                dry_run,
                credential,
            } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }

                if matches!(recommendation.action, OptimizationAction::Advisory { .. }) {
                    let result = OptimizationApplyResult {
                        id: recommendation.id,
                        title: recommendation.title,
                        outcome: OptimizationOutcome::Attention,
                        detail: "Advisory optimization requires manual steps; not executed automatically."
                            .to_string(),
                        dry_run,
                    };
                    Self::emit(&events, CoreEvent::OptimizationApplied(result)).await;
                    return Ok(());
                }

                let profile = self.profile.clone();
                let storage = self.storage.clone();
                let elevation_runner = self.elevation_runner.clone();
                let inspector = self.inspector.clone();
                let guard = self.guard.clone();
                let cancel_bg = cancel.clone();

                let res = tokio::task::spawn_blocking(
                    move || -> Result<OptimizationApplyResult, BroomieError> {
                        execute_optimization_command(
                            &recommendation,
                            dry_run,
                            &credential,
                            profile.privilege,
                            elevation_runner.as_ref(),
                            inspector.as_ref(),
                            &guard,
                            storage.as_deref(),
                            &cancel_bg,
                        )
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("apply optimization join error: {e}")))?;

                match res {
                    Ok(result) => {
                        Self::emit(&events, CoreEvent::OptimizationApplied(result)).await;
                        Ok(())
                    }
                    Err(BroomieError::ElevationAuthFailed(msg)) => {
                        Self::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone())).await;
                        Err(BroomieError::ElevationAuthFailed(msg))
                    }
                    Err(err) => Err(err),
                }
            }

            CoreCommand::RunSmartCareScan => {
                let started = Instant::now();
                let cfg = self.read_config();
                let (pre_health, agent_anomalies) = self.sample_health_and_anomalies().await;

                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }

                let effective_filter = ScanFilter {
                    categories: None,
                    only_ids: None,
                    include_elevation_locked: true,
                };
                let all_items = {
                    let ctx = ScanContext {
                        profile: &self.profile,
                        paths: &self.paths,
                        inspector: self.inspector.as_ref(),
                        idle_days_threshold: cfg.idle_days,
                        excludes: &cfg.excludes,
                        whitelist_domains: &cfg.whitelist_domains,
                        scan_home_projects: false,
                        include_recent_projects: false,
                        progress_tx: None,
                    };
                    self.registry
                        .scan_all(&ctx, &effective_filter, &cancel)
                        .await?
                };
                let (safe_clean_items, skipped_non_safe_count) =
                    filter_smart_care_safe_items(&all_items);
                let (safe_reclaimable_bytes, _) = compute_scan_totals(&safe_clean_items);

                let profile_for_opt = self.profile.clone();
                let paths_for_opt = self.paths.clone();
                let optimizations = tokio::task::spawn_blocking(move || {
                    let ctx = OptimizeContext {
                        profile: &profile_for_opt,
                        paths: &paths_for_opt,
                    };
                    OptimizationRegistry::with_builtins().scan(&ctx)
                })
                .await
                .map_err(|e| BroomieError::Other(format!("smart care opt join error: {e}")))?;

                let cache_dir = self.paths.cache_dir.clone();
                let cancel_hyg = cancel.clone();
                let hygiene_count = tokio::task::spawn_blocking(move || {
                    if !cache_dir.is_dir() {
                        return Ok(0usize);
                    }
                    match find_empty_and_broken(&cache_dir, &cancel_hyg) {
                        Ok(hyg) => Ok(hyg.empty_dirs.len() + hyg.broken_symlinks.len()),
                        Err(broomie_analyzer::AnalyzerError::Cancelled) => {
                            Err(BroomieError::Cancelled)
                        }
                        Err(err) => {
                            tracing::debug!(%err, "smart care hygiene check unavailable");
                            Ok(0)
                        }
                    }
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("smart care hygiene join error: {e}"))
                })??;

                let duration_ms = started.elapsed().as_millis() as u64;
                Self::emit(
                    &events,
                    CoreEvent::SmartCareReady(SmartCareReport {
                        pre_health,
                        safe_clean_items,
                        safe_reclaimable_bytes,
                        skipped_non_safe_count,
                        optimizations,
                        agent_anomalies,
                        hygiene_count,
                        duration_ms,
                    }),
                )
                .await;
                Ok(())
            }

            CoreCommand::ApplySmartCareSafe { items, dry_run } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let (safe_items, skipped_non_safe_or_elevated) =
                    filter_smart_care_safe_items(&items);
                let mode = if dry_run {
                    DeletionMode::DryRun
                } else {
                    DeletionMode::Trash
                };
                let clean_summary = self
                    .run_clean_with_progress(safe_items, mode, false, &events, &cancel)
                    .await?;
                let (post_health, _) = self.sample_health_and_anomalies().await;
                Self::emit(
                    &events,
                    CoreEvent::SmartCareApplied(SmartCareApplyResult {
                        clean_summary,
                        skipped_non_safe_or_elevated,
                        post_health,
                        dry_run,
                    }),
                )
                .await;
                Ok(())
            }

            CoreCommand::RunHygieneProfile {
                profile_name,
                dry_run,
            } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                validate_hygiene_profile_name(&profile_name)?;
                let cfg = self.read_config();
                let hygiene_profile = cfg
                    .hygiene_profiles
                    .iter()
                    .find(|p| p.name == profile_name)
                    .cloned()
                    .ok_or_else(|| {
                        BroomieError::NotFound(format!(
                            "hygiene profile `{profile_name}` not found"
                        ))
                    })?;

                if !hygiene_profile.enabled && !dry_run {
                    return Err(BroomieError::Other(format!(
                        "hygiene profile `{profile_name}` is disabled; enable it in config (`enabled = true`) or pass `dry_run = true` to simulate"
                    )));
                }

                let scan_home_projects = hygiene_profile
                    .categories
                    .contains(&CleanerCategory::DevProject);
                let filter = ScanFilter {
                    categories: Some(hygiene_profile.categories.clone()),
                    only_ids: None,
                    include_elevation_locked: false,
                };
                let scanned = {
                    let ctx = ScanContext {
                        profile: &self.profile,
                        paths: &self.paths,
                        inspector: self.inspector.as_ref(),
                        idle_days_threshold: cfg.idle_days,
                        excludes: &cfg.excludes,
                        whitelist_domains: &cfg.whitelist_domains,
                        scan_home_projects,
                        include_recent_projects: false,
                        progress_tx: None,
                    };
                    self.registry.scan_all(&ctx, &filter, &cancel).await?
                };
                let selected = select_hygiene_items(&scanned, &hygiene_profile);
                let mode = if dry_run || hygiene_profile.dry_run_only {
                    DeletionMode::DryRun
                } else {
                    DeletionMode::Trash
                };
                let summary = self
                    .run_clean_with_progress(selected, mode, false, &events, &cancel)
                    .await?;
                Self::emit(
                    &events,
                    CoreEvent::HygieneProfileCompleted {
                        profile_name,
                        summary,
                    },
                )
                .await;
                Ok(())
            }

            CoreCommand::RadarTimerStatus => {
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let status =
                    tokio::task::spawn_blocking(move || radar_timer_status(&profile, &paths))
                        .await
                        .map_err(|e| {
                            BroomieError::Other(format!("radar timer status join error: {e}"))
                        })?;
                Self::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
                Ok(())
            }

            CoreCommand::AcknowledgeSentinelEvent { id } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let existing_storage = self.storage.clone();
                let db_path = self.paths.broomie_telemetry_db();
                let updated = tokio::task::spawn_blocking(move || -> Result<bool, BroomieError> {
                    let db = if let Some(existing) = existing_storage {
                        existing
                    } else {
                        Arc::new(StorageDb::open(&db_path)?)
                    };
                    Ok(db.acknowledge_sentinel_event(id)?)
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("acknowledge sentinel event join error: {e}"))
                })??;
                if !updated {
                    return Err(BroomieError::NotFound(format!("sentinel event {id}")));
                }
                Self::emit(&events, CoreEvent::SentinelEventAcknowledged { id }).await;
                Ok(())
            }

            CoreCommand::HygieneTimerStatus { profile_name } => {
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let name_for_task = profile_name.clone();
                let status = tokio::task::spawn_blocking(move || {
                    hygiene_timer_status(&profile, &paths, &name_for_task)
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("hygiene timer status join error: {e}"))
                })??;
                Self::emit(
                    &events,
                    CoreEvent::HygieneTimerUpdated {
                        profile_name,
                        status,
                    },
                )
                .await;
                Ok(())
            }

            CoreCommand::InstallHygieneTimer {
                profile_name,
                interval_hours,
            } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                validate_hygiene_profile_name(&profile_name)?;
                let cfg = self.read_config();
                let hours = match interval_hours {
                    Some(h) => h,
                    None => cfg
                        .hygiene_profiles
                        .iter()
                        .find(|p| p.name == profile_name)
                        .map(|p| p.interval_hours)
                        .ok_or_else(|| {
                            BroomieError::NotFound(format!(
                                "hygiene profile `{profile_name}` not found"
                            ))
                        })?,
                };
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let name_for_task = profile_name.clone();
                let exe = resolve_cli_exe_or_current();
                let status = tokio::task::spawn_blocking(move || {
                    install_hygiene_timer_with_runner(
                        &profile,
                        &paths,
                        &name_for_task,
                        hours,
                        &exe,
                        &OsTimerCommandRunner,
                    )
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("install hygiene timer join error: {e}"))
                })??;
                Self::emit(
                    &events,
                    CoreEvent::HygieneTimerUpdated {
                        profile_name,
                        status,
                    },
                )
                .await;
                Ok(())
            }

            CoreCommand::UninstallHygieneTimer { profile_name } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let name_for_task = profile_name.clone();
                let status = tokio::task::spawn_blocking(move || {
                    uninstall_hygiene_timer(&profile, &paths, &name_for_task)
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("uninstall hygiene timer join error: {e}"))
                })??;
                Self::emit(
                    &events,
                    CoreEvent::HygieneTimerUpdated {
                        profile_name,
                        status,
                    },
                )
                .await;
                Ok(())
            }

            CoreCommand::ScanExternalVolume { root } => {
                let started = Instant::now();
                let root_for_task = root.clone();
                let cancel_bg = cancel.clone();
                let items = tokio::task::spawn_blocking(move || {
                    scan_external_volume(&root_for_task, &cancel_bg)
                })
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("external volume scan join error: {e}"))
                })??;
                let total_bytes = items
                    .iter()
                    .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
                let duration_ms = started.elapsed().as_millis() as u64;
                Self::emit(
                    &events,
                    CoreEvent::ExternalVolumeScanned {
                        root,
                        items,
                        total_bytes,
                        duration_ms,
                    },
                )
                .await;
                Ok(())
            }

            CoreCommand::CheckUpdate {
                repo,
                target_package,
                force,
            } => {
                let paths = self.paths.clone();
                let profile = self.profile.clone();
                let result = tokio::task::spawn_blocking(move || {
                    check_github_release_cached(
                        &paths,
                        &repo,
                        env!("CARGO_PKG_VERSION"),
                        &profile,
                        target_package,
                        force,
                    )
                })
                .await
                .map_err(|e| BroomieError::Other(format!("update check join error: {e}")))??;
                Self::emit(&events, CoreEvent::UpdateCheckReady(result)).await;
                Ok(())
            }

            CoreCommand::ApplyUpdate {
                repo,
                target_package,
            } => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let profile = self.profile.clone();
                let result = tokio::task::spawn_blocking(
                    move || -> Result<UpdateApplyResult, BroomieError> {
                        let check = check_github_release_for_package(
                            &repo,
                            env!("CARGO_PKG_VERSION"),
                            &profile,
                            target_package,
                        )?;
                        let target_exe = resolve_target_binary_for_package(target_package)?;
                        apply_github_release_update_for_package(&check, &target_exe, target_package)
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("update apply join error: {e}")))??;
                Self::emit(&events, CoreEvent::UpdateApplied(result)).await;
                Ok(())
            }

            CoreCommand::GetTouchIdStatus => {
                let profile = self.profile.clone();
                let status = tokio::task::spawn_blocking(move || inspect_touchid_status(&profile))
                    .await
                    .map_err(|e| BroomieError::Other(format!("touchid status join error: {e}")))?;
                Self::emit(&events, CoreEvent::TouchIdStatusReady(status)).await;
                Ok(())
            }

            CoreCommand::SetTouchId {
                enabled,
                dry_run,
                credential,
            } => {
                if self.read_only && !dry_run {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let profile = self.profile.clone();
                let elevation_runner = self.elevation_runner.clone();
                let storage = self.storage.clone();
                let cancel_bg = cancel.clone();

                let res = tokio::task::spawn_blocking(
                    move || -> Result<(TouchIdStatus, String), BroomieError> {
                        if !matches!(profile.os, OsKind::MacOs { .. }) {
                            let status = inspect_touchid_status(&profile);
                            return Ok((
                                status,
                                "Touch ID for sudo is only supported on macOS.".to_string(),
                            ));
                        }

                        let sudo_local = Path::new("/etc/pam.d/sudo_local");
                        let existing = std::fs::read_to_string(sudo_local).ok();
                        let rendered = render_sudo_local_with_tid(existing.as_deref(), enabled);
                        let plan = build_touchid_elevation_plan(&profile, enabled, &rendered)
                            .ok_or_else(|| {
                                BroomieError::Other(
                                    "unable to build Touch ID elevation plan".to_string(),
                                )
                            })?;

                        if dry_run {
                            let status = inspect_touchid_status(&profile);
                            let action = if enabled { "enable" } else { "disable" };
                            return Ok((
                                status,
                                format!(
                                    "Dry-run: would {action} Touch ID in /etc/pam.d/sudo_local via `{}`",
                                    plan.display_command()
                                ),
                            ));
                        }

                        let outcome = if profile.privilege == PrivilegeLevel::User {
                            elevation_runner.execute(
                                &plan,
                                &credential,
                                ELEVATION_TIMEOUT,
                                &|| cancel_bg.is_cancelled(),
                            )
                        } else {
                            elevation_runner.execute(
                                &plan,
                                &ElevationCredential::NativePrompt,
                                ELEVATION_TIMEOUT,
                                &|| cancel_bg.is_cancelled(),
                            )
                        };

                        match outcome {
                            ElevationExecOutcome::Succeeded => {
                                let status = inspect_touchid_status(&profile);
                                let action = if enabled { "Enabled" } else { "Disabled" };
                                if let Some(db) = storage.as_deref() {
                                    let record = AuditRecord {
                                        id: None,
                                        session_id: format!(
                                            "touchid-{}",
                                            Utc::now().timestamp_millis()
                                        ),
                                        timestamp: Utc::now(),
                                        cleaner_id: "system.touchid".to_string(),
                                        path: "/etc/pam.d/sudo_local".to_string(),
                                        size_bytes: 0,
                                        deletion_mode: "Elevated".to_string(),
                                        risk_level: "Moderate".to_string(),
                                        outcome: "Applied".to_string(),
                                        error_msg: None,
                                    };
                                    if let Err(err) = db.record_audit(&record) {
                                        tracing::debug!(%err, "failed to record touchid audit");
                                    }
                                }
                                Ok((
                                    status,
                                    format!("{action} Touch ID for sudo in /etc/pam.d/sudo_local"),
                                ))
                            }
                            ElevationExecOutcome::AuthFailed(msg) => {
                                Err(BroomieError::ElevationAuthFailed(msg))
                            }
                            ElevationExecOutcome::Failed(msg) => Err(BroomieError::Other(format!(
                                "failed to update Touch ID for sudo: {msg}"
                            ))),
                        }
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("set touchid join error: {e}")))?;

                match res {
                    Ok((status, detail)) => {
                        Self::emit(
                            &events,
                            CoreEvent::TouchIdUpdated {
                                status,
                                dry_run,
                                detail,
                            },
                        )
                        .await;
                        Ok(())
                    }
                    Err(BroomieError::ElevationAuthFailed(msg)) => {
                        Self::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone())).await;
                        Err(BroomieError::ElevationAuthFailed(msg))
                    }
                    Err(err) => Err(err),
                }
            }

            CoreCommand::ScanUniversalApps { root } => {
                let profile = self.profile.clone();
                let paths = self.paths.clone();
                let candidates = tokio::task::spawn_blocking(move || {
                    let (search_roots, single_bundle) = match root {
                        Some(p) if p.extension().and_then(|e| e.to_str()) == Some("app") => {
                            let parent = p
                                .parent()
                                .filter(|par| !par.as_os_str().is_empty())
                                .unwrap_or_else(|| Path::new("."))
                                .to_path_buf();
                            (vec![parent], Some(p))
                        }
                        Some(p) => (vec![p], None),
                        None => (
                            vec![
                                PathBuf::from("/Applications"),
                                paths.home.join("Applications"),
                            ],
                            None,
                        ),
                    };
                    let mut found = scan_universal_apps(&search_roots, &profile);
                    if let Some(target_bundle) = single_bundle {
                        let canon_target = std::fs::canonicalize(&target_bundle).ok();
                        found.retain(|c| {
                            c.bundle_path == target_bundle
                                || canon_target.as_ref().is_some_and(|ct| {
                                    std::fs::canonicalize(&c.bundle_path).ok().as_ref() == Some(ct)
                                })
                        });
                    }
                    found
                })
                .await
                .map_err(|e| BroomieError::Other(format!("scan universal apps join error: {e}")))?;
                Self::emit(&events, CoreEvent::SlimCandidatesReady(candidates)).await;
                Ok(())
            }

            CoreCommand::SlimUniversalApps {
                paths: bundle_paths,
                dry_run,
                credential,
            } => {
                if self.read_only && !dry_run {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let profile = self.profile.clone();
                let std_paths = self.paths.clone();
                let elevation_runner = self.elevation_runner.clone();
                let cancel_bg = cancel.clone();

                let res = tokio::task::spawn_blocking(
                    move || -> Result<Vec<SlimExecutionOutcome>, BroomieError> {
                        let is_macos_arm64 = matches!(profile.os, OsKind::MacOs { .. })
                            && matches!(
                                profile.arch.to_ascii_lowercase().as_str(),
                                "aarch64" | "arm64"
                            );
                        if !is_macos_arm64 {
                            return Err(BroomieError::Other(
                                "Universal binary slimming is only supported on Apple Silicon (macOS arm64)"
                                    .to_string(),
                            ));
                        }

                        let mut outcomes = Vec::with_capacity(bundle_paths.len());
                        for bundle_path in bundle_paths {
                            let parent = bundle_path
                                .parent()
                                .filter(|par| !par.as_os_str().is_empty())
                                .unwrap_or_else(|| Path::new("."))
                                .to_path_buf();
                            let canon_target = std::fs::canonicalize(&bundle_path).ok();
                            let found = scan_universal_apps(&[parent], &profile);
                            let Some(candidate) = found.into_iter().find(|c| {
                                c.bundle_path == bundle_path
                                    || canon_target.as_ref().is_some_and(|ct| {
                                        std::fs::canonicalize(&c.bundle_path).ok().as_ref()
                                            == Some(ct)
                                    })
                            }) else {
                                outcomes.push(SlimExecutionOutcome {
                                    backup_path: PathBuf::from(format!(
                                        "{}.broomie-backup",
                                        bundle_path.display()
                                    )),
                                    bundle_path,
                                    binaries_slimmed: 0,
                                    rolled_back: false,
                                    backup_trashed: false,
                                    error: Some(
                                        "universal app bundle candidate not found".to_string(),
                                    ),
                                });
                                continue;
                            };

                            if let Some(reason) = candidate.skipped_reason {
                                outcomes.push(SlimExecutionOutcome {
                                    backup_path: PathBuf::from(format!(
                                        "{}.broomie-backup",
                                        candidate.bundle_path.display()
                                    )),
                                    bundle_path: candidate.bundle_path,
                                    binaries_slimmed: 0,
                                    rolled_back: false,
                                    backup_trashed: false,
                                    error: Some(reason),
                                });
                                continue;
                            }

                            let owner_is_current =
                                is_bundle_owned_by_current_user(&candidate.bundle_path, &std_paths);
                            let plan =
                                build_slim_execution_plan(&candidate, &profile, owner_is_current);

                            if dry_run {
                                outcomes.push(SlimExecutionOutcome {
                                    bundle_path: plan.bundle_path,
                                    backup_path: plan.backup_path,
                                    binaries_slimmed: 0,
                                    rolled_back: false,
                                    backup_trashed: false,
                                    error: None,
                                });
                                continue;
                            }

                            if plan.requires_elevation {
                                let Some(ref elev_plan) = plan.elevation_plan else {
                                    outcomes.push(SlimExecutionOutcome {
                                        bundle_path: plan.bundle_path,
                                        backup_path: plan.backup_path,
                                        binaries_slimmed: 0,
                                        rolled_back: false,
                                        backup_trashed: false,
                                        error: Some(
                                            "root-owned bundle requires elevation, but no ElevationPlan could be built"
                                                .to_string(),
                                        ),
                                    });
                                    continue;
                                };
                                match elevation_runner.execute(
                                    elev_plan,
                                    &credential,
                                    Duration::from_secs(120),
                                    &|| cancel_bg.is_cancelled(),
                                ) {
                                    ElevationExecOutcome::Succeeded => {
                                        outcomes.push(SlimExecutionOutcome {
                                            bundle_path: plan.bundle_path,
                                            backup_path: plan.backup_path,
                                            binaries_slimmed: plan.lipo_steps.len(),
                                            rolled_back: false,
                                            backup_trashed: false,
                                            error: None,
                                        });
                                    }
                                    ElevationExecOutcome::AuthFailed(msg) => {
                                        return Err(BroomieError::ElevationAuthFailed(msg));
                                    }
                                    ElevationExecOutcome::Failed(msg) => {
                                        outcomes.push(SlimExecutionOutcome {
                                            bundle_path: plan.bundle_path,
                                            backup_path: plan.backup_path,
                                            binaries_slimmed: 0,
                                            rolled_back: false,
                                            backup_trashed: false,
                                            error: Some(msg),
                                        });
                                    }
                                }
                            } else {
                                let outcome =
                                    execute_bundle_slim_with_runner(&plan, |prog, args| {
                                        match std::process::Command::new(prog).args(args).output() {
                                            Ok(out) if out.status.success() => Ok(()),
                                            Ok(out) => {
                                                let stderr = String::from_utf8_lossy(&out.stderr)
                                                    .trim()
                                                    .to_string();
                                                if stderr.is_empty() {
                                                    Err(format!(
                                                        "{prog} exited with status {}",
                                                        out.status
                                                    ))
                                                } else {
                                                    Err(stderr)
                                                }
                                            }
                                            Err(err) => {
                                                Err(format!("failed to execute {prog}: {err}"))
                                            }
                                        }
                                    });
                                outcomes.push(outcome);
                            }
                        }

                        Ok(outcomes)
                    },
                )
                .await
                .map_err(|e| BroomieError::Other(format!("slim apps join error: {e}")))?;

                match res {
                    Ok(outcomes) => {
                        Self::emit(&events, CoreEvent::SlimApplied(outcomes)).await;
                        Ok(())
                    }
                    Err(BroomieError::ElevationAuthFailed(msg)) => {
                        Self::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone())).await;
                        Err(BroomieError::ElevationAuthFailed(msg))
                    }
                    Err(err) => Err(err),
                }
            }

            CoreCommand::SaveConfig(new_cfg) => {
                if self.read_only {
                    return Err(BroomieError::Other("backend is read-only".to_string()));
                }
                let _save_guard = self.config_save_lock.lock().await;
                let paths = self.paths.clone();
                let cfg_to_save = new_cfg.clone();
                tokio::task::spawn_blocking(move || cfg_to_save.save(&paths))
                    .await
                    .map_err(|e| BroomieError::Other(format!("save config join error: {e}")))??;
                self.write_config(new_cfg.clone());
                Self::emit(&events, CoreEvent::ConfigUpdated(new_cfg)).await;
                Ok(())
            }

            cmd @ (CoreCommand::ScanTrashAndAuditUndo
            | CoreCommand::RestoreTrashItems { .. }
            | CoreCommand::ListSnapshots
            | CoreCommand::BrowseSnapshotDir { .. }
            | CoreCommand::RestoreSnapshotItems { .. }
            | CoreCommand::ListRecoveryDrives
            | CoreCommand::InspectRecoverySource { .. }
            | CoreCommand::ReadRecoverySourceHex { .. }
            | CoreCommand::CheckRecoveryDestination { .. }
            | CoreCommand::StartRecoveryScan { .. }
            | CoreCommand::CreateDiskImage { .. }
            | CoreCommand::PreviewRecoveryCandidate { .. }
            | CoreCommand::ExportRecoveryCandidates { .. }
            | CoreCommand::ListRecoverySessions { .. }
            | CoreCommand::LoadRecoverySession { .. }
            | CoreCommand::DeleteRecoverySession { .. }) => {
                execute_real_recovery_command(
                    cmd,
                    self.storage.clone(),
                    self.read_only,
                    &self.guard,
                    &events,
                    &cancel,
                )
                .await
            }
        }
    }

    fn profile(&self) -> PlatformProfile {
        self.profile.clone()
    }

    fn config(&self) -> BroomieConfig {
        self.read_config()
    }

    fn paths(&self) -> StandardPaths {
        self.paths.clone()
    }

    fn has_passwordless_elevation(&self) -> bool {
        self.elevation_runner.has_cached_or_nopasswd_sudo()
    }
}

fn resolve_cli_exe_or_current() -> PathBuf {
    let current = crate::daemon::startup_exe();
    if current
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("broomie-gui"))
        && let Ok(cli) = crate::daemon::resolve_daemon_spawn_exe_with(
            crate::daemon::ClientKind::Gui,
            None,
            &current,
            std::env::var_os("PATH").as_deref(),
        )
    {
        return cli;
    }
    current
}

fn resolve_target_binary_for_package(package: UpdatePackage) -> Result<PathBuf, BroomieError> {
    let bin_name = package.binary_name();
    let expected_exe_name = if cfg!(windows) {
        format!("{bin_name}.exe")
    } else {
        bin_name.to_string()
    };
    let current = crate::daemon::startup_exe();
    if current
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case(bin_name))
    {
        return Ok(current);
    }
    if let Some(parent) = current.parent()
        && !parent.as_os_str().is_empty()
    {
        let sibling = parent.join(&expected_exe_name);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(&expected_exe_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(BroomieError::NotFound(format!(
        "could not locate `{expected_exe_name}` executable for self-update"
    )))
}

fn collect_rust_roots_with_active_pids(items: &[CleanItem]) -> Vec<(PathBuf, Vec<u32>)> {
    let mut active_by_root: HashMap<PathBuf, Vec<u32>> = HashMap::new();
    let mut roots = HashSet::new();

    for item in items {
        if item.category != CleanerCategory::DevProject {
            continue;
        }
        let mut candidates: Vec<&Path> = Vec::new();
        if item.path.file_name().and_then(|n| n.to_str()) == Some("target")
            && let Some(parent) = item.path.parent()
        {
            candidates.push(parent);
        }
        if let Some(ref allowed) = item.allowed_root {
            candidates.push(allowed.as_path());
        }
        for root in candidates {
            if root.join("Cargo.toml").is_file() {
                let root_buf = root.to_path_buf();
                roots.insert(root_buf.clone());
                if !item.active_pids.is_empty() {
                    let entry = active_by_root.entry(root_buf).or_default();
                    for &pid in &item.active_pids {
                        if !entry.contains(&pid) {
                            entry.push(pid);
                        }
                    }
                }
            }
        }
    }

    let mut out: Vec<(PathBuf, Vec<u32>)> = roots
        .into_iter()
        .map(|root| {
            let pids = active_by_root.remove(&root).unwrap_or_default();
            (root, pids)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn is_path_excluded(path: &Path, excludes: &[String]) -> bool {
    let path_str = path.to_string_lossy();
    excludes.iter().any(|pattern| {
        let trimmed = pattern.trim();
        !trimmed.is_empty() && (path.starts_with(Path::new(trimmed)) || path_str.contains(trimmed))
    })
}

fn is_bundle_owned_by_current_user(bundle_path: &Path, _paths: &StandardPaths) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = std::fs::metadata(bundle_path) else {
            return !bundle_path.starts_with("/Applications");
        };
        meta.uid() == nix::unistd::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        let _ = bundle_path;
        true
    }
}

fn safe_since_timestamp(since_hours: i64) -> chrono::DateTime<Utc> {
    let clamped = since_hours.clamp(1, 24 * 365 * 100);
    let delta =
        ChronoDuration::try_hours(clamped).unwrap_or_else(|| ChronoDuration::days(365 * 100));
    Utc::now() - delta
}

fn compute_scan_totals(items: &[CleanItem]) -> (u64, u64) {
    let mut covered_ids: HashSet<&str> = HashSet::new();
    for full_id in [DOCKER_SYSTEM_PRUNE_ID, PODMAN_SYSTEM_PRUNE_ID] {
        if items.iter().any(|i| i.id == full_id) {
            for &id in conflicting_prune_item_ids(full_id) {
                covered_ids.insert(id);
            }
        }
    }

    let total_bytes = items
        .iter()
        .filter(|i| !covered_ids.contains(i.id.as_str()))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let selected_bytes = items
        .iter()
        .filter(|i| i.selected_by_default && !covered_ids.contains(i.id.as_str()))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    (total_bytes, selected_bytes)
}

fn is_brew_cask(identifier: &str, install_path: Option<&Path>) -> bool {
    if let Some(path) = install_path {
        let raw = path.to_string_lossy();
        if raw.contains("Caskroom") || path.extension().is_some_and(|e| e == "app") {
            return true;
        }
    }
    if Path::new("/opt/homebrew/Caskroom")
        .join(identifier)
        .is_dir()
        || Path::new("/usr/local/Caskroom").join(identifier).is_dir()
    {
        return true;
    }
    std::process::Command::new("brew")
        .args(["list", "--cask", identifier])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn build_app_uninstall_item(
    app: &InstalledApp,
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Option<CleanItem> {
    let needs_elev = profile.privilege == PrivilegeLevel::User;
    match app.source {
        AppSource::MacAppBundle => {
            let install_path = app.install_path.as_ref()?;
            Some(CleanItem {
                id: format!("app.bundle:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("Uninstall Application: {}", app.name),
                path: install_path.clone(),
                allowed_root: install_path.parent().map(Path::to_path_buf),
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Caution,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: Some("Removes macOS .app bundle".to_string()),
            })
        }
        AppSource::Other => {
            let install_path = app.install_path.as_ref()?;
            if !install_path.starts_with(&paths.home) {
                return None;
            }
            Some(CleanItem {
                id: format!("app.desktop:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("Remove Desktop Entry: {}", app.name),
                path: install_path.clone(),
                allowed_root: install_path.parent().map(Path::to_path_buf),
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: None,
            })
        }
        AppSource::Flatpak => Some(CleanItem {
            id: format!("app.flatpak:{}", app.identifier),
            cleaner_id: "uninstaller.app".to_string(),
            label: format!("Flatpak Uninstall: {}", app.name),
            path: paths.home.join(".local/share/flatpak"),
            allowed_root: None,
            size_bytes: app.estimated_size_bytes.unwrap_or(0),
            file_count: 1,
            category: CleanerCategory::Remnant,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: "flatpak".to_string(),
                args: vec![
                    "uninstall".to_string(),
                    "-y".to_string(),
                    app.identifier.clone(),
                ],
            },
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            notes: Some(format!("Runs flatpak uninstall -y {}", app.identifier)),
        }),
        AppSource::Brew => {
            let is_cask = matches!(profile.os, OsKind::MacOs { .. })
                && is_brew_cask(&app.identifier, app.install_path.as_deref());
            let args = if is_cask {
                vec![
                    "uninstall".to_string(),
                    "--cask".to_string(),
                    app.identifier.clone(),
                ]
            } else {
                vec!["uninstall".to_string(), app.identifier.clone()]
            };
            let note = if is_cask {
                format!("Runs brew uninstall --cask {}", app.identifier)
            } else {
                format!("Runs brew uninstall {}", app.identifier)
            };
            Some(CleanItem {
                id: format!("app.brew:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("Homebrew Uninstall: {}", app.name),
                path: paths.home.join("Library/Caches/Homebrew"),
                allowed_root: None,
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Caution,
                method: CleanMethod::CliCommand {
                    program: "brew".to_string(),
                    args,
                },
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: Some(note),
            })
        }
        AppSource::Pacman => {
            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "pacman",
                    &["-Rs", "--noconfirm", &app.identifier],
                    format!("Uninstall package {}", app.identifier),
                )
            } else {
                None
            };
            Some(CleanItem {
                id: format!("app.pacman:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("Pacman Uninstall: {}", app.name),
                path: PathBuf::from("/var/lib/pacman"),
                allowed_root: None,
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Caution,
                method: CleanMethod::CliCommand {
                    program: "pacman".to_string(),
                    args: vec![
                        "-Rs".to_string(),
                        "--noconfirm".to_string(),
                        app.identifier.clone(),
                    ],
                },
                selected_by_default: false,
                requires_elevation: elevation,
                active_pids: Vec::new(),
                activity: None,
                notes: Some(format!("Runs pacman -Rs --noconfirm {}", app.identifier)),
            })
        }
        AppSource::Apt => {
            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "apt-get",
                    &["remove", "-y", &app.identifier],
                    format!("Uninstall package {}", app.identifier),
                )
            } else {
                None
            };
            Some(CleanItem {
                id: format!("app.apt:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("APT Uninstall: {}", app.name),
                path: PathBuf::from("/var/lib/dpkg"),
                allowed_root: None,
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Caution,
                method: CleanMethod::CliCommand {
                    program: "apt-get".to_string(),
                    args: vec![
                        "remove".to_string(),
                        "-y".to_string(),
                        app.identifier.clone(),
                    ],
                },
                selected_by_default: false,
                requires_elevation: elevation,
                active_pids: Vec::new(),
                activity: None,
                notes: Some(format!("Runs apt-get remove -y {}", app.identifier)),
            })
        }
        AppSource::Dnf => {
            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "dnf",
                    &["remove", "-y", &app.identifier],
                    format!("Uninstall package {}", app.identifier),
                )
            } else {
                None
            };
            Some(CleanItem {
                id: format!("app.dnf:{}", app.identifier),
                cleaner_id: "uninstaller.app".to_string(),
                label: format!("DNF Uninstall: {}", app.name),
                path: PathBuf::from("/var/lib/dnf"),
                allowed_root: None,
                size_bytes: app.estimated_size_bytes.unwrap_or(0),
                file_count: 1,
                category: CleanerCategory::Remnant,
                risk: RiskLevel::Caution,
                method: CleanMethod::CliCommand {
                    program: "dnf".to_string(),
                    args: vec![
                        "remove".to_string(),
                        "-y".to_string(),
                        app.identifier.clone(),
                    ],
                },
                selected_by_default: false,
                requires_elevation: elevation,
                active_pids: Vec::new(),
                activity: None,
                notes: Some(format!("Runs dnf remove -y {}", app.identifier)),
            })
        }
        AppSource::WindowsUninstall => None,
    }
}

/// Deterministic offline [`CoreBackend`] populated with realistic fixtures for testing TUI, MCP,
/// CLI, and Rune GUI without touching real host files.
pub struct MockCoreBackend {
    profile: PlatformProfile,
    paths: StandardPaths,
    config: RwLock<BroomieConfig>,
    items: Vec<CleanItem>,
    optimizations: Vec<OptimizationRecommendation>,
    startup: RwLock<Vec<StartupEntry>>,
    apps: Vec<InstalledApp>,
    remnants: Vec<AppRemnant>,
    audit_logs: RwLock<Vec<AuditRecord>>,
    diagnostics: DiagnosticLogStore,
    timer_status: RwLock<TimerStatus>,
    hygiene_timers: RwLock<HashMap<String, TimerStatus>>,
    sentinel_status: RwLock<SentinelStatus>,
    sentinel_events: RwLock<Vec<SentinelEventRecord>>,
    auto_start: RwLock<(bool, AutoStartMode)>,
    expected_elevation_password: Option<String>,
    passwordless_elevation: bool,
}

impl Default for MockCoreBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockCoreBackend {
    /// Creates a deterministic [`MockCoreBackend`] with realistic fixtures for all subsystems.
    pub fn new() -> Self {
        let home = PathBuf::from("/home/mock-user");
        let paths = StandardPaths::for_home(home.clone());
        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "broomie-mock".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: Some("Hyprland".to_string()),
            privilege: PrivilegeLevel::User,
            package_managers: vec![PackageManager::Pacman, PackageManager::Yay],
            toolchains: vec![
                DevToolchain::Rust,
                DevToolchain::Node,
                DevToolchain::Python,
                DevToolchain::Docker,
            ],
            elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
        };

        let items = Self::fixture_items(&home, &profile);
        let optimizations = Self::fixture_optimizations(&profile);
        let startup = vec![
            StartupEntry {
                id: "syncthing.service".to_string(),
                name: "Syncthing User Service".to_string(),
                command: "/usr/bin/syncthing serve".to_string(),
                enabled: true,
                backend: StartupBackend::SystemdUser,
                source_path: Some(home.join(".config/systemd/user/syncthing.service")),
            },
            StartupEntry {
                id: "discord".to_string(),
                name: "Discord".to_string(),
                command: "/usr/bin/discord --start-minimized".to_string(),
                enabled: false,
                backend: StartupBackend::XdgAutostart,
                source_path: Some(home.join(".config/autostart/discord.desktop")),
            },
        ];

        let apps = vec![
            InstalledApp {
                name: "Visual Studio Code".to_string(),
                identifier: "code".to_string(),
                version: Some("1.96.0".to_string()),
                install_path: Some(PathBuf::from("/usr/share/code")),
                estimated_size_bytes: Some(380 * 1024 * 1024),
                source: AppSource::Pacman,
            },
            InstalledApp {
                name: "Slack".to_string(),
                identifier: "com.slack.Slack".to_string(),
                version: Some("4.41.0".to_string()),
                install_path: None,
                estimated_size_bytes: Some(240 * 1024 * 1024),
                source: AppSource::Flatpak,
            },
        ];

        let remnants = vec![
            AppRemnant {
                app_name: "old-editor".to_string(),
                path: home.join(".config/old-editor"),
                size_bytes: 18 * 1024 * 1024,
                kind: RemnantKind::Config,
            },
            AppRemnant {
                app_name: "legacy-chat".to_string(),
                path: home.join(".cache/legacy-chat"),
                size_bytes: 64 * 1024 * 1024,
                kind: RemnantKind::Cache,
            },
        ];

        let audit_logs = vec![AuditRecord {
            id: Some(1),
            session_id: "mock-session-0".to_string(),
            timestamp: Utc::now() - ChronoDuration::hours(2),
            cleaner_id: "system.common".to_string(),
            path: home
                .join(".cache/thumbnails")
                .to_string_lossy()
                .into_owned(),
            size_bytes: 42 * 1024 * 1024,
            deletion_mode: "Trash".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "Trashed".to_string(),
            error_msg: None,
        }];

        let timer_status = TimerStatus {
            installed: false,
            backend: "systemd-user".to_string(),
            unit_path: Some(home.join(".config/systemd/user/broomie-radar.timer")),
            interval_minutes: None,
            detail: "systemd --user timer not installed".to_string(),
        };

        let sentinel_status = SentinelStatus {
            watch_paths: vec![
                home.join(".local/share/applications"),
                home.join(".local/share/Trash"),
            ],
            service_installed: false,
            backend: "systemd-user".to_string(),
            unit_path: Some(home.join(".config/systemd/user/broomie-sentinel.service")),
            detail: "systemd --user sentinel service not installed".to_string(),
        };

        let sentinel_events = vec![SentinelEventRecord {
            id: Some(1),
            captured_at: Utc::now() - ChronoDuration::minutes(15),
            app_name: "Slack".to_string(),
            trigger_path: home
                .join(".local/share/Trash/files/Slack.desktop")
                .to_string_lossy()
                .into_owned(),
            event_kind: "app_trashed".to_string(),
            remnant_count: 2,
            remnant_bytes: 18 * 1024 * 1024,
            detail_json: serde_json::json!({
                "trigger_kind": "app_trashed",
                "remnants": [
                    {
                        "path": home.join(".config/Slack").to_string_lossy(),
                        "size_bytes": 12 * 1024 * 1024,
                        "kind": "Config"
                    },
                    {
                        "path": home.join(".cache/Slack").to_string_lossy(),
                        "size_bytes": 6 * 1024 * 1024,
                        "kind": "Cache"
                    }
                ]
            })
            .to_string(),
            acknowledged: false,
        }];

        let diagnostics = DiagnosticLogStore::new(500);
        diagnostics.record(
            DiagnosticLevel::Warn,
            "broomie_cleaners::dev::docker",
            "Docker daemon is not running; skipping container prune scan",
            Some("socket=/var/run/docker.sock\nstatus=unavailable".to_string()),
        );
        diagnostics.record(
            DiagnosticLevel::Error,
            "broomie_core::safety",
            "Failed to trash protected cache entry due to permission denied",
            Some(
                "path=/var/cache/pacman/pkg/example.pkg.tar.zst\nerror=EACCES: Permission denied"
                    .to_string(),
            ),
        );

        Self {
            profile,
            paths,
            config: RwLock::new(BroomieConfig::default()),
            items,
            optimizations,
            startup: RwLock::new(startup),
            apps,
            remnants,
            audit_logs: RwLock::new(audit_logs),
            diagnostics,
            timer_status: RwLock::new(timer_status),
            hygiene_timers: RwLock::new(HashMap::new()),
            sentinel_status: RwLock::new(sentinel_status),
            sentinel_events: RwLock::new(sentinel_events),
            auto_start: RwLock::new((false, AutoStartMode::Gui)),
            expected_elevation_password: None,
            passwordless_elevation: false,
        }
    }

    /// Configures the expected password for [`CoreCommand::CleanItemsElevated`] on this mock backend.
    pub fn with_elevation_password(mut self, pwd: impl Into<String>) -> Self {
        self.expected_elevation_password = Some(pwd.into());
        self
    }

    /// Configures whether cached/NOPASSWD elevation is simulated as available.
    pub fn with_passwordless_elevation(mut self, enabled: bool) -> Self {
        self.passwordless_elevation = enabled;
        self
    }

    /// Overrides the mock remnant fixtures (useful for testing `--keep-data` filtering).
    pub fn with_remnants(mut self, remnants: Vec<AppRemnant>) -> Self {
        self.remnants = remnants;
        self
    }

    fn fixture_items(home: &Path, profile: &PlatformProfile) -> Vec<CleanItem> {
        let journal_plan = ElevationPlan::for_command(
            profile,
            "journalctl",
            &["--vacuum-time=7d"],
            "Vacuum systemd journal logs older than 7 days",
        );
        vec![
            CleanItem {
                id: "system.common:thumbnails".to_string(),
                cleaner_id: "system.common".to_string(),
                label: "Thumbnail Cache".to_string(),
                path: home.join(".cache/thumbnails"),
                allowed_root: Some(home.join(".cache")),
                size_bytes: 48 * 1024 * 1024,
                file_count: 320,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: None,
            },
            CleanItem {
                id: "system.linux:journalctl".to_string(),
                cleaner_id: "system.linux".to_string(),
                label: "systemd Journal Logs (>7d)".to_string(),
                path: PathBuf::from("/var/log/journal"),
                allowed_root: None,
                size_bytes: 512 * 1024 * 1024,
                file_count: 24,
                category: CleanerCategory::System,
                risk: RiskLevel::Moderate,
                method: CleanMethod::CliCommand {
                    program: "journalctl".to_string(),
                    args: vec!["--vacuum-time=7d".to_string()],
                },
                selected_by_default: false,
                requires_elevation: journal_plan,
                active_pids: Vec::new(),
                activity: None,
                notes: Some("Requires elevation".to_string()),
            },
            CleanItem {
                id: "browser.firefox:cache2".to_string(),
                cleaner_id: "browser.firefox".to_string(),
                label: "Firefox Cache2".to_string(),
                path: home.join(".cache/mozilla/firefox/default/cache2"),
                allowed_root: Some(home.join(".cache/mozilla/firefox/default")),
                size_bytes: 195 * 1024 * 1024,
                file_count: 1420,
                category: CleanerCategory::Browser,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: None,
            },
            CleanItem {
                id: "app.vscode:cached_data".to_string(),
                cleaner_id: "app.vscode".to_string(),
                label: "VS Code CachedData".to_string(),
                path: home.join(".config/Code/CachedData"),
                allowed_root: Some(home.join(".config/Code")),
                size_bytes: 110 * 1024 * 1024,
                file_count: 85,
                category: CleanerCategory::App,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: None,
            },
            CleanItem {
                id: "privacy.browser:firefox_cookies".to_string(),
                cleaner_id: "privacy.browser".to_string(),
                label: "Firefox Cookies".to_string(),
                path: home.join(".mozilla/firefox/default/cookies.sqlite"),
                allowed_root: Some(home.join(".mozilla/firefox/default")),
                size_bytes: 4 * 1024 * 1024,
                file_count: 1,
                category: CleanerCategory::Privacy,
                risk: RiskLevel::Caution,
                method: CleanMethod::SqliteDomainPrune {
                    tables: vec!["moz_cookies".to_string()],
                    whitelist_domains: vec!["github.com".to_string()],
                },
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: Some("Domain-whitelisted SQLite prune".to_string()),
            },
            CleanItem {
                id: "dev.rust:cargo_cache".to_string(),
                cleaner_id: "dev.rust".to_string(),
                label: "Cargo Registry Cache (.crate archives)".to_string(),
                path: home.join(".cargo/registry/cache"),
                allowed_root: Some(home.join(".cargo/registry")),
                size_bytes: 620 * 1024 * 1024,
                file_count: 740,
                category: CleanerCategory::DevGlobal,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: None,
            },
            CleanItem {
                id: "dev.project:stale_rust".to_string(),
                cleaner_id: "dev.project".to_string(),
                label: "Rust target/ (stale-app)".to_string(),
                path: home.join("Projects/stale-app/target"),
                allowed_root: Some(home.join("Projects/stale-app")),
                size_bytes: 1_400 * 1024 * 1024,
                file_count: 9800,
                category: CleanerCategory::DevProject,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: Some(ProjectActivityStatus::Stale { idle_days: 34 }),
                notes: Some("[Stale] 34d idle".to_string()),
            },
            CleanItem {
                id: "dev.project:recent_node".to_string(),
                cleaner_id: "dev.project".to_string(),
                label: "Node node_modules/ (active-web)".to_string(),
                path: home.join("Projects/active-web/node_modules"),
                allowed_root: Some(home.join("Projects/active-web")),
                size_bytes: 320 * 1024 * 1024,
                file_count: 14_200,
                category: CleanerCategory::DevProject,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: Some(ProjectActivityStatus::Recent { idle_days: 2 }),
                notes: Some("[Recent] 2d idle".to_string()),
            },
            CleanItem {
                id: "ai.agents:claude_logs".to_string(),
                cleaner_id: "ai.agents".to_string(),
                label: "Claude Code Debug Logs".to_string(),
                path: home.join(".claude/debug"),
                allowed_root: Some(home.join(".claude")),
                size_bytes: 88 * 1024 * 1024,
                file_count: 112,
                category: CleanerCategory::AiAgent,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: None,
            },
        ]
    }

    fn fixture_optimizations(profile: &PlatformProfile) -> Vec<OptimizationRecommendation> {
        let fstrim_plan = ElevationPlan::for_command(
            profile,
            "fstrim",
            &["-av"],
            "Run fstrim -av to reclaim unused thin-pool and SSD blocks",
        );
        vec![
            OptimizationRecommendation {
                id: "opt.storage.fstrim_now".to_string(),
                title: "Reclaim Unused Storage Blocks Now (fstrim -av)".to_string(),
                category: OptimizationCategory::Storage,
                severity: OptimizationSeverity::Warning,
                risk: OptimizationRisk::Safe,
                summary: OptimizationSummary {
                    root_cause: "Discard-capable mounted filesystems have unreclaimed free blocks in SSD FTL / VM thin-pool storage.".to_string(),
                    evidence: vec![
                        "Mounted btrfs: / (/dev/sda2)".to_string(),
                        "Discard-capable device /dev/sda (4294967296 B)".to_string(),
                        "fstrim.timer is inactive".to_string(),
                    ],
                    why_it_matters: "Deleted files leave stale blocks allocated on SSD flash translation layers and hypervisor thin pools until TRIM/UNMAP notifies the underlying storage.".to_string(),
                    expected_outcome: "Runs `fstrim -av` to immediately reclaim unused blocks back to the SSD or hypervisor thin pool.".to_string(),
                    rollback_note: Some("Safe and non-destructive to live files; only discards already-deleted free blocks.".to_string()),
                },
                action: OptimizationAction::Command {
                    program: "fstrim".to_string(),
                    args: vec!["-av".to_string()],
                    requires_elevation: fstrim_plan,
                },
                reversible: false,
            },
            OptimizationRecommendation {
                id: "opt.system.user_cache_tune".to_string(),
                title: "Refresh User Fontconfig Cache".to_string(),
                category: OptimizationCategory::System,
                severity: OptimizationSeverity::Info,
                risk: OptimizationRisk::Safe,
                summary: OptimizationSummary {
                    root_cause: "User fontconfig cache indexes can accumulate stale entries after font package updates.".to_string(),
                    evidence: vec!["~/.cache/fontconfig contains stale cache indices".to_string()],
                    why_it_matters: "Stale font caches slow application startup when enumerating installed fonts.".to_string(),
                    expected_outcome: "Rebuilds the user-level fontconfig cache cleanly without elevated privileges.".to_string(),
                    rollback_note: Some("Non-destructive user cache rebuild.".to_string()),
                },
                action: OptimizationAction::Command {
                    program: "fc-cache".to_string(),
                    args: vec!["-f".to_string()],
                    requires_elevation: None,
                },
                reversible: true,
            },
            OptimizationRecommendation {
                id: "opt.storage.vm_discard_advisory".to_string(),
                title: "Verify Thin-Pool Discard Chain in Proxmox / QEMU-KVM Guest".to_string(),
                category: OptimizationCategory::Virtualization,
                severity: OptimizationSeverity::Critical,
                risk: OptimizationRisk::Safe,
                summary: OptimizationSummary {
                    root_cause: "Running inside a Proxmox / QEMU-KVM VM guest where secondary virtual disks may lack hypervisor discard=on.".to_string(),
                    evidence: vec![
                        "Hypervisor detected: Proxmox / QEMU-KVM".to_string(),
                        "Disk /dev/sda (scsi0): discard_max_bytes = 4294967296 bytes".to_string(),
                        "Disk /dev/sdb (scsi1): discard_max_bytes = 0 bytes".to_string(),
                    ],
                    why_it_matters: "Missing discard=on on secondary virtual disks (e.g. scsi1) prevents host thin-pool reclamation and can trigger guest io-error pauses when the host pool fills.".to_string(),
                    expected_outcome: "Hypervisor thin pool reclaims deleted blocks across all root and data disks.".to_string(),
                    rollback_note: Some("Read-only advisory; verify VM hardware settings on the Proxmox host.".to_string()),
                },
                action: OptimizationAction::Advisory {
                    manual_steps: vec![
                        "Enable `Discard` (`discard=on`) and `SSD emulation` on ALL VirtIO SCSI disks (`scsi0`, `scsi1`, etc.) in Proxmox VM Hardware settings.".to_string(),
                        "Do NOT resize virtual disks while the backing thin pool is full or showing `io-error`.".to_string(),
                        "Run `sudo fstrim -av` inside the guest after enabling hypervisor discard.".to_string(),
                    ],
                    docs_hint: Some("Hypervisor settings live on the host and are never modified from inside the guest.".to_string()),
                },
                reversible: true,
            },
        ]
    }

    fn record_optimization_audit(
        &self,
        rule_id: &str,
        command_display: &str,
        risk: OptimizationRisk,
        outcome: &str,
        error_msg: Option<String>,
    ) {
        if let Ok(mut logs) = self.audit_logs.write() {
            let next_id = (logs.len() + 1) as i64;
            logs.insert(
                0,
                AuditRecord {
                    id: Some(next_id),
                    session_id: format!("mock-opt-{}", Utc::now().timestamp_millis()),
                    timestamp: Utc::now(),
                    cleaner_id: rule_id.to_string(),
                    path: command_display.to_string(),
                    size_bytes: 0,
                    deletion_mode: "Optimize".to_string(),
                    risk_level: optimization_risk_str(risk).to_string(),
                    outcome: outcome.to_string(),
                    error_msg,
                },
            );
        }
    }

    fn fixture_resources(&self) -> ResourceSnapshot {
        ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent: 23.5,
            cpu_per_core: vec![18.0, 29.0, 21.5, 25.5],
            load_avg: [1.12, 0.94, 0.81],
            mem_total_bytes: 16 * 1024 * 1024 * 1024,
            mem_used_bytes: 6_800 * 1024 * 1024,
            mem_available_bytes: 9_584 * 1024 * 1024,
            swap_total_bytes: 4 * 1024 * 1024 * 1024,
            swap_used_bytes: 128 * 1024 * 1024,
            net_rx_bytes_per_sec: 145_000.0,
            net_tx_bytes_per_sec: 32_500.0,
            net_total_rx_bytes: 2_400_000_000,
            net_total_tx_bytes: 480_000_000,
            disks: vec![DiskStats {
                name: "/dev/nvme0n1p2".to_string(),
                mount_point: PathBuf::from("/"),
                total_bytes: 512 * 1024 * 1024 * 1024,
                available_bytes: 210 * 1024 * 1024 * 1024,
                read_bytes_per_sec: 2_400_000.0,
                write_bytes_per_sec: 850_000.0,
            }],
            top_processes: vec![
                TopProcessEntry {
                    pid: 4201,
                    name: "rust-analyzer".to_string(),
                    cpu_percent: 14.2,
                    mem_bytes: 720 * 1024 * 1024,
                    disk_write_bytes_per_sec: 120_000.0,
                },
                TopProcessEntry {
                    pid: 3110,
                    name: "claude".to_string(),
                    cpu_percent: 6.4,
                    mem_bytes: 290 * 1024 * 1024,
                    disk_write_bytes_per_sec: 48_000.0,
                },
            ],
            cpu_temp_celsius: Some(52.4),
            gpu_temp_celsius: Some(46.0),
            gpu_usage_percent: Some(11.0),
        }
    }

    fn fixture_agents(&self) -> AgentTreeSnapshot {
        let project_dir = self.paths.home.join("Projects/broomie");
        AgentTreeSnapshot {
            captured_at: Utc::now(),
            roots: vec![
                AgentNode {
                    pid: 3110,
                    ppid: Some(1200),
                    pgid: Some(3110),
                    harness_id: "claude".to_string(),
                    name: "claude".to_string(),
                    role: AgentRole::Harness,
                    state: AgentState::Active,
                    reason: "Active coding agent session".to_string(),
                    cwd: Some(project_dir.clone()),
                    git_branch: Some("main".to_string()),
                    is_git_worktree: false,
                    listening_ports: Vec::new(),
                    cpu_percent: 6.4,
                    memory_bytes: 290 * 1024 * 1024,
                    age_secs: 900,
                    start_time_secs: 1_700_000_000,
                    children: vec![AgentNode {
                        pid: 3188,
                        ppid: Some(3110),
                        pgid: Some(3110),
                        harness_id: "claude".to_string(),
                        name: "mcp-server-fs".to_string(),
                        role: AgentRole::McpServer,
                        state: AgentState::Active,
                        reason: "Child of active harness".to_string(),
                        cwd: Some(project_dir.clone()),
                        git_branch: Some("main".to_string()),
                        is_git_worktree: false,
                        listening_ports: vec![3901],
                        cpu_percent: 0.4,
                        memory_bytes: 48 * 1024 * 1024,
                        age_secs: 890,
                        start_time_secs: 1_700_000_010,
                        children: Vec::new(),
                    }],
                },
                AgentNode {
                    pid: 5402,
                    ppid: Some(1),
                    pgid: Some(5402),
                    harness_id: "playwright".to_string(),
                    name: "chromium-headless".to_string(),
                    role: AgentRole::HeadlessBrowser,
                    state: AgentState::OrphanedHelper,
                    reason: "Reparented to PID 1 with no live harness".to_string(),
                    cwd: Some(project_dir.clone()),
                    git_branch: Some("feat/ui".to_string()),
                    is_git_worktree: true,
                    listening_ports: vec![9222],
                    cpu_percent: 1.2,
                    memory_bytes: 410 * 1024 * 1024,
                    age_secs: 4200,
                    start_time_secs: 1_699_996_000,
                    children: Vec::new(),
                },
                AgentNode {
                    pid: 6011,
                    ppid: Some(1),
                    pgid: Some(6011),
                    harness_id: "codex".to_string(),
                    name: "codex".to_string(),
                    role: AgentRole::Harness,
                    state: AgentState::Runaway,
                    reason: "Sustained CPU 97.5% for 640s".to_string(),
                    cwd: Some(project_dir),
                    git_branch: Some("main".to_string()),
                    is_git_worktree: false,
                    listening_ports: Vec::new(),
                    cpu_percent: 97.5,
                    memory_bytes: 1_500 * 1024 * 1024,
                    age_secs: 640,
                    start_time_secs: 1_700_000_260,
                    children: Vec::new(),
                },
            ],
            total_agents: 4,
            active_count: 2,
            zombie_count: 0,
            orphan_count: 1,
            runaway_count: 1,
        }
    }

    fn fixture_junk_report(&self, since_hours: i64) -> JunkReport {
        let now = Utc::now();
        let since = safe_since_timestamp(since_hours);
        JunkReport {
            generated_at: now,
            since,
            top_writers: vec![
                ProcessWriteSummary {
                    app_group: "rust".to_string(),
                    process_name: "cargo".to_string(),
                    total_written_bytes: 840 * 1024 * 1024,
                    peak_rate_bytes_per_sec: 42_000_000.0,
                    sample_count: 18,
                },
                ProcessWriteSummary {
                    app_group: "browser".to_string(),
                    process_name: "firefox".to_string(),
                    total_written_bytes: 210 * 1024 * 1024,
                    peak_rate_bytes_per_sec: 6_500_000.0,
                    sample_count: 24,
                },
            ],
            dir_growth: vec![DirGrowthRecord {
                dir_path: self
                    .paths
                    .home
                    .join(".cache")
                    .to_string_lossy()
                    .into_owned(),
                category: "Cache".to_string(),
                baseline_bytes: 400 * 1024 * 1024,
                current_bytes: 720 * 1024 * 1024,
                delta_bytes: 320 * 1024 * 1024,
                baseline_at: since,
                current_at: now,
            }],
            total_growth_bytes: 320 * 1024 * 1024,
        }
    }

    fn fixture_disk_tree(&self, root: PathBuf) -> DiskTreeNode {
        DiskTreeNode {
            name: root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| root.to_string_lossy().into_owned()),
            path: root.clone(),
            size_bytes: 2_100 * 1024 * 1024,
            apparent_bytes: 2_050 * 1024 * 1024,
            file_count: 12_400,
            dir_count: 680,
            is_dir: true,
            modified_at: Some(Utc::now()),
            children: vec![
                DiskTreeNode {
                    name: "target".to_string(),
                    path: root.join("target"),
                    size_bytes: 1_400 * 1024 * 1024,
                    apparent_bytes: 1_360 * 1024 * 1024,
                    file_count: 9800,
                    dir_count: 410,
                    is_dir: true,
                    modified_at: Some(Utc::now() - ChronoDuration::days(34)),
                    children: Vec::new(),
                },
                DiskTreeNode {
                    name: ".cache".to_string(),
                    path: root.join(".cache"),
                    size_bytes: 700 * 1024 * 1024,
                    apparent_bytes: 690 * 1024 * 1024,
                    file_count: 2600,
                    dir_count: 270,
                    is_dir: true,
                    modified_at: Some(Utc::now()),
                    children: Vec::new(),
                },
            ],
        }
    }

    async fn mock_execute_clean(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        events: &mpsc::Sender<CoreEvent>,
    ) -> CleanSummary {
        let session_id = format!("mock-clean-{}", Utc::now().timestamp_millis());
        let total = items.len();
        let mut freed_bytes = 0u64;
        let mut succeeded_count = 0usize;
        let mut skipped_count = 0usize;
        let mut outcomes = Vec::with_capacity(total);

        let outcome_label = match mode {
            DeletionMode::DryRun => "DryRun",
            DeletionMode::Trash => "Trashed",
            DeletionMode::Permanent | DeletionMode::Shred => "Deleted",
        };

        for (idx, item) in items.iter().enumerate() {
            if item.requires_elevation.is_some() && self.profile.privilege == PrivilegeLevel::User {
                skipped_count += 1;
                self.diagnostics.record(
                    DiagnosticLevel::Warn,
                    "broomie_core::safety",
                    format!("Skipped item requiring elevation: {}", item.id),
                    Some(format!("path={}", item.path.display())),
                );
                outcomes.push(CleanItemOutcome {
                    item_id: item.id.clone(),
                    path: item.path.clone(),
                    size_bytes: item.size_bytes,
                    outcome: "Skipped".to_string(),
                    error: Some("Requires elevation".to_string()),
                });
            } else {
                succeeded_count += 1;
                freed_bytes = freed_bytes.saturating_add(item.size_bytes);
                outcomes.push(CleanItemOutcome {
                    item_id: item.id.clone(),
                    path: item.path.clone(),
                    size_bytes: item.size_bytes,
                    outcome: outcome_label.to_string(),
                    error: None,
                });
                if let Ok(mut logs) = self.audit_logs.write() {
                    let next_id = (logs.len() + 1) as i64;
                    logs.insert(
                        0,
                        AuditRecord {
                            id: Some(next_id),
                            session_id: session_id.clone(),
                            timestamp: Utc::now(),
                            cleaner_id: item.cleaner_id.clone(),
                            path: item.path.to_string_lossy().into_owned(),
                            size_bytes: item.size_bytes,
                            deletion_mode: format!("{mode:?}"),
                            risk_level: format!("{:?}", item.risk),
                            outcome: outcome_label.to_string(),
                            error_msg: None,
                        },
                    );
                }
            }

            RealCoreBackend::emit(
                events,
                CoreEvent::CleanProgress {
                    completed: idx + 1,
                    total,
                    freed_bytes,
                },
            )
            .await;
        }

        CleanSummary {
            session_id,
            mode,
            freed_bytes,
            succeeded_count,
            failed_count: 0,
            skipped_count,
            outcomes,
        }
    }

    fn mock_autostart_status(&self) -> AutoStartStatus {
        let (enabled, mode) = self
            .auto_start
            .read()
            .map(|g| *g)
            .unwrap_or((false, AutoStartMode::Gui));
        let (backend, location) = match &self.profile.os {
            OsKind::Linux(_) => (
                AutoStartBackend::LinuxXdgAutostart,
                self.paths
                    .home
                    .join(".config/autostart/broomie.desktop")
                    .display()
                    .to_string(),
            ),
            OsKind::MacOs { .. } => (
                AutoStartBackend::MacOsLaunchAgent,
                self.paths
                    .home
                    .join("Library/LaunchAgents/com.broomie.autostart.plist")
                    .display()
                    .to_string(),
            ),
            OsKind::Windows { .. } => (
                AutoStartBackend::WindowsRegistryRun,
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Broomie".to_string(),
            ),
        };
        let command = if enabled {
            let (exe, args) =
                resolve_autostart_command(std::path::Path::new("/usr/bin/broomie"), mode);
            if args.is_empty() {
                Some(exe.display().to_string())
            } else {
                Some(format!("{} {}", exe.display(), args.join(" ")))
            }
        } else {
            None
        };
        let detail = if enabled {
            format!("Mock autostart enabled ({mode:?})")
        } else {
            "Mock autostart disabled".to_string()
        };
        AutoStartStatus {
            enabled,
            mode,
            backend,
            command,
            location,
            detail,
        }
    }
}

#[async_trait]
impl CoreBackend for MockCoreBackend {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        match cmd {
            CoreCommand::DetectPlatform => {
                RealCoreBackend::emit(&events, CoreEvent::PlatformDetected(self.profile.clone()))
                    .await;
                Ok(())
            }
            CoreCommand::ScanCleaners {
                profile,
                filter,
                include_recent_projects,
                ..
            } => {
                let (effective_filter, _) = RealCoreBackend::scan_params(profile, filter);
                let items: Vec<CleanItem> = self
                    .items
                    .iter()
                    .filter(|item| {
                        if let Some(cats) = &effective_filter.categories
                            && !cats.contains(&item.category)
                        {
                            return false;
                        }
                        if !effective_filter.include_elevation_locked
                            && item.requires_elevation.is_some()
                        {
                            return false;
                        }
                        if let Some(ids) = &effective_filter.only_ids
                            && !ids
                                .iter()
                                .any(|id| id == &item.cleaner_id || id == &item.id)
                        {
                            return false;
                        }
                        include_recent_projects
                            || !matches!(item.activity, Some(ProjectActivityStatus::Recent { .. }))
                    })
                    .cloned()
                    .collect();

                let (total_bytes, selected_bytes) = compute_scan_totals(&items);

                RealCoreBackend::emit(
                    &events,
                    CoreEvent::ScanProgress {
                        module_id: "mock.scanner".to_string(),
                        scanned_files: items.iter().map(|i| i.file_count).sum(),
                        found_bytes: total_bytes,
                    },
                )
                .await;

                RealCoreBackend::emit(
                    &events,
                    CoreEvent::ScanCompleted(ScanSummary {
                        profile,
                        items,
                        total_bytes,
                        selected_bytes,
                        duration_ms: 12,
                    }),
                )
                .await;
                Ok(())
            }
            CoreCommand::CleanItems { items, mode, .. } => {
                let summary = self.mock_execute_clean(&items, mode, &events).await;
                RealCoreBackend::emit(&events, CoreEvent::CleanCompleted(summary)).await;
                Ok(())
            }
            CoreCommand::CleanItemsElevated {
                items,
                mode,
                allow_active,
                credential,
            } => {
                let has_elevated = self.profile.privilege == PrivilegeLevel::User
                    && items.iter().any(|item| item.requires_elevation.is_some());

                if mode != DeletionMode::DryRun
                    && has_elevated
                    && let ElevationCredential::Password(pwd) = &credential
                {
                    let auth_err = if pwd.expose().contains('\0') {
                        Some("password cannot contain NUL bytes".to_string())
                    } else if let Some(expected) = &self.expected_elevation_password {
                        (pwd.expose() != expected).then(|| "Sorry, try again.".to_string())
                    } else {
                        (pwd.is_empty() && !self.passwordless_elevation)
                            .then(|| "no password was provided".to_string())
                    };
                    if let Some(msg) = auth_err {
                        self.diagnostics.record(
                            DiagnosticLevel::Error,
                            "broomie_core::elevation",
                            "Elevation authentication failed",
                            Some(format!("error={msg}")),
                        );
                        RealCoreBackend::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone()))
                            .await;
                        return Err(BroomieError::ElevationAuthFailed(msg));
                    }
                }

                let session_id = format!("mock-clean-elev-{}", Utc::now().timestamp_millis());
                let total = items.len();
                let mut freed_bytes = 0u64;
                let mut succeeded_count = 0usize;
                let mut skipped_count = 0usize;
                let mut outcomes = Vec::with_capacity(total);

                let normal_outcome_label = match mode {
                    DeletionMode::DryRun => "DryRun",
                    DeletionMode::Trash => "Trashed",
                    DeletionMode::Permanent | DeletionMode::Shred => "Deleted",
                };

                for (idx, item) in items.iter().enumerate() {
                    if cancel.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }

                    let is_active = !allow_active
                        && (!item.active_pids.is_empty()
                            || matches!(item.activity, Some(ProjectActivityStatus::Active { .. })));

                    if is_active {
                        let err_msg = "Active process running".to_string();
                        skipped_count += 1;
                        self.diagnostics.record(
                            DiagnosticLevel::Warn,
                            "broomie_core::safety",
                            format!("Skipped active item during clean: {}", item.id),
                            Some(format!("path={}", item.path.display())),
                        );
                        outcomes.push(CleanItemOutcome {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            size_bytes: item.size_bytes,
                            outcome: "Skipped".to_string(),
                            error: Some(err_msg.clone()),
                        });
                        if let Ok(mut logs) = self.audit_logs.write() {
                            let next_id = (logs.len() + 1) as i64;
                            logs.insert(
                                0,
                                AuditRecord {
                                    id: Some(next_id),
                                    session_id: session_id.clone(),
                                    timestamp: Utc::now(),
                                    cleaner_id: item.cleaner_id.clone(),
                                    path: item.path.to_string_lossy().into_owned(),
                                    size_bytes: item.size_bytes,
                                    deletion_mode: format!("{mode:?}"),
                                    risk_level: format!("{:?}", item.risk),
                                    outcome: "Skipped".to_string(),
                                    error_msg: Some(err_msg),
                                },
                            );
                        }
                    } else {
                        let is_elevated = item.requires_elevation.is_some()
                            && self.profile.privilege == PrivilegeLevel::User;
                        let (outcome_label, deletion_mode_label) = if mode == DeletionMode::DryRun {
                            ("DryRun", format!("{mode:?}"))
                        } else if is_elevated {
                            ("Deleted", "Elevated".to_string())
                        } else {
                            (normal_outcome_label, format!("{mode:?}"))
                        };

                        succeeded_count += 1;
                        freed_bytes = freed_bytes.saturating_add(item.size_bytes);
                        outcomes.push(CleanItemOutcome {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            size_bytes: item.size_bytes,
                            outcome: outcome_label.to_string(),
                            error: None,
                        });
                        if let Ok(mut logs) = self.audit_logs.write() {
                            let next_id = (logs.len() + 1) as i64;
                            logs.insert(
                                0,
                                AuditRecord {
                                    id: Some(next_id),
                                    session_id: session_id.clone(),
                                    timestamp: Utc::now(),
                                    cleaner_id: item.cleaner_id.clone(),
                                    path: item.path.to_string_lossy().into_owned(),
                                    size_bytes: item.size_bytes,
                                    deletion_mode: deletion_mode_label,
                                    risk_level: format!("{:?}", item.risk),
                                    outcome: outcome_label.to_string(),
                                    error_msg: None,
                                },
                            );
                        }
                    }

                    RealCoreBackend::emit(
                        &events,
                        CoreEvent::CleanProgress {
                            completed: idx + 1,
                            total,
                            freed_bytes,
                        },
                    )
                    .await;
                }

                RealCoreBackend::emit(
                    &events,
                    CoreEvent::CleanCompleted(CleanSummary {
                        session_id,
                        mode,
                        freed_bytes,
                        succeeded_count,
                        failed_count: 0,
                        skipped_count,
                        outcomes,
                    }),
                )
                .await;
                Ok(())
            }
            CoreCommand::RecordElevatedAudit {
                item,
                outcome,
                error,
            } => {
                if let Ok(mut logs) = self.audit_logs.write() {
                    let next_id = (logs.len() + 1) as i64;
                    logs.insert(
                        0,
                        AuditRecord {
                            id: Some(next_id),
                            session_id: format!("mock-elevated-{}", Utc::now().timestamp_millis()),
                            timestamp: Utc::now(),
                            cleaner_id: item.cleaner_id,
                            path: item.path.to_string_lossy().into_owned(),
                            size_bytes: item.size_bytes,
                            deletion_mode: "Elevated".to_string(),
                            risk_level: format!("{:?}", item.risk),
                            outcome,
                            error_msg: error,
                        },
                    );
                }
                Ok(())
            }
            CoreCommand::SampleResources => {
                RealCoreBackend::emit(&events, CoreEvent::ResourceTick(self.fixture_resources()))
                    .await;
                Ok(())
            }
            CoreCommand::ScanAgents => {
                RealCoreBackend::emit(&events, CoreEvent::AgentTick(self.fixture_agents())).await;
                Ok(())
            }
            CoreCommand::ReapAgents { action, dry_run } => {
                let target_pids = match action {
                    ReapAction::GracefulKill { pid } | ReapAction::ForceTreeKill { pid } => {
                        vec![pid]
                    }
                    ReapAction::ReapZombieParent { parent_pid, .. } => vec![parent_pid],
                    ReapAction::ReapAllOrphans { .. } => vec![5402],
                };
                let reaped_pids = if dry_run {
                    Vec::new()
                } else {
                    target_pids.clone()
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::AgentsReaped(ReapReport {
                        dry_run,
                        attempted_pids: target_pids,
                        reaped_pids,
                        skipped_protected_pids: Vec::new(),
                        failed: Vec::new(),
                    }),
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanDisk { root, .. } => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::DiskTreeReady(self.fixture_disk_tree(root)),
                )
                .await;
                Ok(())
            }
            CoreCommand::ListHiddenSpaceInsights => {
                let insights = vec![
                    HiddenSpaceInsight {
                        id: "old_downloads_90d".to_string(),
                        label: "Old Downloads (90d+)".to_string(),
                        path: self.paths.home.join("Downloads"),
                        size_bytes: 1_450 * 1024 * 1024,
                        hint: "Files in Downloads untouched for 90+ days; review old installers, archives, and disk images.".to_string(),
                    },
                    HiddenSpaceInsight {
                        id: "docker_data".to_string(),
                        label: "Docker Data".to_string(),
                        path: self.paths.home.join(".local/share/docker"),
                        size_bytes: 3_200 * 1024 * 1024,
                        hint: "Rootless Docker images, containers, and volumes; prune unused data with 'docker system prune'.".to_string(),
                    },
                ];
                RealCoreBackend::emit(&events, CoreEvent::HiddenSpaceInsightsReady(insights)).await;
                Ok(())
            }
            CoreCommand::FindLargeOld { root, filter } => {
                let mut entries = vec![LargeFileEntry {
                    path: root.join("iso/archlinux.iso"),
                    size_bytes: 1_200 * 1024 * 1024,
                    age_days: 92,
                    modified_at: Utc::now() - ChronoDuration::days(92),
                }];
                entries.retain(|e| {
                    e.size_bytes >= filter.min_size_bytes
                        && filter
                            .min_age_days
                            .is_none_or(|min_age| e.age_days >= min_age)
                });
                entries.truncate(filter.top);
                RealCoreBackend::emit(&events, CoreEvent::LargeOldReady(entries)).await;
                Ok(())
            }
            CoreCommand::FindDuplicates {
                root,
                min_size_bytes,
                include_empty_broken,
            } => {
                let size = min_size_bytes.max(1024 * 1024);
                let duplicates = DuplicateReport {
                    scanned_files: 420,
                    groups: vec![DuplicateGroup {
                        hash_hex:
                            "a1b2c3d4e5f60708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
                                .to_string(),
                        file_size: size,
                        paths: vec![root.join("copy1.bin"), root.join("copy2.bin")],
                        wasted_bytes: size,
                    }],
                    total_wasted_bytes: size,
                };
                let hygiene = if include_empty_broken {
                    HygieneScanReport {
                        empty_dirs: vec![root.join("empty-tmp")],
                        broken_symlinks: vec![root.join("dangling-link")],
                    }
                } else {
                    HygieneScanReport::default()
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::DuplicatesReady {
                        duplicates,
                        hygiene,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::FindMediaDuplicates {
                root,
                max_hamming_distance,
                include_video,
            } => {
                let keep_size = 4_200_000u64;
                let dup_size = 1_100_000u64;
                let report = MediaDuplicateReport {
                    scanned_images: 12,
                    scanned_audio: 4,
                    scanned_video: if include_video { 2 } else { 0 },
                    cache_hits: 3,
                    video_skipped_no_ffmpeg: false,
                    groups: vec![MediaDuplicateGroup {
                        kind: MediaKind::Image,
                        group_key: "dhash:0f1e2d3c4b5a6978".to_string(),
                        max_hamming_distance: max_hamming_distance.min(2),
                        items: vec![
                            MediaItem {
                                path: root.join("photo_master.png"),
                                kind: MediaKind::Image,
                                size_bytes: keep_size,
                                width: Some(3840),
                                height: Some(2160),
                                bitrate: None,
                                duration_ms: None,
                                is_lossless: true,
                                dhash: Some(0x0f1e_2d3c_4b5a_6978),
                                audio_key: None,
                                is_recommended_keep: true,
                            },
                            MediaItem {
                                path: root.join("photo_copy.jpg"),
                                kind: MediaKind::Image,
                                size_bytes: dup_size,
                                width: Some(1920),
                                height: Some(1080),
                                bitrate: None,
                                duration_ms: None,
                                is_lossless: false,
                                dhash: Some(0x0f1e_2d3c_4b5a_6979),
                                audio_key: None,
                                is_recommended_keep: false,
                            },
                        ],
                        wasted_bytes: dup_size,
                    }],
                    total_wasted_bytes: dup_size,
                };
                RealCoreBackend::emit(&events, CoreEvent::MediaDuplicatesReady(report)).await;
                Ok(())
            }
            CoreCommand::ScanBrokenFiles {
                root,
                check_bad_extensions,
            } => {
                let bad_extensions = if check_bad_extensions {
                    vec![BadExtensionEntry {
                        path: root.join("actually_png.jpg"),
                        current_extension: "jpg".to_string(),
                        detected_extension: "png".to_string(),
                        detected_mime: "image/png".to_string(),
                        size_bytes: 24_576,
                    }]
                } else {
                    Vec::new()
                };
                let report = BrokenFilesReport {
                    scanned_files: 64,
                    broken_files: vec![BrokenFileEntry {
                        path: root.join("truncated.pdf"),
                        format: "pdf".to_string(),
                        reason: "missing PDF %%EOF trailer".to_string(),
                        size_bytes: 4_096,
                    }],
                    bad_extensions,
                };
                RealCoreBackend::emit(&events, CoreEvent::BrokenFilesReady(report)).await;
                Ok(())
            }
            CoreCommand::ListSentinelEvents { limit } => {
                let events_list = self
                    .sentinel_events
                    .read()
                    .map(|g| g.iter().take(limit).cloned().collect())
                    .unwrap_or_default();
                RealCoreBackend::emit(&events, CoreEvent::SentinelEventsReady(events_list)).await;
                Ok(())
            }
            CoreCommand::SentinelStatus => {
                let status = self
                    .sentinel_status
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| SentinelStatus {
                        watch_paths: Vec::new(),
                        service_installed: false,
                        backend: "systemd-user".to_string(),
                        unit_path: None,
                        detail: "mock sentinel status".to_string(),
                    });
                RealCoreBackend::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::InstallSentinelService => {
                let status = SentinelStatus {
                    watch_paths: vec![
                        self.paths.home.join(".local/share/applications"),
                        self.paths.home.join(".local/share/Trash"),
                    ],
                    service_installed: true,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(
                        self.paths
                            .home
                            .join(".config/systemd/user/broomie-sentinel.service"),
                    ),
                    detail: "Mock installed sentinel service".to_string(),
                };
                if let Ok(mut guard) = self.sentinel_status.write() {
                    *guard = status.clone();
                }
                RealCoreBackend::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::UninstallSentinelService => {
                let status = SentinelStatus {
                    watch_paths: vec![
                        self.paths.home.join(".local/share/applications"),
                        self.paths.home.join(".local/share/Trash"),
                    ],
                    service_installed: false,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(
                        self.paths
                            .home
                            .join(".config/systemd/user/broomie-sentinel.service"),
                    ),
                    detail: "Mock uninstalled sentinel service".to_string(),
                };
                if let Ok(mut guard) = self.sentinel_status.write() {
                    *guard = status.clone();
                }
                RealCoreBackend::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::TakeJunkSnapshot => {
                RealCoreBackend::emit(&events, CoreEvent::JunkSnapshotSaved { count: 6 }).await;
                Ok(())
            }
            CoreCommand::GenerateJunkReport { since_hours } => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::JunkReportReady(self.fixture_junk_report(since_hours)),
                )
                .await;
                Ok(())
            }
            CoreCommand::InstallRadarTimer { interval_minutes } => {
                let status = TimerStatus {
                    installed: true,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(
                        self.paths
                            .home
                            .join(".config/systemd/user/broomie-radar.timer"),
                    ),
                    interval_minutes: Some(interval_minutes.max(1)),
                    detail: format!("Mock installed timer every {}m", interval_minutes.max(1)),
                };
                if let Ok(mut guard) = self.timer_status.write() {
                    *guard = status.clone();
                }
                RealCoreBackend::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
                Ok(())
            }
            CoreCommand::UninstallRadarTimer => {
                let status = TimerStatus {
                    installed: false,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(
                        self.paths
                            .home
                            .join(".config/systemd/user/broomie-radar.timer"),
                    ),
                    interval_minutes: None,
                    detail: "Mock uninstalled timer".to_string(),
                };
                if let Ok(mut guard) = self.timer_status.write() {
                    *guard = status.clone();
                }
                RealCoreBackend::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
                Ok(())
            }
            CoreCommand::ListAuditLogs { limit } => {
                let logs = self
                    .audit_logs
                    .read()
                    .map(|g| g.iter().take(limit).cloned().collect())
                    .unwrap_or_default();
                RealCoreBackend::emit(&events, CoreEvent::AuditLogsReady(logs)).await;
                Ok(())
            }
            CoreCommand::ListDiagnosticLogs { limit } => {
                let mut entries = self.diagnostics.snapshot();
                entries.truncate(limit.clamp(1, 500));
                RealCoreBackend::emit(&events, CoreEvent::DiagnosticLogsReady(entries)).await;
                Ok(())
            }
            CoreCommand::ListStartup => {
                let entries = self.startup.read().map(|g| g.clone()).unwrap_or_default();
                RealCoreBackend::emit(&events, CoreEvent::StartupListReady(entries)).await;
                Ok(())
            }
            CoreCommand::SetStartupEnabled { entry, enabled } => {
                if let Ok(mut guard) = self.startup.write()
                    && let Some(item) = guard.iter_mut().find(|s| s.id == entry.id)
                {
                    item.enabled = enabled;
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::StartupUpdated {
                        id: entry.id,
                        enabled,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::GetAutoStartStatus => {
                let status = self.mock_autostart_status();
                RealCoreBackend::emit(&events, CoreEvent::AutoStartStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::SetAutoStart { enabled, mode } => {
                if let Ok(mut guard) = self.auto_start.write() {
                    *guard = (enabled, mode);
                }
                if let Ok(mut cfg) = self.config.write() {
                    cfg.start_with_system = enabled;
                }
                let status = self.mock_autostart_status();
                RealCoreBackend::emit(&events, CoreEvent::AutoStartStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::ListInstalledApps => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::UninstallerReady {
                        apps: self.apps.clone(),
                        remnants: Vec::new(),
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::FindAppRemnants { app_filter } => {
                let filtered_remnants = if let Some(filter) = app_filter {
                    let needle = filter.to_ascii_lowercase();
                    self.remnants
                        .iter()
                        .filter(|r| r.app_name.to_ascii_lowercase().contains(&needle))
                        .cloned()
                        .collect()
                } else {
                    self.remnants.clone()
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::UninstallerReady {
                        apps: self.apps.clone(),
                        remnants: filtered_remnants,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::UninstallApp {
                app_identifier,
                remnants_only,
                mode,
                keep_data,
            } => {
                let matched_app = self.apps.iter().find(|a| {
                    a.identifier.eq_ignore_ascii_case(&app_identifier)
                        || a.name.eq_ignore_ascii_case(&app_identifier)
                });
                let official_warning = matched_app
                    .and_then(|app| official_uninstaller_warning(&app.name, Some(&app.identifier)))
                    .or_else(|| {
                        official_uninstaller_warning(&app_identifier, Some(&app_identifier))
                    })
                    .map(str::to_string);

                let (summary, refs) = if let Some(ref warning) = official_warning
                    && !remnants_only
                    && mode != DeletionMode::DryRun
                {
                    let summary = CleanSummary {
                        session_id: format!("mock-uninstall-{}", Utc::now().timestamp_millis()),
                        mode,
                        freed_bytes: 0,
                        succeeded_count: 0,
                        failed_count: 0,
                        skipped_count: 1,
                        outcomes: vec![CleanItemOutcome {
                            item_id: format!("app.official_uninstaller:{app_identifier}"),
                            path: PathBuf::from(&app_identifier),
                            size_bytes: 0,
                            outcome: "Skipped".to_string(),
                            error: Some(warning.clone()),
                        }],
                    };
                    (summary, Vec::new())
                } else {
                    let needle = app_identifier.to_ascii_lowercase();
                    let matching: Vec<&AppRemnant> = self
                        .remnants
                        .iter()
                        .filter(|r| r.app_name.to_ascii_lowercase().contains(&needle))
                        .filter(|r| !keep_data || !is_personal_user_data_remnant(&r.path, r.kind))
                        .collect();
                    let mut freed_bytes = 0u64;
                    let mut outcomes = Vec::new();
                    for r in &matching {
                        freed_bytes = freed_bytes.saturating_add(r.size_bytes);
                        outcomes.push(CleanItemOutcome {
                            item_id: format!("remnant:{}", r.path.to_string_lossy()),
                            path: r.path.clone(),
                            size_bytes: r.size_bytes,
                            outcome: if mode == DeletionMode::DryRun {
                                "DryRun".to_string()
                            } else {
                                "Trashed".to_string()
                            },
                            error: None,
                        });
                    }
                    let summary = CleanSummary {
                        session_id: format!("mock-uninstall-{}", Utc::now().timestamp_millis()),
                        mode,
                        freed_bytes,
                        succeeded_count: outcomes.len(),
                        failed_count: 0,
                        skipped_count: 0,
                        outcomes,
                    };
                    let refs = vec![ConfigReference {
                        file: self.paths.home.join(".zshrc"),
                        line: 14,
                        matched_token: app_identifier.clone(),
                    }];
                    (summary, refs)
                };

                RealCoreBackend::emit(&events, CoreEvent::CleanCompleted(summary)).await;
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::UninstallConfigRefsReady {
                        app_identifier,
                        refs,
                        official_warning,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanOrphanedAppData => {
                let entries = vec![
                    OrphanedAppEntry {
                        id: "orphan:com.example.retired-app".to_string(),
                        app_guess: "RetiredApp".to_string(),
                        path: self.paths.home.join(".local/share/com.example.retired-app"),
                        size_bytes: 128 * 1024 * 1024,
                        kind: RemnantKind::Data,
                        confidence: RemnantConfidence::High,
                        reason:
                            "Reverse-DNS bundle identifier with no matching installed application"
                                .to_string(),
                        selected_by_default: true,
                    },
                    OrphanedAppEntry {
                        id: "orphan:legacy-notes".to_string(),
                        app_guess: "LegacyNotes".to_string(),
                        path: self.paths.home.join(".config/legacy-notes"),
                        size_bytes: 24 * 1024 * 1024,
                        kind: RemnantKind::Config,
                        confidence: RemnantConfidence::Medium,
                        reason:
                            "Standalone application folder with no matching installed application"
                                .to_string(),
                        selected_by_default: false,
                    },
                ];
                RealCoreBackend::emit(&events, CoreEvent::OrphanedAppDataReady(entries)).await;
                Ok(())
            }
            CoreCommand::ScanOutdatedPackages => {
                let report = OutdatedReport {
                    packages: vec![
                        OutdatedPackage {
                            manager: "brew".to_string(),
                            name: "ripgrep".to_string(),
                            current_version: "14.1.0".to_string(),
                            latest_version: "14.1.1".to_string(),
                            update_command: "brew upgrade ripgrep".to_string(),
                        },
                        OutdatedPackage {
                            manager: "pacman".to_string(),
                            name: "neovim".to_string(),
                            current_version: "0.10.2-1".to_string(),
                            latest_version: "0.10.4-1".to_string(),
                            update_command: "pacman -Syu neovim".to_string(),
                        },
                    ],
                    checked_managers: vec!["brew".to_string(), "pacman".to_string()],
                    duration_ms: 42,
                };
                RealCoreBackend::emit(&events, CoreEvent::OutdatedPackagesReady(report)).await;
                Ok(())
            }
            CoreCommand::SampleHardwareHealth => {
                let snapshot = HardwareHealthSnapshot {
                    battery: Some(BatteryHealth {
                        present: true,
                        percent: Some(86.0),
                        charging: false,
                        cycle_count: Some(142),
                        max_capacity_percent: Some(94.5),
                        detail: "86% (discharging), health 94.5%, 142 cycles".to_string(),
                    }),
                    smart_disks: vec![DiskSmartHealth {
                        device: "/dev/nvme0n1".to_string(),
                        model: Some("Samsung SSD 990 PRO 2TB".to_string()),
                        wear_percent_used: Some(3),
                        temperature_celsius: Some(38.0),
                        power_on_hours: Some(1240),
                        data_units_written_tb: Some(18.4),
                        healthy: Some(true),
                        detail: "Healthy (3% wear, 38°C, 1240h)".to_string(),
                    }],
                };
                RealCoreBackend::emit(&events, CoreEvent::HardwareHealthReady(snapshot)).await;
                Ok(())
            }
            CoreCommand::SampleProcessNetwork { top } => {
                let mut summaries = vec![
                    ProcessSocketSummary {
                        pid: 4100,
                        process_name: "firefox".to_string(),
                        tcp_established: 14,
                        tcp_listen: 0,
                        udp_sockets: 3,
                        local_ports: vec![45100, 45102],
                        remote_endpoints: vec![
                            "93.184.216.34:443".to_string(),
                            "140.82.121.4:443".to_string(),
                        ],
                    },
                    ProcessSocketSummary {
                        pid: 4220,
                        process_name: "node".to_string(),
                        tcp_established: 2,
                        tcp_listen: 1,
                        udp_sockets: 0,
                        local_ports: vec![3000],
                        remote_endpoints: vec!["127.0.0.1:5432".to_string()],
                    },
                ];
                summaries.truncate(top);
                RealCoreBackend::emit(&events, CoreEvent::ProcessNetworkReady(summaries)).await;
                Ok(())
            }
            CoreCommand::ScanOptimizations => {
                let report = OptimizationReport {
                    recommendations: self.optimizations.clone(),
                    scanned_rules: 7,
                    duration_ms: 8,
                };
                RealCoreBackend::emit(&events, CoreEvent::OptimizationsReady(report)).await;
                Ok(())
            }
            CoreCommand::ApplyOptimization {
                recommendation,
                dry_run,
                credential,
            } => match &recommendation.action {
                OptimizationAction::Advisory { .. } => {
                    RealCoreBackend::emit(
                            &events,
                            CoreEvent::OptimizationApplied(OptimizationApplyResult {
                                id: recommendation.id,
                                title: recommendation.title,
                                outcome: OptimizationOutcome::Attention,
                                detail: "Advisory optimization requires manual steps; not executed automatically."
                                    .to_string(),
                                dry_run,
                            }),
                        )
                        .await;
                    Ok(())
                }
                OptimizationAction::Command {
                    program,
                    args,
                    requires_elevation,
                } => {
                    let cmd_display = format_optimization_command(program, args);
                    if dry_run {
                        self.record_optimization_audit(
                            &recommendation.id,
                            &cmd_display,
                            recommendation.risk,
                            "DryRun",
                            None,
                        );
                        RealCoreBackend::emit(
                            &events,
                            CoreEvent::OptimizationApplied(OptimizationApplyResult {
                                id: recommendation.id,
                                title: recommendation.title,
                                outcome: OptimizationOutcome::DryRun,
                                detail: format!("Dry-run: would execute `{cmd_display}`"),
                                dry_run: true,
                            }),
                        )
                        .await;
                        return Ok(());
                    }

                    if requires_elevation.is_some()
                        && self.profile.privilege == PrivilegeLevel::User
                        && let ElevationCredential::Password(pwd) = &credential
                    {
                        let auth_err = if pwd.expose().contains('\0') {
                            Some("password cannot contain NUL bytes".to_string())
                        } else if let Some(expected) = &self.expected_elevation_password {
                            (pwd.expose() != expected).then(|| "Sorry, try again.".to_string())
                        } else {
                            (pwd.is_empty() && !self.passwordless_elevation)
                                .then(|| "no password was provided".to_string())
                        };
                        if let Some(msg) = auth_err {
                            self.diagnostics.record(
                                DiagnosticLevel::Error,
                                "broomie_core::elevation",
                                "Optimization elevation authentication failed",
                                Some(format!("error={msg}")),
                            );
                            RealCoreBackend::emit(
                                &events,
                                CoreEvent::ElevationAuthFailed(msg.clone()),
                            )
                            .await;
                            return Err(BroomieError::ElevationAuthFailed(msg));
                        }
                    }

                    self.record_optimization_audit(
                        &recommendation.id,
                        &cmd_display,
                        recommendation.risk,
                        "Applied",
                        None,
                    );
                    RealCoreBackend::emit(
                        &events,
                        CoreEvent::OptimizationApplied(OptimizationApplyResult {
                            id: recommendation.id,
                            title: recommendation.title,
                            outcome: OptimizationOutcome::Applied,
                            detail: format!("Applied `{cmd_display}`"),
                            dry_run: false,
                        }),
                    )
                    .await;
                    Ok(())
                }
            },
            CoreCommand::RunSmartCareScan => {
                let agents = self.fixture_agents();
                let agent_anomalies =
                    agents.zombie_count + agents.orphan_count + agents.runaway_count;
                let pre_health = Some(self.fixture_resources().health_score(agent_anomalies));
                let (safe_clean_items, skipped_non_safe_count) =
                    filter_smart_care_safe_items(&self.items);
                let (safe_reclaimable_bytes, _) = compute_scan_totals(&safe_clean_items);
                let optimizations = OptimizationReport {
                    recommendations: self.optimizations.clone(),
                    scanned_rules: 7,
                    duration_ms: 8,
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SmartCareReady(SmartCareReport {
                        pre_health,
                        safe_clean_items,
                        safe_reclaimable_bytes,
                        skipped_non_safe_count,
                        optimizations,
                        agent_anomalies,
                        hygiene_count: 2,
                        duration_ms: 14,
                    }),
                )
                .await;
                Ok(())
            }
            CoreCommand::ApplySmartCareSafe { items, dry_run } => {
                let (safe_items, skipped_non_safe_or_elevated) =
                    filter_smart_care_safe_items(&items);
                let mode = if dry_run {
                    DeletionMode::DryRun
                } else {
                    DeletionMode::Trash
                };
                let clean_summary = self.mock_execute_clean(&safe_items, mode, &events).await;
                let agents = self.fixture_agents();
                let anomalies = agents.zombie_count + agents.orphan_count + agents.runaway_count;
                let post_health = Some(self.fixture_resources().health_score(anomalies));
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SmartCareApplied(SmartCareApplyResult {
                        clean_summary,
                        skipped_non_safe_or_elevated,
                        post_health,
                        dry_run,
                    }),
                )
                .await;
                Ok(())
            }
            CoreCommand::RunHygieneProfile {
                profile_name,
                dry_run,
            } => {
                validate_hygiene_profile_name(&profile_name)?;
                let cfg = self.config();
                let hygiene_profile = cfg
                    .hygiene_profiles
                    .iter()
                    .find(|p| p.name == profile_name)
                    .cloned()
                    .ok_or_else(|| {
                        BroomieError::NotFound(format!(
                            "hygiene profile `{profile_name}` not found"
                        ))
                    })?;
                if !hygiene_profile.enabled && !dry_run {
                    return Err(BroomieError::Other(format!(
                        "hygiene profile `{profile_name}` is disabled; enable it in config (`enabled = true`) or pass `dry_run = true` to simulate"
                    )));
                }
                let selected = select_hygiene_items(&self.items, &hygiene_profile);
                let mode = if dry_run || hygiene_profile.dry_run_only {
                    DeletionMode::DryRun
                } else {
                    DeletionMode::Trash
                };
                let summary = self.mock_execute_clean(&selected, mode, &events).await;
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::HygieneProfileCompleted {
                        profile_name,
                        summary,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::RadarTimerStatus => {
                let status = self
                    .timer_status
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| TimerStatus {
                        installed: false,
                        backend: "systemd-user".to_string(),
                        unit_path: Some(
                            self.paths
                                .home
                                .join(".config/systemd/user/broomie-radar.timer"),
                        ),
                        interval_minutes: None,
                        detail: "systemd --user timer not installed".to_string(),
                    });
                RealCoreBackend::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
                Ok(())
            }
            CoreCommand::AcknowledgeSentinelEvent { id } => {
                let mut found = false;
                if let Ok(mut guard) = self.sentinel_events.write() {
                    for ev in guard.iter_mut() {
                        if ev.id == Some(id) {
                            ev.acknowledged = true;
                            found = true;
                        }
                    }
                }
                if !found {
                    return Err(BroomieError::NotFound(format!("sentinel event {id}")));
                }
                RealCoreBackend::emit(&events, CoreEvent::SentinelEventAcknowledged { id }).await;
                Ok(())
            }
            CoreCommand::HygieneTimerStatus { profile_name } => {
                validate_hygiene_profile_name(&profile_name)?;
                let status = self
                    .hygiene_timers
                    .read()
                    .ok()
                    .and_then(|g| g.get(&profile_name).cloned())
                    .unwrap_or_else(|| TimerStatus {
                        installed: false,
                        backend: "systemd-user".to_string(),
                        unit_path: Some(self.paths.home.join(format!(
                            ".config/systemd/user/broomie-hygiene-{profile_name}.timer"
                        ))),
                        interval_minutes: None,
                        detail: format!("Mock hygiene timer `{profile_name}` not installed"),
                    });
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::HygieneTimerUpdated {
                        profile_name,
                        status,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::InstallHygieneTimer {
                profile_name,
                interval_hours,
            } => {
                validate_hygiene_profile_name(&profile_name)?;
                let cfg = self.config();
                let hours = match interval_hours {
                    Some(h) => h.max(1),
                    None => cfg
                        .hygiene_profiles
                        .iter()
                        .find(|p| p.name == profile_name)
                        .map(|p| p.interval_hours.max(1))
                        .ok_or_else(|| {
                            BroomieError::NotFound(format!(
                                "hygiene profile `{profile_name}` not found"
                            ))
                        })?,
                };
                let status = TimerStatus {
                    installed: true,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(self.paths.home.join(format!(
                        ".config/systemd/user/broomie-hygiene-{profile_name}.timer"
                    ))),
                    interval_minutes: Some(hours.saturating_mul(60)),
                    detail: format!("Mock installed hygiene timer `{profile_name}` every {hours}h"),
                };
                if let Ok(mut guard) = self.hygiene_timers.write() {
                    guard.insert(profile_name.clone(), status.clone());
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::HygieneTimerUpdated {
                        profile_name,
                        status,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::UninstallHygieneTimer { profile_name } => {
                validate_hygiene_profile_name(&profile_name)?;
                let status = TimerStatus {
                    installed: false,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(self.paths.home.join(format!(
                        ".config/systemd/user/broomie-hygiene-{profile_name}.timer"
                    ))),
                    interval_minutes: None,
                    detail: format!("Mock uninstalled hygiene timer `{profile_name}`"),
                };
                if let Ok(mut guard) = self.hygiene_timers.write() {
                    guard.insert(profile_name.clone(), status.clone());
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::HygieneTimerUpdated {
                        profile_name,
                        status,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanExternalVolume { root } => {
                let ds_path = root.join(".DS_Store");
                let items = vec![CleanItem {
                    id: format!("system.external:{}", ds_path.display()),
                    cleaner_id: "system.external".to_string(),
                    label: "macOS Finder Metadata (.DS_Store)".to_string(),
                    path: ds_path,
                    allowed_root: Some(root.clone()),
                    size_bytes: 16 * 1024,
                    file_count: 1,
                    category: CleanerCategory::System,
                    risk: RiskLevel::Safe,
                    method: CleanMethod::FileDelete,
                    selected_by_default: true,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: Some("Mock external volume metadata debris".to_string()),
                }];
                let total_bytes = items.iter().map(|i| i.size_bytes).sum();
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::ExternalVolumeScanned {
                        root,
                        items,
                        total_bytes,
                        duration_ms: 6,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::CheckUpdate {
                repo,
                target_package,
                force: _,
            } => {
                let now = Utc::now();
                let next = now + ChronoDuration::seconds(UPDATE_CHECK_INTERVAL_SECS as i64);
                let result = UpdateCheckResult {
                    current_version: env!("CARGO_PKG_VERSION").to_string(),
                    latest_version: env!("CARGO_PKG_VERSION").to_string(),
                    update_available: false,
                    release_url: format!("https://github.com/{repo}/releases"),
                    asset_name: None,
                    asset_url: None,
                    sha256_url: None,
                    notes_excerpt: Some(format!("Mock update check for {target_package:?}")),
                    checked_at: Some(now),
                    from_cache: false,
                    next_check_at: Some(next),
                };
                RealCoreBackend::emit(&events, CoreEvent::UpdateCheckReady(result)).await;
                Ok(())
            }
            CoreCommand::ApplyUpdate {
                repo: _,
                target_package,
            } => {
                let result = UpdateApplyResult {
                    previous_version: env!("CARGO_PKG_VERSION").to_string(),
                    new_version: env!("CARGO_PKG_VERSION").to_string(),
                    binary_path: self
                        .paths
                        .home
                        .join(".local/bin")
                        .join(target_package.binary_name()),
                    sha256_verified: "0".repeat(64),
                    backup_path: None,
                };
                RealCoreBackend::emit(&events, CoreEvent::UpdateApplied(result)).await;
                Ok(())
            }
            CoreCommand::GetTouchIdStatus => {
                let status = TouchIdStatus {
                    supported_os: matches!(self.profile.os, OsKind::MacOs { .. }),
                    enabled: false,
                    legacy_sudo_has_tid: false,
                    sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
                };
                RealCoreBackend::emit(&events, CoreEvent::TouchIdStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::SetTouchId {
                enabled,
                dry_run,
                credential,
            } => {
                if !dry_run
                    && matches!(self.profile.os, OsKind::MacOs { .. })
                    && self.profile.privilege == PrivilegeLevel::User
                    && let ElevationCredential::Password(pwd) = &credential
                {
                    let auth_err = if pwd.expose().contains('\0') {
                        Some("password cannot contain NUL bytes".to_string())
                    } else if let Some(expected) = &self.expected_elevation_password {
                        (pwd.expose() != expected).then(|| "Sorry, try again.".to_string())
                    } else {
                        (pwd.is_empty() && !self.passwordless_elevation)
                            .then(|| "no password was provided".to_string())
                    };
                    if let Some(msg) = auth_err {
                        RealCoreBackend::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone()))
                            .await;
                        return Err(BroomieError::ElevationAuthFailed(msg));
                    }
                }
                let supported_os = matches!(self.profile.os, OsKind::MacOs { .. });
                let status = TouchIdStatus {
                    supported_os,
                    enabled: supported_os && enabled && !dry_run,
                    legacy_sudo_has_tid: false,
                    sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
                };
                let detail = if !supported_os {
                    "Touch ID for sudo is only supported on macOS.".to_string()
                } else if dry_run {
                    format!("Mock dry-run Touch ID enabled={enabled}")
                } else {
                    format!("Mock set Touch ID enabled={enabled}")
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::TouchIdUpdated {
                        status,
                        dry_run,
                        detail,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanUniversalApps { root: _ } => {
                RealCoreBackend::emit(&events, CoreEvent::SlimCandidatesReady(Vec::new())).await;
                Ok(())
            }
            CoreCommand::SlimUniversalApps {
                paths: bundle_paths,
                dry_run,
                credential,
            } => {
                if !dry_run
                    && self.profile.privilege == PrivilegeLevel::User
                    && let ElevationCredential::Password(pwd) = &credential
                {
                    let auth_err = if pwd.expose().contains('\0') {
                        Some("password cannot contain NUL bytes".to_string())
                    } else if let Some(expected) = &self.expected_elevation_password {
                        (pwd.expose() != expected).then(|| "Sorry, try again.".to_string())
                    } else {
                        (pwd.is_empty() && !self.passwordless_elevation)
                            .then(|| "no password was provided".to_string())
                    };
                    if let Some(msg) = auth_err {
                        RealCoreBackend::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone()))
                            .await;
                        return Err(BroomieError::ElevationAuthFailed(msg));
                    }
                }
                let outcomes = bundle_paths
                    .into_iter()
                    .map(|bundle_path| SlimExecutionOutcome {
                        backup_path: PathBuf::from(format!(
                            "{}.broomie-backup",
                            bundle_path.display()
                        )),
                        bundle_path,
                        binaries_slimmed: usize::from(!dry_run),
                        rolled_back: false,
                        backup_trashed: false,
                        error: None,
                    })
                    .collect();
                RealCoreBackend::emit(&events, CoreEvent::SlimApplied(outcomes)).await;
                Ok(())
            }
            CoreCommand::SaveConfig(new_cfg) => {
                if let Ok(mut guard) = self.config.write() {
                    *guard = new_cfg.clone();
                }
                RealCoreBackend::emit(&events, CoreEvent::ConfigUpdated(new_cfg)).await;
                Ok(())
            }
            cmd @ (CoreCommand::ScanTrashAndAuditUndo
            | CoreCommand::RestoreTrashItems { .. }
            | CoreCommand::ListSnapshots
            | CoreCommand::BrowseSnapshotDir { .. }
            | CoreCommand::RestoreSnapshotItems { .. }
            | CoreCommand::ListRecoveryDrives
            | CoreCommand::InspectRecoverySource { .. }
            | CoreCommand::ReadRecoverySourceHex { .. }
            | CoreCommand::CheckRecoveryDestination { .. }
            | CoreCommand::StartRecoveryScan { .. }
            | CoreCommand::CreateDiskImage { .. }
            | CoreCommand::PreviewRecoveryCandidate { .. }
            | CoreCommand::ExportRecoveryCandidates { .. }
            | CoreCommand::ListRecoverySessions { .. }
            | CoreCommand::LoadRecoverySession { .. }
            | CoreCommand::DeleteRecoverySession { .. }) => {
                execute_mock_recovery_command(cmd, &self.paths.home, &events, &cancel).await
            }
        }
    }

    fn profile(&self) -> PlatformProfile {
        self.profile.clone()
    }

    fn config(&self) -> BroomieConfig {
        self.config.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn paths(&self) -> StandardPaths {
        self.paths.clone()
    }

    fn has_passwordless_elevation(&self) -> bool {
        self.passwordless_elevation
    }
}

fn optimization_risk_str(risk: OptimizationRisk) -> &'static str {
    match risk {
        OptimizationRisk::Safe => "Safe",
        OptimizationRisk::Moderate => "Moderate",
        OptimizationRisk::Caution => "Caution",
    }
}

fn format_optimization_command(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

fn record_real_optimization_audit(
    storage: Option<&StorageDb>,
    rule_id: &str,
    command_display: &str,
    risk: OptimizationRisk,
    outcome: &str,
    error_msg: Option<String>,
) -> Result<(), BroomieError> {
    let Some(db) = storage else {
        return Ok(());
    };
    let record = AuditRecord {
        id: None,
        session_id: format!("opt-{}", Utc::now().timestamp_millis()),
        timestamp: Utc::now(),
        cleaner_id: rule_id.to_string(),
        path: command_display.to_string(),
        size_bytes: 0,
        deletion_mode: "Optimize".to_string(),
        risk_level: optimization_risk_str(risk).to_string(),
        outcome: outcome.to_string(),
        error_msg,
    };
    db.record_audit(&record)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_optimization_command(
    recommendation: &OptimizationRecommendation,
    dry_run: bool,
    credential: &ElevationCredential,
    privilege: PrivilegeLevel,
    elevation_runner: &dyn ElevationRunner,
    inspector: &dyn ProcessInspector,
    guard: &SafetyGuard,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
) -> Result<OptimizationApplyResult, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    let OptimizationAction::Command {
        program,
        args,
        requires_elevation,
    } = &recommendation.action
    else {
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::Attention,
            detail: "Advisory optimization requires manual steps; not executed automatically."
                .to_string(),
            dry_run,
        });
    };

    let cmd_display = format_optimization_command(program, args);

    if dry_run {
        record_real_optimization_audit(
            storage,
            &recommendation.id,
            &cmd_display,
            recommendation.risk,
            "DryRun",
            None,
        )?;
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::DryRun,
            detail: format!("Dry-run: would execute `{cmd_display}`"),
            dry_run: true,
        });
    }

    if program.is_empty() || program.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        let msg = "invalid optimization command or NUL byte in argument".to_string();
        record_real_optimization_audit(
            storage,
            &recommendation.id,
            &cmd_display,
            recommendation.risk,
            "Failed",
            Some(msg.clone()),
        )?;
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::Failed,
            detail: msg,
            dry_run: false,
        });
    }

    if (recommendation.id == "opt.macos.sqlite_vacuum"
        || recommendation.id.starts_with("opt.macos.sqlite_vacuum:"))
        && program == "sqlite3"
        && let Some(db_arg) = args.first()
        && let Err(reason) = verify_sqlite_vacuum_safe_at_apply(Path::new(db_arg), inspector, guard)
    {
        record_real_optimization_audit(
            storage,
            &recommendation.id,
            &cmd_display,
            recommendation.risk,
            "Skipped",
            Some(reason.clone()),
        )?;
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::Skipped,
            detail: reason,
            dry_run: false,
        });
    }

    if let Some(plan) = requires_elevation
        && privilege == PrivilegeLevel::User
    {
        if let ElevationCredential::Password(pwd) = credential {
            if pwd.expose().contains(['\0', '\n', '\r']) {
                let msg = "password cannot contain NUL or newline characters".to_string();
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                )?;
                return Err(BroomieError::ElevationAuthFailed(msg));
            }
            let skip_validate = pwd.is_empty() && elevation_runner.has_cached_or_nopasswd_sudo();
            if !skip_validate {
                let is_cancelled = || cancel.is_cancelled();
                match elevation_runner.validate_password(
                    pwd,
                    ELEVATION_VALIDATE_TIMEOUT,
                    &is_cancelled,
                ) {
                    ElevationExecOutcome::Succeeded => {}
                    ElevationExecOutcome::AuthFailed(msg) => {
                        record_real_optimization_audit(
                            storage,
                            &recommendation.id,
                            &cmd_display,
                            recommendation.risk,
                            "Failed",
                            Some(msg.clone()),
                        )?;
                        return Err(BroomieError::ElevationAuthFailed(msg));
                    }
                    ElevationExecOutcome::Failed(msg) => {
                        if cancel.is_cancelled() {
                            return Err(BroomieError::Cancelled);
                        }
                        record_real_optimization_audit(
                            storage,
                            &recommendation.id,
                            &cmd_display,
                            recommendation.risk,
                            "Failed",
                            Some(msg.clone()),
                        )?;
                        return Err(BroomieError::Other(msg));
                    }
                }
            }
        }

        let is_cancelled = || cancel.is_cancelled();
        return match elevation_runner.execute(plan, credential, ELEVATION_TIMEOUT, &is_cancelled) {
            ElevationExecOutcome::Succeeded => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &cmd_display,
                    recommendation.risk,
                    "Applied",
                    None,
                )?;
                Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Applied,
                    detail: format!("Applied elevated command `{cmd_display}`"),
                    dry_run: false,
                })
            }
            ElevationExecOutcome::AuthFailed(msg) => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                )?;
                Err(BroomieError::ElevationAuthFailed(msg))
            }
            ElevationExecOutcome::Failed(msg) => {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                )?;
                Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Failed,
                    detail: msg,
                    dry_run: false,
                })
            }
        };
    }

    match run_bounded_cli_command(program, args, DEFAULT_CLI_TIMEOUT, None, cancel) {
        Ok(stdout) => {
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                &cmd_display,
                recommendation.risk,
                "Applied",
                None,
            )?;
            let detail = if stdout.is_empty() {
                format!("Applied `{cmd_display}`")
            } else {
                format!("Applied `{cmd_display}`: {stdout}")
            };
            Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Applied,
                detail,
                dry_run: false,
            })
        }
        Err(BroomieError::Cancelled) => Err(BroomieError::Cancelled),
        Err(err) => {
            let msg = err.to_string();
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                &cmd_display,
                recommendation.risk,
                "Failed",
                Some(msg.clone()),
            )?;
            Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Failed,
                detail: msg,
                dry_run: false,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use broomie_cleaners::dev::docker::{
        DockerDfBreakdown, build_docker_items, build_podman_items,
    };

    use super::*;

    #[test]
    fn compute_scan_totals_deduplicates_docker_and_podman_full_and_granular() {
        let docker_bd = DockerDfBreakdown {
            images_bytes: 1_000,
            containers_bytes: 200,
            volumes_bytes: 500,
            build_cache_bytes: 300,
            other_bytes: 50,
        };
        let podman_bd = DockerDfBreakdown {
            images_bytes: 800,
            containers_bytes: 100,
            volumes_bytes: 400,
            build_cache_bytes: 0,
            other_bytes: 0,
        };

        let mut items = build_docker_items(&docker_bd);
        items.extend(build_podman_items(PathBuf::from("/tmp/podman"), &podman_bd));

        let (total, _selected) = compute_scan_totals(&items);
        assert_eq!(total, docker_bd.total_bytes() + podman_bd.total_bytes());
    }

    #[test]
    fn safe_since_timestamp_clamps_extreme_hours_without_panicking() {
        let _ = safe_since_timestamp(i64::MAX);
        let _ = safe_since_timestamp(i64::MIN);
        let _ = safe_since_timestamp(0);
    }
}
