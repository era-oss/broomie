use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use async_trait::async_trait;
use broomie_cleaners::CleanerRegistry;
use broomie_monitor::{
    BandwidthSampler, IoTracker, OsTimerCommandRunner, ResourceSnapshot, TimerCommandRunner,
};
use broomie_platform::{
    ElevationRunner, PlatformProfile, ProcessInspector, ProcessSignaler, StandardPaths,
    SysProcessBackend, SystemElevationRunner,
};
use broomie_storage::StorageDb;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::config::BroomieConfig;
use crate::daemon::{BROOMIE_NO_DAEMON_ENV, DaemonEndpoint};
use crate::error::BroomieError;
use crate::events::{CoreBackend, CoreCommand, CoreEvent};
use crate::hygiene::{HygieneCliRunner, OsHygieneCliRunner};
use crate::recovery_bridge::execute_real_recovery_command;
use crate::safety::SafetyGuard;

pub mod disk;
#[cfg(any(test, feature = "test-support"))]
pub mod mock;
mod monitor_agents;
pub(crate) mod scan_clean;
pub(crate) mod tools_optimize;
mod v06;

#[cfg(any(test, feature = "test-support"))]
pub use mock::MockCoreBackend;
pub use tools_optimize::parse_virustotal_file_json;

pub(super) type MonitorReq = tokio::sync::oneshot::Sender<Result<ResourceSnapshot, BroomieError>>;

pub(super) struct CachedDiskScanMetrics {
    pub(super) root: PathBuf,
    pub(super) captured_at: Instant,
    pub(super) scanned_bytes: u64,
    pub(super) cloud_apparent_bytes: u64,
}

/// Production [`CoreBackend`] wiring `broomie-platform`, `broomie-storage`, `broomie-cleaners`,
/// `broomie-monitor`, `broomie-analyzer`, and [`SafetyGuard`].
pub struct RealCoreBackend {
    pub(super) profile: PlatformProfile,
    pub(super) paths: StandardPaths,
    pub(super) config: RwLock<BroomieConfig>,
    pub(super) config_save_lock: Arc<tokio::sync::Mutex<()>>,
    pub(super) storage: Option<Arc<StorageDb>>,
    pub(super) storage_newer_schema_blocked: Arc<AtomicBool>,
    pub(super) read_only: bool,
    pub(super) registry: Arc<CleanerRegistry>,
    pub(super) monitor_tx: Mutex<Option<std::sync::mpsc::Sender<MonitorReq>>>,
    pub(super) last_disk_scan_metrics: Mutex<Option<CachedDiskScanMetrics>>,
    pub(super) io_tracker: Arc<Mutex<IoTracker>>,
    pub(super) bandwidth_sampler: Arc<Mutex<BandwidthSampler>>,
    pub(super) inspector: Arc<dyn ProcessInspector>,
    pub(super) signaler: Arc<dyn ProcessSignaler>,
    pub(super) elevation_runner: Arc<dyn ElevationRunner>,
    pub(super) hygiene_cli_runner: Arc<dyn HygieneCliRunner>,
    pub(super) timer_runner: Arc<dyn TimerCommandRunner>,
    pub(super) allow_live_host_hygiene_cli: bool,
    pub(super) guard: SafetyGuard,
    pub(super) daemon_endpoint_override: Option<DaemonEndpoint>,
    pub(super) probe_daemon_on_update: bool,
}

pub(crate) fn open_storage_rw_graceful(
    db_path: &Path,
    newer_schema_blocked: Option<&AtomicBool>,
) -> Result<Option<StorageDb>, BroomieError> {
    if newer_schema_blocked.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Ok(None);
    }
    match StorageDb::open(db_path) {
        Ok(db) => Ok(Some(db)),
        Err(err) if err.is_newer_schema_version() => {
            let already_logged =
                newer_schema_blocked.is_some_and(|flag| flag.swap(true, Ordering::AcqRel));
            if !already_logged {
                tracing::warn!(
                    %err,
                    path = %db_path.display(),
                    supported_schema = broomie_storage::LATEST_SCHEMA_VERSION,
                    "telemetry database uses a newer schema version than supported by this build; continuing with local telemetry storage disabled"
                );
            }
            Ok(None)
        }
        Err(err) => Err(err.into()),
    }
}

pub(super) fn open_storage_ro_graceful(
    db_path: &Path,
    newer_schema_blocked: Option<&AtomicBool>,
) -> Result<Option<StorageDb>, BroomieError> {
    if newer_schema_blocked.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Ok(None);
    }
    match StorageDb::open_read_only(db_path) {
        Ok(db) => Ok(db),
        Err(err) if err.is_newer_schema_version() => {
            let already_logged =
                newer_schema_blocked.is_some_and(|flag| flag.swap(true, Ordering::AcqRel));
            if !already_logged {
                tracing::warn!(
                    %err,
                    path = %db_path.display(),
                    supported_schema = broomie_storage::LATEST_SCHEMA_VERSION,
                    "telemetry database uses a newer schema version than supported by this build; continuing with read-only telemetry storage disabled"
                );
            }
            Ok(None)
        }
        Err(err) => Err(err.into()),
    }
}

pub(super) fn open_storage_or_read_only(
    existing: Option<Arc<StorageDb>>,
    db_path: &Path,
    newer_schema_blocked: &AtomicBool,
) -> Result<Option<Arc<StorageDb>>, BroomieError> {
    if let Some(db) = existing {
        Ok(Some(db))
    } else {
        Ok(open_storage_ro_graceful(db_path, Some(newer_schema_blocked))?.map(Arc::new))
    }
}

impl RealCoreBackend {
    /// Initializes a live [`RealCoreBackend`] using resolved OS paths, detected platform profile,
    /// persisted `config.toml`, and `telemetry.db`.
    pub fn new() -> Result<Self, BroomieError> {
        let paths = StandardPaths::resolve()?;
        Self::new_with_paths(paths)
    }

    /// Initializes a live [`RealCoreBackend`] using explicit [`StandardPaths`].
    ///
    /// If `telemetry.db` on disk uses a schema version newer than [`broomie_storage::LATEST_SCHEMA_VERSION`],
    /// degrades gracefully to `storage = None` instead of failing startup or altering the newer DB.
    pub fn new_with_paths(paths: StandardPaths) -> Result<Self, BroomieError> {
        let profile = PlatformProfile::detect();
        let config = BroomieConfig::load_or_default(&paths)?;
        let blocked = Arc::new(AtomicBool::new(false));
        let storage = open_storage_rw_graceful(&paths.broomie_telemetry_db(), Some(&blocked))?;
        let no_daemon = std::env::var(BROOMIE_NO_DAEMON_ENV).is_ok_and(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
        });
        let mut backend = Self::with_context(profile, paths, config, storage)?;
        backend.storage_newer_schema_blocked = blocked;
        backend.probe_daemon_on_update = !no_daemon;
        Ok(backend)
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
        let blocked = Arc::new(AtomicBool::new(false));
        let storage = open_storage_ro_graceful(&paths.broomie_telemetry_db(), Some(&blocked))?;
        let mut backend = Self::with_context(profile, paths, config, storage)?.with_read_only(true);
        backend.storage_newer_schema_blocked = blocked;
        Ok(backend)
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
        let allow_live_host_hygiene_cli = paths.is_real_home();
        Ok(Self {
            profile,
            paths,
            config: RwLock::new(config),
            config_save_lock: Arc::new(tokio::sync::Mutex::new(())),
            storage: storage.map(Arc::new),
            storage_newer_schema_blocked: Arc::new(AtomicBool::new(false)),
            read_only: false,
            registry,
            monitor_tx: Mutex::new(None),
            last_disk_scan_metrics: Mutex::new(None),
            io_tracker: Arc::new(Mutex::new(IoTracker::new())),
            bandwidth_sampler: Arc::new(Mutex::new(BandwidthSampler::new())),
            inspector: sys.clone(),
            signaler: sys,
            elevation_runner: Arc::new(SystemElevationRunner),
            hygiene_cli_runner: Arc::new(OsHygieneCliRunner),
            timer_runner: Arc::new(OsTimerCommandRunner),
            allow_live_host_hygiene_cli,
            guard,
            daemon_endpoint_override: None,
            probe_daemon_on_update: false,
        })
    }

    /// Overrides the daemon IPC endpoint inspected during self-update pre-flight (primarily for tests).
    pub fn with_daemon_endpoint(mut self, endpoint: DaemonEndpoint) -> Self {
        self.daemon_endpoint_override = Some(endpoint);
        self.probe_daemon_on_update = true;
        self
    }

    pub(crate) fn with_storage_newer_schema_blocked(mut self, blocked: Arc<AtomicBool>) -> Self {
        self.storage_newer_schema_blocked = blocked;
        self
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

    /// Overrides the CLI tool runner used by scheduled Dev Cache Sweep (primarily for isolated tests).
    pub fn with_hygiene_cli_runner(mut self, runner: Arc<dyn HygieneCliRunner>) -> Self {
        self.hygiene_cli_runner = runner;
        self.allow_live_host_hygiene_cli = true;
        self
    }

    /// Overrides the OS timer command runner used by Auto-Hygiene schedule commands (primarily for tests).
    pub fn with_timer_runner(mut self, runner: Arc<dyn TimerCommandRunner>) -> Self {
        self.timer_runner = runner;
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

    pub(super) fn read_config(&self) -> BroomieConfig {
        self.config.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub(super) fn write_config(&self, new_cfg: BroomieConfig) {
        if let Ok(mut guard) = self.config.write() {
            *guard = new_cfg;
        }
    }

    pub(super) async fn emit(events: &mpsc::Sender<CoreEvent>, event: CoreEvent) {
        if let Err(err) = events.send(event).await {
            tracing::debug!(%err, "core event receiver dropped");
        }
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
                Self::emit(
                    &events,
                    CoreEvent::PlatformDetected(Box::new(self.profile.clone())),
                )
                .await;
                Ok(())
            }

            CoreCommand::ScanCleaners {
                profile,
                filter,
                idle_days_override,
                include_recent_projects,
                sweep_days,
            } => {
                self.cmd_scan_cleaners(
                    profile,
                    filter,
                    idle_days_override,
                    include_recent_projects,
                    sweep_days,
                    events,
                    cancel,
                )
                .await
            }

            CoreCommand::CleanItems {
                items,
                mode,
                allow_active,
            } => {
                self.cmd_clean_items(items, mode, allow_active, events, cancel)
                    .await
            }

            CoreCommand::CleanItemsElevated {
                items,
                mode,
                allow_active,
                credential,
            } => {
                self.cmd_clean_items_elevated(items, mode, allow_active, credential, events, cancel)
                    .await
            }

            CoreCommand::RecordElevatedAudit {
                item,
                outcome,
                error,
            } => self.cmd_record_elevated_audit(*item, outcome, error).await,

            CoreCommand::SampleResources => self.cmd_sample_resources(events).await,
            CoreCommand::ScanAgents => self.cmd_scan_agents(events).await,
            CoreCommand::ReapAgents { action, dry_run } => {
                self.cmd_reap_agents(action, dry_run, events).await
            }

            CoreCommand::ScanDisk { root, max_depth } => {
                self.cmd_scan_disk(root, max_depth, events, cancel).await
            }
            CoreCommand::ListHiddenSpaceInsights => {
                self.cmd_list_hidden_space_insights(events).await
            }
            CoreCommand::RunHiddenSpaceInsightCleanup { insight_id, action } => {
                self.cmd_run_hidden_space_insight_cleanup(insight_id, action, events, cancel)
                    .await
            }
            CoreCommand::FindLargeOld { root, filter } => {
                self.cmd_find_large_old(root, filter, events, cancel).await
            }
            CoreCommand::FindDuplicates {
                root,
                min_size_bytes,
                include_empty_broken,
            } => {
                self.cmd_find_duplicates(root, min_size_bytes, include_empty_broken, events, cancel)
                    .await
            }
            CoreCommand::FindMediaDuplicates {
                root,
                max_hamming_distance,
                include_video,
            } => {
                self.cmd_find_media_duplicates(
                    root,
                    max_hamming_distance,
                    include_video,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::ScanBrokenFiles {
                root,
                check_bad_extensions,
            } => {
                self.cmd_scan_broken_files(root, check_bad_extensions, events, cancel)
                    .await
            }

            CoreCommand::ListSentinelEvents { limit } => {
                self.cmd_list_sentinel_events(limit, events).await
            }
            CoreCommand::SentinelStatus => self.cmd_sentinel_status(events).await,
            CoreCommand::InstallSentinelService => self.cmd_install_sentinel_service(events).await,
            CoreCommand::UninstallSentinelService => {
                self.cmd_uninstall_sentinel_service(events).await
            }
            CoreCommand::TakeJunkSnapshot => self.cmd_take_junk_snapshot(events).await,
            CoreCommand::GenerateJunkReport { since_hours } => {
                self.cmd_generate_junk_report(since_hours, events).await
            }
            CoreCommand::InstallRadarTimer { interval_minutes } => {
                self.cmd_install_radar_timer(interval_minutes, events).await
            }
            CoreCommand::UninstallRadarTimer => self.cmd_uninstall_radar_timer(events).await,
            CoreCommand::ListAuditLogs { limit } => self.cmd_list_audit_logs(limit, events).await,
            CoreCommand::ListDiagnosticLogs { limit } => {
                self.cmd_list_diagnostic_logs(limit, events).await
            }
            CoreCommand::ClearDiagnosticLogs { cleared_after } => {
                self.cmd_clear_diagnostic_logs(cleared_after).await
            }

            CoreCommand::ListStartup => self.cmd_list_startup(events).await,
            CoreCommand::SetStartupEnabled { entry, enabled } => {
                self.cmd_set_startup_enabled(entry, enabled, events).await
            }
            CoreCommand::GetAutoStartStatus => self.cmd_get_autostart_status(events).await,
            CoreCommand::SetAutoStart { enabled, mode } => {
                self.cmd_set_autostart(enabled, mode, events).await
            }
            CoreCommand::ListInstalledApps => self.cmd_list_installed_apps(events).await,
            CoreCommand::FindAppRemnants { app_filter } => {
                self.cmd_find_app_remnants(app_filter, events).await
            }
            CoreCommand::ScanAppLeftovers { app_identifier } => {
                self.cmd_scan_app_leftovers(app_identifier, events, cancel)
                    .await
            }
            CoreCommand::UninstallApp {
                app_identifier,
                remnants_only,
                mode,
                keep_data,
                selected_remnant_paths,
            } => {
                self.cmd_uninstall_app(
                    app_identifier,
                    remnants_only,
                    mode,
                    keep_data,
                    selected_remnant_paths,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::ScanOrphanedAppData => {
                self.cmd_scan_orphaned_app_data(events, cancel).await
            }
            CoreCommand::ScanOutdatedPackages => {
                self.cmd_scan_outdated_packages(events, cancel).await
            }
            CoreCommand::SampleHardwareHealth => {
                self.cmd_sample_hardware_health(events, cancel).await
            }
            CoreCommand::SampleProcessNetwork { top } => {
                self.cmd_sample_process_network(top, events, cancel).await
            }
            CoreCommand::ScanOptimizations => self.cmd_scan_optimizations(events).await,
            CoreCommand::ApplyOptimization {
                recommendation,
                dry_run,
                credential,
            } => {
                self.cmd_apply_optimization(*recommendation, dry_run, credential, events, cancel)
                    .await
            }

            CoreCommand::RunSmartCareScan => self.cmd_run_smart_care_scan(events, cancel).await,
            CoreCommand::ApplySmartCareSafe { items, dry_run } => {
                self.cmd_apply_smart_care_safe(items, dry_run, events, cancel)
                    .await
            }
            CoreCommand::RunHygieneProfile {
                profile_name,
                dry_run,
            } => {
                self.cmd_run_hygiene_profile(profile_name, dry_run, events, cancel)
                    .await
            }
            CoreCommand::RadarTimerStatus => self.cmd_radar_timer_status(events).await,
            CoreCommand::AcknowledgeSentinelEvent { id } => {
                self.cmd_acknowledge_sentinel_event(id, events).await
            }
            CoreCommand::HygieneTimerStatus { profile_name } => {
                self.cmd_hygiene_timer_status(profile_name, events).await
            }
            CoreCommand::InstallHygieneTimer {
                profile_name,
                interval_hours,
            } => {
                self.cmd_install_hygiene_timer(profile_name, interval_hours, events)
                    .await
            }
            CoreCommand::UninstallHygieneTimer { profile_name } => {
                self.cmd_uninstall_hygiene_timer(profile_name, events).await
            }
            CoreCommand::SetHygieneSchedule {
                profile_name,
                enabled,
                interval_hours,
                stale_days,
            } => {
                self.cmd_set_hygiene_schedule(
                    profile_name,
                    enabled,
                    interval_hours,
                    stale_days,
                    events,
                )
                .await
            }
            CoreCommand::ScanExternalVolume { root } => {
                self.cmd_scan_external_volume(root, events, cancel).await
            }
            CoreCommand::CheckUpdate {
                repo,
                target_package,
                force,
                current_version,
            } => {
                self.cmd_check_update(repo, target_package, force, current_version, events)
                    .await
            }
            CoreCommand::ApplyUpdate {
                repo,
                target_package,
                force,
            } => {
                self.cmd_apply_update(repo, target_package, force, events, cancel)
                    .await
            }
            CoreCommand::GetTouchIdStatus => self.cmd_get_touchid_status(events).await,
            CoreCommand::SetTouchId {
                enabled,
                dry_run,
                credential,
            } => {
                self.cmd_set_touchid(enabled, dry_run, credential, events, cancel)
                    .await
            }
            CoreCommand::ScanUniversalApps { root } => {
                self.cmd_scan_universal_apps(root, events).await
            }
            CoreCommand::SlimUniversalApps {
                paths: bundle_paths,
                dry_run,
                credential,
            } => {
                self.cmd_slim_universal_apps(bundle_paths, dry_run, credential, events, cancel)
                    .await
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

            CoreCommand::ScanCloudStorage => self.cmd_scan_cloud_storage(events, cancel).await,
            CoreCommand::DeduplicateGroupZeroLoss {
                keep,
                targets,
                action,
                dry_run,
            } => {
                self.cmd_deduplicate_group_zero_loss(keep, targets, action, dry_run, events, cancel)
                    .await
            }
            CoreCommand::SaveDiskSnapshot {
                root,
                label,
                max_depth,
            } => {
                self.cmd_save_disk_snapshot(root, label, max_depth, events, cancel)
                    .await
            }
            CoreCommand::ListDiskSnapshots { root, limit } => {
                self.cmd_list_disk_snapshots(root, limit, events).await
            }
            CoreCommand::DiffDiskSnapshots {
                before_id,
                after_id,
                root,
                max_entries,
            } => {
                self.cmd_diff_disk_snapshots(before_id, after_id, root, max_entries, events, cancel)
                    .await
            }
            CoreCommand::DeleteDiskSnapshot { id } => {
                self.cmd_delete_disk_snapshot(id, events).await
            }
            CoreCommand::ExportDiskSnapshotNcdu {
                snapshot_id,
                root,
                out_path,
            } => {
                self.cmd_export_disk_snapshot_ncdu(snapshot_id, root, out_path, events, cancel)
                    .await
            }
            CoreCommand::ScanAppFactoryReset { app } => {
                self.cmd_scan_app_factory_reset(*app, events, cancel).await
            }
            CoreCommand::ScanForcedUninstall { target } => {
                self.cmd_scan_forced_uninstall(target, events, cancel).await
            }
            CoreCommand::BuildSentinelLeftoverItems { event_id } => {
                self.cmd_build_sentinel_leftover_items(event_id, events)
                    .await
            }
            CoreCommand::InspectBrowserDomainStorage => {
                self.cmd_inspect_browser_domain_storage(events, cancel)
                    .await
            }
            CoreCommand::ListBrowserExtensions => {
                self.cmd_list_browser_extensions(events, cancel).await
            }
            CoreCommand::SamplePredictiveSmart => {
                self.cmd_sample_predictive_smart(events, cancel).await
            }
            CoreCommand::GenerateCleanupPlan {
                profile,
                deletion_mode,
                filter,
            } => {
                self.cmd_generate_cleanup_plan(profile, deletion_mode, filter, events, cancel)
                    .await
            }
            CoreCommand::ScanAiModels => self.cmd_scan_ai_models(events, cancel).await,
            CoreCommand::ScanAgentStorage => self.cmd_scan_agent_storage(events, cancel).await,
            CoreCommand::ScanGitHygiene { roots } => {
                self.cmd_scan_git_hygiene(roots, events, cancel).await
            }
            CoreCommand::OptimizeGitRepos { targets, dry_run } => {
                self.cmd_optimize_git_repos(targets, dry_run, events, cancel)
                    .await
            }
            CoreCommand::ScanDevInfra => self.cmd_scan_dev_infra(events, cancel).await,
            CoreCommand::AuditPersistence { hide_verified_os } => {
                self.cmd_audit_persistence(hide_verified_os, events, cancel)
                    .await
            }
            CoreCommand::LookupVirusTotalHash { sha256 } => {
                self.cmd_lookup_virustotal_hash(sha256, events, cancel)
                    .await
            }
            CoreCommand::InspectFileMetadata { path } => {
                self.cmd_inspect_file_metadata(path, events, cancel).await
            }
            CoreCommand::ScrubFileMetadata { paths, dry_run } => {
                self.cmd_scrub_file_metadata(paths, dry_run, events, cancel)
                    .await
            }
            CoreCommand::ScanOsTraces => self.cmd_scan_os_traces(events, cancel).await,
            CoreCommand::AuditSecretHygiene { max_files } => {
                self.cmd_audit_secret_hygiene(max_files, events, cancel)
                    .await
            }
            CoreCommand::FixSshKeyPermissions { path, dry_run } => {
                self.cmd_fix_ssh_key_permissions(path, dry_run, events, cancel)
                    .await
            }
            CoreCommand::AuditPrivacyPermissions => {
                self.cmd_audit_privacy_permissions(events, cancel).await
            }
            CoreCommand::ProbeVolumeSanitization { path } => {
                self.cmd_probe_volume_sanitization(path, events, cancel)
                    .await
            }
            CoreCommand::InspectVolumeSpaceBreakdown {
                root,
                scanned_bytes,
                cloud_apparent_bytes,
            } => {
                self.cmd_inspect_volume_space_breakdown(
                    root,
                    scanned_bytes,
                    cloud_apparent_bytes,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::InspectCollectorBasketRisks { items } => {
                self.cmd_inspect_collector_basket_risks(items, events, cancel)
                    .await
            }
            CoreCommand::CleanCollectorBasket {
                items,
                mode,
                allow_nested_project_markers,
            } => {
                self.cmd_clean_collector_basket(
                    items,
                    mode,
                    allow_nested_project_markers,
                    events,
                    cancel,
                )
                .await
            }
            CoreCommand::PlanUniversalUpgrade { policy_override } => {
                self.cmd_plan_universal_upgrade(policy_override, events, cancel)
                    .await
            }
            CoreCommand::ApplyUniversalUpgrade { plan, dry_run } => {
                self.cmd_apply_universal_upgrade(*plan, dry_run, events, cancel)
                    .await
            }
            CoreCommand::ExportMachineBundle { out_path } => {
                self.cmd_export_machine_bundle(out_path, events, cancel)
                    .await
            }
            CoreCommand::DiffMachineBundles { baseline_path } => {
                self.cmd_diff_machine_bundles(baseline_path, events, cancel)
                    .await
            }
            CoreCommand::SampleProcessBandwidth {
                enable_packet_probe,
            } => {
                self.cmd_sample_process_bandwidth(enable_packet_probe, events, cancel)
                    .await
            }
            CoreCommand::SampleDeepSensors => self.cmd_sample_deep_sensors(events, cancel).await,
            CoreCommand::ProfileBootTime => self.cmd_profile_boot_time(events, cancel).await,
            CoreCommand::CaptureInstallBaseline { label, roots } => {
                self.cmd_capture_install_baseline(label, roots, events, cancel)
                    .await
            }
            CoreCommand::DiffAndSaveInstallTrace { app_name, before } => {
                self.cmd_diff_and_save_install_trace(app_name, *before, events, cancel)
                    .await
            }
            CoreCommand::ListInstallTraces { limit } => {
                self.cmd_list_install_traces(limit, events).await
            }
            CoreCommand::DeleteInstallTrace { id } => {
                self.cmd_delete_install_trace(id, events).await
            }
            CoreCommand::ProtectFileInVault { path, watched_root } => {
                self.cmd_protect_file_in_vault(path, watched_root, events)
                    .await
            }
            CoreCommand::ListVaultEntries { limit } => {
                self.cmd_list_vault_entries(limit, events).await
            }
            CoreCommand::RestoreVaultEntry {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            } => {
                self.cmd_restore_vault_entry(
                    entry_id,
                    dest_override,
                    conflict_policy,
                    dry_run,
                    events,
                )
                .await
            }
            CoreCommand::PruneVaultExpired => self.cmd_prune_vault_expired(events).await,
            CoreCommand::RepairMp4WithReference {
                broken_path,
                reference_path,
                output_path,
                dry_run,
            } => {
                self.cmd_repair_mp4_with_reference(
                    broken_path,
                    reference_path,
                    output_path,
                    dry_run,
                    events,
                )
                .await
            }
            CoreCommand::GetSpaceReclaimedAnalytics { days } => {
                self.cmd_get_space_reclaimed_analytics(days, events).await
            }
            CoreCommand::EvaluateSmartCareContext { policy_override } => {
                self.cmd_evaluate_smart_care_context(policy_override, events, cancel)
                    .await
            }
            CoreCommand::ImportCleanerMlXml { source_label, xml } => {
                self.cmd_import_cleaner_ml_xml(source_label, xml, events)
                    .await
            }
            CoreCommand::InstallCommunityRulePack {
                filename,
                raw_toml,
                dry_run,
            } => {
                self.cmd_install_community_rule_pack(filename, raw_toml, dry_run, events)
                    .await
            }
            CoreCommand::InspectPackageDiskOwnership { root, max_files } => {
                self.cmd_inspect_package_disk_ownership(root, max_files, events, cancel)
                    .await
            }
            CoreCommand::InspectActiveCleanBlockers { items } => {
                self.cmd_inspect_active_clean_blockers(items, events, cancel)
                    .await
            }
            CoreCommand::QuitBlockingProcesses { targets, force } => {
                self.cmd_quit_blocking_processes(targets, force, events, cancel)
                    .await
            }

            cmd @ (CoreCommand::ScanTrashAndAuditUndo
            | CoreCommand::RestoreTrashItems { .. }
            | CoreCommand::EmptyTrash { .. }
            | CoreCommand::ListSnapshots
            | CoreCommand::BrowseSnapshotDir { .. }
            | CoreCommand::RestoreSnapshotItems { .. }
            | CoreCommand::ListRecoveryDrives
            | CoreCommand::InspectRecoverySource { .. }
            | CoreCommand::ReadRecoverySourceHex { .. }
            | CoreCommand::CheckRecoveryDestination { .. }
            | CoreCommand::StartRecoveryScan { .. }
            | CoreCommand::CreateDiskImage { .. }
            | CoreCommand::CreateDdrescueImage { .. }
            | CoreCommand::SearchLostPartitions { .. }
            | CoreCommand::ScanLostPartition { .. }
            | CoreCommand::PreviewRecoveryCandidate { .. }
            | CoreCommand::ExportRecoveryCandidates { .. }
            | CoreCommand::ListRecoverySessions { .. }
            | CoreCommand::LoadRecoverySession { .. }
            | CoreCommand::DeleteRecoverySession { .. }) => {
                let is_live_empty_trash = matches!(cmd, CoreCommand::EmptyTrash { dry_run: false });
                let res = execute_real_recovery_command(
                    cmd,
                    &self.paths,
                    self.storage.clone(),
                    self.read_only,
                    &self.guard,
                    &events,
                    &cancel,
                )
                .await;
                if res.is_ok() && is_live_empty_trash {
                    self.invalidate_disk_scan_metrics();
                }
                res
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

    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use broomie_cleaners::dev::docker::{
        DockerDfBreakdown, build_docker_items, build_podman_items,
    };

    use super::monitor_agents::safe_since_timestamp;
    use super::scan_clean::compute_scan_totals;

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

    #[test]
    fn newer_schema_warns_once_and_suppresses_repeated_reopen_spam() {
        use std::sync::Arc;

        use broomie_platform::StandardPaths;
        use broomie_storage::{LATEST_SCHEMA_VERSION, StorageDb};
        use tempfile::TempDir;
        use tracing_subscriber::prelude::*;

        use super::RealCoreBackend;
        use crate::diagnostics::{DiagnosticLevel, DiagnosticLogStore, TracingDiagnosticLayer};

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let db_path = paths.broomie_telemetry_db();

        {
            let db = StorageDb::open(&db_path).expect("seed baseline db");
            drop(db);
            let conn = rusqlite::Connection::open(&db_path).expect("raw open");
            conn.pragma_update(None, "user_version", LATEST_SCHEMA_VERSION + 1)
                .expect("bump user_version");
        }

        let store = Arc::new(DiagnosticLogStore::new(32));
        let subscriber =
            tracing_subscriber::registry().with(TracingDiagnosticLayer::with_store(store.clone()));

        tracing::subscriber::with_default(subscriber, || {
            let rw_backend = RealCoreBackend::new_with_paths(paths.clone())
                .expect("rw backend degrades gracefully");
            assert!(rw_backend.storage().is_none());

            // Repeated read/write open checks against the same backend must NOT re-log WARN.
            for _ in 0..5 {
                assert!(
                    super::open_storage_or_read_only(
                        rw_backend.storage.clone(),
                        &db_path,
                        &rw_backend.storage_newer_schema_blocked,
                    )
                    .expect("graceful ro check")
                    .is_none()
                );
                assert!(
                    super::open_storage_rw_graceful(
                        &db_path,
                        Some(&rw_backend.storage_newer_schema_blocked),
                    )
                    .expect("graceful rw check")
                    .is_none()
                );
            }

            let ro_backend = RealCoreBackend::new_read_only_with_paths(paths.clone())
                .expect("ro backend degrades gracefully");
            assert!(ro_backend.storage().is_none());
            for _ in 0..5 {
                assert!(
                    super::open_storage_ro_graceful(
                        &db_path,
                        Some(&ro_backend.storage_newer_schema_blocked),
                    )
                    .expect("graceful ro re-check")
                    .is_none()
                );
            }
        });

        let warnings: Vec<_> = store
            .snapshot()
            .into_iter()
            .filter(|e| e.level == DiagnosticLevel::Warn)
            .collect();
        assert_eq!(
            warnings.len(),
            2,
            "expected exactly 1 RW startup warn + 1 RO startup warn without spam, got: {warnings:?}"
        );
    }
}
