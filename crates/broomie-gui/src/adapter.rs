use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use broomie_core::analyzer::LargeOldFilter;
use broomie_core::cleaners::{CleanItem, ScanFilter};
use broomie_core::monitor::ReapAction;
use broomie_core::platform::ElevationCredential;
use broomie_core::{
    AutoStartMode, BackendRuntimeInfo, BackgroundJobInfo, BroomieConfig, BroomieError, CoreBackend,
    CoreCommand, CoreEvent, DaemonControl, DeletionMode, OptimizationRecommendation, ScanProfile,
    UpdatePackage,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::GuiError;
use crate::state::{GuiSection, GuiState};

/// Asynchronous bridge connecting [`GuiState`] to any [`CoreBackend`] implementation.
pub struct GuiAdapter {
    backend: Arc<dyn CoreBackend>,
}

impl GuiAdapter {
    /// Creates a new [`GuiAdapter`] wrapping `backend`.
    pub fn new(backend: Arc<dyn CoreBackend>) -> Self {
        Self { backend }
    }

    /// Returns a reference to the underlying [`CoreBackend`].
    pub fn backend(&self) -> &Arc<dyn CoreBackend> {
        &self.backend
    }

    /// Returns the runtime metadata reported by the underlying [`CoreBackend`].
    pub fn runtime_info(&self) -> BackendRuntimeInfo {
        self.backend.runtime_info()
    }

    /// Returns the optional [`DaemonControl`] interface when connected to a shared daemon.
    pub fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> {
        self.backend.daemon_control()
    }

    /// Builds an initial [`GuiState`] seeded with the backend's platform profile and config.
    pub fn initial_state(&self) -> GuiState {
        GuiState::from_backend(self.backend.as_ref())
    }

    /// Switches `state.section` to `section` and dispatches the core commands required to
    /// populate that section's view data.
    pub async fn refresh_section(
        &self,
        state: &mut GuiState,
        section: GuiSection,
    ) -> Result<(), GuiError> {
        self.refresh_section_cancellable(state, section, CancellationToken::new())
            .await
    }

    /// Switches `state.section` to `section` and dispatches the core commands required to
    /// populate that section's view data, respecting `cancel`.
    pub async fn refresh_section_cancellable(
        &self,
        state: &mut GuiState,
        section: GuiSection,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        Box::pin(self.refresh_section_cancellable_inner(state, section, cancel)).await
    }

    #[inline(never)]
    async fn refresh_section_cancellable_inner(
        &self,
        state: &mut GuiState,
        section: GuiSection,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        state.section = section;
        match section {
            GuiSection::Dashboard => {
                let cmds = [
                    CoreCommand::DetectPlatform,
                    CoreCommand::ScanCleaners {
                        profile: state.config.default_profile,
                        filter: None,
                        idle_days_override: None,
                        include_recent_projects: false,
                        sweep_days: None,
                    },
                    CoreCommand::SampleResources,
                    CoreCommand::SampleHardwareHealth,
                    CoreCommand::ScanAgents,
                    CoreCommand::GetAutoStartStatus,
                    CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
                    CoreCommand::EvaluateSmartCareContext {
                        policy_override: None,
                    },
                ];
                self.dispatch_section_commands(state, "Dashboard", cmds, cancel)
                    .await?;
            }
            GuiSection::Cleaner => {
                let cmds = [
                    CoreCommand::ScanCleaners {
                        profile: ScanProfile::Quick,
                        filter: None,
                        idle_days_override: None,
                        include_recent_projects: false,
                        sweep_days: None,
                    },
                    CoreCommand::ScanCloudStorage,
                    CoreCommand::InspectBrowserDomainStorage,
                    CoreCommand::ScanOsTraces,
                    CoreCommand::AuditSecretHygiene { max_files: 64 },
                    CoreCommand::AuditPrivacyPermissions,
                    CoreCommand::ProbeVolumeSanitization {
                        path: self.backend.paths().home,
                    },
                ];
                self.dispatch_section_commands(state, "Cleaner", cmds, cancel)
                    .await?;
            }
            GuiSection::DevCaches => {
                let cmds = [
                    CoreCommand::ScanCleaners {
                        profile: ScanProfile::Dev,
                        filter: None,
                        idle_days_override: Some(state.dev_idle_days),
                        include_recent_projects: state.dev_include_recent,
                        sweep_days: state.dev_sweep_days.days(),
                    },
                    CoreCommand::ScanAiModels,
                    CoreCommand::ScanAgentStorage,
                    CoreCommand::ScanGitHygiene { roots: Vec::new() },
                    CoreCommand::ScanDevInfra,
                ];
                self.dispatch_section_commands(state, "Developer Cleanup", cmds, cancel)
                    .await?;
            }
            GuiSection::Disk => {
                if state.mounted_volumes.is_empty() {
                    state.mounted_volumes = broomie_core::platform::list_mounted_volumes();
                }
                let root = if state.disk_root.as_os_str().is_empty() {
                    self.backend.paths().home
                } else {
                    state.disk_root.clone()
                };
                let scanned_bytes = state
                    .disk_tree
                    .as_ref()
                    .filter(|t| t.path == root)
                    .map(|t| t.size_bytes)
                    .unwrap_or(0);
                let cloud_apparent_bytes = state
                    .disk_tree_extras
                    .as_ref()
                    .map(|e| e.cloud_stats.placeholder_apparent_bytes)
                    .unwrap_or(0);
                let cmds = [
                    CoreCommand::ScanDisk {
                        root: root.clone(),
                        max_depth: Some(3),
                    },
                    CoreCommand::FindLargeOld {
                        root: root.clone(),
                        filter: LargeOldFilter {
                            min_size_bytes: state.large_min_size_mb.saturating_mul(1024 * 1024),
                            min_age_days: state.large_age_filter.min_age_days(),
                            top: 500,
                            include_cloud_placeholders: state.large_include_cloud_placeholders,
                        },
                    },
                    CoreCommand::ListHiddenSpaceInsights,
                    CoreCommand::InspectVolumeSpaceBreakdown {
                        root: root.clone(),
                        scanned_bytes,
                        cloud_apparent_bytes,
                    },
                    CoreCommand::ScanCloudStorage,
                    CoreCommand::ListDiskSnapshots {
                        root: Some(root.clone()),
                        limit: 30,
                    },
                    CoreCommand::InspectPackageDiskOwnership {
                        root,
                        max_files: 5_000,
                    },
                ];
                self.dispatch_section_commands(state, "Disk scan", cmds, cancel)
                    .await?;
            }
            GuiSection::Recovery => {
                let prev_source = state.recovery.selected_source_path.clone();
                let cmds = [
                    CoreCommand::ScanTrashAndAuditUndo,
                    CoreCommand::ListSnapshots,
                    CoreCommand::ListRecoveryDrives,
                    CoreCommand::ListRecoverySessions { limit: 30 },
                    CoreCommand::SamplePredictiveSmart,
                    CoreCommand::ListVaultEntries { limit: 100 },
                ];
                self.dispatch_section_commands(state, "Recovery", cmds, cancel.clone())
                    .await?;
                let mut followups = Vec::new();
                if state.recovery.sub_tab == crate::state::RecoverySubTab::Snapshots
                    && state.recovery.snapshot_rel_path.as_os_str().is_empty()
                    && state.recovery.snapshot_entries.is_empty()
                    && let Some(snapshot_id) = state.recovery.selected_snapshot_id.clone()
                {
                    followups.push(CoreCommand::BrowseSnapshotDir {
                        snapshot_id,
                        rel_path: PathBuf::new(),
                    });
                }
                if prev_source.is_none()
                    && let Some(source_path) = state.recovery.selected_source_path.clone()
                {
                    if state.recovery.inspection.is_none() {
                        match self
                            .dispatch_command_cancellable(
                                state,
                                CoreCommand::InspectRecoverySource {
                                    source_path: source_path.clone(),
                                    unlocked_session_id: state
                                        .recovery
                                        .active_unlocked_session_id
                                        .clone(),
                                },
                                cancel.clone(),
                            )
                            .await
                        {
                            Ok(()) => {}
                            Err(GuiError::Cancelled) => return Err(GuiError::Cancelled),
                            Err(_) => {}
                        }
                    }
                    let blocked_by_perm = state
                        .recovery
                        .inspection
                        .as_ref()
                        .is_some_and(|i| i.permission_notice.is_some());
                    if state.recovery.sector_hex_bytes.is_empty() && !blocked_by_perm {
                        match self
                            .dispatch_command_cancellable(
                                state,
                                CoreCommand::ReadRecoverySourceHex {
                                    source_path,
                                    offset: state.recovery.sector_hex_offset,
                                    length: 512,
                                },
                                cancel.clone(),
                            )
                            .await
                        {
                            Ok(()) => {}
                            Err(GuiError::Cancelled) => return Err(GuiError::Cancelled),
                            Err(_) => {}
                        }
                    }
                }
                for cmd in followups {
                    match self
                        .dispatch_command_cancellable(state, cmd, cancel.clone())
                        .await
                    {
                        Ok(()) => {}
                        Err(GuiError::Cancelled) => return Err(GuiError::Cancelled),
                        Err(_) => {}
                    }
                }
            }
            GuiSection::Monitor => {
                let cmds = [
                    CoreCommand::SampleResources,
                    CoreCommand::SampleHardwareHealth,
                    CoreCommand::SamplePredictiveSmart,
                    CoreCommand::SampleProcessNetwork { top: 10 },
                    CoreCommand::SampleProcessBandwidth {
                        enable_packet_probe: None,
                    },
                    CoreCommand::SampleDeepSensors,
                    CoreCommand::ProfileBootTime,
                ];
                self.dispatch_section_commands(state, "Monitor", cmds, cancel)
                    .await?;
            }
            GuiSection::Agents => {
                let mut cmds = vec![CoreCommand::ScanAgents];
                if state.agent_storage.is_none() {
                    cmds.push(CoreCommand::ScanAgentStorage);
                }
                self.dispatch_section_commands(state, "Coding Agents", cmds, cancel)
                    .await?;
            }
            GuiSection::JunkRadar => {
                let cmds = [
                    CoreCommand::GenerateJunkReport {
                        since_hours: state.radar_since_hours,
                    },
                    CoreCommand::RadarTimerStatus,
                    CoreCommand::SentinelStatus,
                    CoreCommand::ListSentinelEvents { limit: 50 },
                    CoreCommand::ListAuditLogs { limit: 100 },
                ];
                self.dispatch_section_commands(state, "Junk Radar", cmds, cancel)
                    .await?;
            }
            GuiSection::AppsStartup => {
                let cmds = [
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
                        hide_verified_os: state.persistence_hide_verified_os,
                    },
                    CoreCommand::ListInstallTraces { limit: 50 },
                ];
                self.dispatch_section_commands(state, "Apps & Startup", cmds, cancel)
                    .await?;
            }
            GuiSection::Schedules => {
                let cmds: Vec<CoreCommand> = state
                    .ensured_hygiene_profiles()
                    .into_iter()
                    .map(|profile| CoreCommand::HygieneTimerStatus {
                        profile_name: profile.name,
                    })
                    .collect();
                self.dispatch_section_commands(state, "Schedules", cmds, cancel)
                    .await?;
            }
            GuiSection::Optimize => {
                let cmds = vec![
                    CoreCommand::ScanOptimizations,
                    CoreCommand::GetTouchIdStatus,
                    CoreCommand::ScanOsTraces,
                    CoreCommand::AuditSecretHygiene { max_files: 64 },
                    CoreCommand::AuditPrivacyPermissions,
                ];
                self.dispatch_section_commands(state, "Optimize", cmds, cancel)
                    .await?;
            }
            GuiSection::Settings => {
                self.dispatch_command_cancellable(
                    state,
                    CoreCommand::GetAutoStartStatus,
                    cancel.clone(),
                )
                .await?;
                state.runtime_info = self.backend.runtime_info();
                if let Some(ctrl) = self.daemon_control() {
                    match ctrl.daemon_status().await {
                        Ok(status) => state.daemon_status = Some(status),
                        Err(_) => state.daemon_status = None,
                    }
                } else {
                    state.daemon_status = None;
                }
            }
            GuiSection::Update => {
                state.runtime_info = self.backend.runtime_info();
                let now = Instant::now();
                if !cancel.is_cancelled()
                    && let Some(cmd) = state.automatic_update_check(now)
                {
                    state.mark_automatic_update_check_started(now);
                    let res = self.dispatch_command_cancellable(state, cmd, cancel).await;
                    state.update_checking = false;
                    res?;
                }
            }
            GuiSection::About => {
                state.runtime_info = self.backend.runtime_info();
            }
            GuiSection::Logs => {
                state.mark_logs_read();
                self.dispatch_command_cancellable(
                    state,
                    CoreCommand::ListDiagnosticLogs { limit: 200 },
                    cancel,
                )
                .await?;
            }
        }
        state.mark_section_loaded(section);
        Ok(())
    }

    /// Cleans `items` using `mode` without privilege elevation.
    pub async fn clean_items(
        &self,
        state: &mut GuiState,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
    ) -> Result<(), GuiError> {
        self.clean_items_cancellable(state, items, mode, allow_active, CancellationToken::new())
            .await
    }

    /// Cleans `items` using `mode` without privilege elevation, respecting `cancel`.
    pub async fn clean_items_cancellable(
        &self,
        state: &mut GuiState,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::CleanItems {
                items,
                mode,
                allow_active,
            },
            cancel,
        )
        .await
    }

    /// Cleans `items` using `mode` and the provided [`ElevationCredential`].
    pub async fn clean_items_elevated(
        &self,
        state: &mut GuiState,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
        credential: ElevationCredential,
    ) -> Result<(), GuiError> {
        self.clean_items_elevated_cancellable(
            state,
            items,
            mode,
            allow_active,
            credential,
            CancellationToken::new(),
        )
        .await
    }

    /// Cleans `items` using `mode` and the provided [`ElevationCredential`], respecting `cancel`.
    ///
    /// Fails closed on elevated items when `mode == DeletionMode::Trash`; callers with explicit
    /// user consent must use [`Self::clean_items_elevated_with_options`].
    pub async fn clean_items_elevated_cancellable(
        &self,
        state: &mut GuiState,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
        credential: ElevationCredential,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.clean_items_elevated_with_options(
            state,
            items,
            mode,
            allow_active,
            false,
            credential,
            cancel,
        )
        .await
    }

    /// Cleans `items` using `mode`, explicit permanent-elevated consent, and [`ElevationCredential`].
    #[allow(clippy::too_many_arguments)]
    pub async fn clean_items_elevated_with_options(
        &self,
        state: &mut GuiState,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
        allow_permanent_for_elevated: bool,
        credential: ElevationCredential,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::CleanItemsElevated {
                items,
                mode,
                allow_active,
                credential,
                allow_permanent_for_elevated,
            },
            cancel,
        )
        .await
    }

    /// Applies an [`OptimizationRecommendation`] with explicit user consent and optional elevation.
    pub async fn apply_optimization(
        &self,
        state: &mut GuiState,
        recommendation: OptimizationRecommendation,
        dry_run: bool,
        credential: ElevationCredential,
    ) -> Result<(), GuiError> {
        self.apply_optimization_cancellable(
            state,
            recommendation,
            dry_run,
            credential,
            CancellationToken::new(),
        )
        .await
    }

    /// Applies an [`OptimizationRecommendation`] respecting `cancel`.
    pub async fn apply_optimization_cancellable(
        &self,
        state: &mut GuiState,
        recommendation: OptimizationRecommendation,
        dry_run: bool,
        credential: ElevationCredential,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::ApplyOptimization {
                recommendation: Box::new(recommendation),
                dry_run,
                credential,
            },
            cancel,
        )
        .await
    }

    /// Runs a read-only Smart Care assessment across safe junk, optimizations, agent anomalies,
    /// and directory hygiene.
    pub async fn run_smart_care_scan(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.run_smart_care_scan_cancellable(state, CancellationToken::new())
            .await
    }

    /// Runs a read-only Smart Care assessment respecting `cancel`.
    pub async fn run_smart_care_scan_cancellable(
        &self,
        state: &mut GuiState,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(state, CoreCommand::RunSmartCareScan, cancel)
            .await
    }

    /// Applies strictly safe, unprivileged, non-active Smart Care [`CleanItem`]s.
    pub async fn apply_smart_care_safe(
        &self,
        state: &mut GuiState,
        items: Vec<CleanItem>,
        dry_run: bool,
    ) -> Result<(), GuiError> {
        self.apply_smart_care_safe_cancellable(state, items, dry_run, CancellationToken::new())
            .await
    }

    /// Applies strictly safe Smart Care [`CleanItem`]s respecting `cancel`.
    pub async fn apply_smart_care_safe_cancellable(
        &self,
        state: &mut GuiState,
        items: Vec<CleanItem>,
        dry_run: bool,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::ApplySmartCareSafe { items, dry_run },
            cancel,
        )
        .await
    }

    /// Scans `root` for perceptual media duplicates (image dHash, audio metadata, optional
    /// video dHash via external `ffmpeg`).
    pub async fn scan_media_duplicates(
        &self,
        state: &mut GuiState,
        root: PathBuf,
        max_hamming_distance: u32,
        include_video: bool,
    ) -> Result<(), GuiError> {
        self.scan_media_duplicates_cancellable(
            state,
            root,
            max_hamming_distance,
            include_video,
            CancellationToken::new(),
        )
        .await
    }

    /// Scans `root` for perceptual media duplicates respecting `cancel`.
    pub async fn scan_media_duplicates_cancellable(
        &self,
        state: &mut GuiState,
        root: PathBuf,
        max_hamming_distance: u32,
        include_video: bool,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::FindMediaDuplicates {
                root,
                max_hamming_distance,
                include_video,
            },
            cancel,
        )
        .await
    }

    /// Scans `root` for structurally broken files and optional magic-byte extension mismatches.
    pub async fn scan_broken_files(
        &self,
        state: &mut GuiState,
        root: PathBuf,
        check_bad_extensions: bool,
    ) -> Result<(), GuiError> {
        self.scan_broken_files_cancellable(
            state,
            root,
            check_bad_extensions,
            CancellationToken::new(),
        )
        .await
    }

    /// Scans `root` for structurally broken files and extension mismatches respecting `cancel`.
    pub async fn scan_broken_files_cancellable(
        &self,
        state: &mut GuiState,
        root: PathBuf,
        check_bad_extensions: bool,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::ScanBrokenFiles {
                root,
                check_bad_extensions,
            },
            cancel,
        )
        .await
    }

    /// Scans `root` for exact BLAKE3 duplicates and directory hygiene issues.
    pub async fn scan_exact_duplicates_cancellable(
        &self,
        state: &mut GuiState,
        root: PathBuf,
        min_size_bytes: u64,
        include_empty_broken: bool,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::FindDuplicates {
                root,
                min_size_bytes,
                include_empty_broken,
            },
            cancel,
        )
        .await
    }

    /// Scans a mounted external volume or directory for cross-OS metadata junk.
    pub async fn scan_external_volume(
        &self,
        state: &mut GuiState,
        root: PathBuf,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::ScanExternalVolume { root },
            CancellationToken::new(),
        )
        .await
    }

    /// Refreshes Sentinel service status and recent read-only Sentinel events.
    pub async fn refresh_sentinel(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.refresh_sentinel_cancellable(state, CancellationToken::new())
            .await
    }

    /// Refreshes Sentinel service status and recent events respecting `cancel`.
    pub async fn refresh_sentinel_cancellable(
        &self,
        state: &mut GuiState,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        let cmds = [
            CoreCommand::SentinelStatus,
            CoreCommand::ListSentinelEvents { limit: 50 },
        ];
        self.dispatch_section_commands(state, "Sentinel", cmds, cancel)
            .await
    }

    /// Acknowledges a Sentinel event by database row `id`.
    pub async fn acknowledge_sentinel_event(
        &self,
        state: &mut GuiState,
        id: i64,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::AcknowledgeSentinelEvent { id },
            CancellationToken::new(),
        )
        .await
    }

    /// Scans orphaned application data remnants and outdated packages without slowing initial boot.
    pub async fn refresh_orphans_and_outdated(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.refresh_orphans_and_outdated_cancellable(state, CancellationToken::new())
            .await
    }

    /// Scans orphaned application data remnants and outdated packages respecting `cancel`.
    pub async fn refresh_orphans_and_outdated_cancellable(
        &self,
        state: &mut GuiState,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        let cmds = [
            CoreCommand::ScanOrphanedAppData,
            CoreCommand::ScanOutdatedPackages,
        ];
        self.dispatch_section_commands(state, "Orphans & Outdated", cmds, cancel)
            .await
    }

    /// Installs the opt-in read-only Sentinel background watcher service.
    pub async fn install_sentinel(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.install_sentinel_cancellable(state, CancellationToken::new())
            .await
    }

    /// Installs the opt-in read-only Sentinel background watcher service respecting `cancel`.
    pub async fn install_sentinel_cancellable(
        &self,
        state: &mut GuiState,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(state, CoreCommand::InstallSentinelService, cancel)
            .await
    }

    /// Uninstalls the opt-in Sentinel background watcher service.
    pub async fn uninstall_sentinel(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.uninstall_sentinel_cancellable(state, CancellationToken::new())
            .await
    }

    /// Uninstalls the opt-in Sentinel background watcher service respecting `cancel`.
    pub async fn uninstall_sentinel_cancellable(
        &self,
        state: &mut GuiState,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(state, CoreCommand::UninstallSentinelService, cancel)
            .await
    }

    /// Runs the broken-files & filesystem hygiene scanner respecting `cancel`.
    pub async fn scan_hygiene_cancellable(
        &self,
        state: &mut GuiState,
        root: std::path::PathBuf,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(state, CoreCommand::ScanHygiene { root }, cancel)
            .await
    }

    /// Reaps coding agents according to `action`.
    pub async fn reap_agents(
        &self,
        state: &mut GuiState,
        action: ReapAction,
        dry_run: bool,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::ReapAgents { action, dry_run },
            CancellationToken::new(),
        )
        .await
    }

    /// Refreshes the OS login auto-start status.
    pub async fn refresh_auto_start(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.refresh_auto_start_cancellable(state, CancellationToken::new())
            .await
    }

    /// Refreshes the OS login auto-start status respecting `cancel`.
    pub async fn refresh_auto_start_cancellable(
        &self,
        state: &mut GuiState,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(state, CoreCommand::GetAutoStartStatus, cancel)
            .await
    }

    /// Enables or disables OS login auto-start for `mode`.
    pub async fn set_auto_start(
        &self,
        state: &mut GuiState,
        enabled: bool,
        mode: AutoStartMode,
    ) -> Result<(), GuiError> {
        self.set_auto_start_cancellable(state, enabled, mode, CancellationToken::new())
            .await
    }

    /// Enables or disables OS login auto-start for `mode`, respecting `cancel`.
    pub async fn set_auto_start_cancellable(
        &self,
        state: &mut GuiState,
        enabled: bool,
        mode: AutoStartMode,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::SetAutoStart { enabled, mode },
            cancel,
        )
        .await
    }

    /// Persists `config` atomically via the backend.
    pub async fn save_config(
        &self,
        state: &mut GuiState,
        config: BroomieConfig,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::SaveConfig(Box::new(config)),
            CancellationToken::new(),
        )
        .await
    }

    /// Checks GitHub Releases for `UpdatePackage::Gui` updates.
    pub async fn check_gui_update(
        &self,
        state: &mut GuiState,
        repo: String,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::CheckUpdate {
                repo,
                target_package: UpdatePackage::Gui,
                force: true,
                current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            },
            CancellationToken::new(),
        )
        .await
    }

    /// Applies a verified `UpdatePackage::Gui` update without forcing daemon shutdown.
    pub async fn apply_gui_update(
        &self,
        state: &mut GuiState,
        repo: String,
    ) -> Result<(), GuiError> {
        self.apply_gui_update_with_force(state, repo, false).await
    }

    /// Applies a verified `UpdatePackage::Gui` update, optionally force-stopping any busy daemon.
    pub async fn apply_gui_update_with_force(
        &self,
        state: &mut GuiState,
        repo: String,
        force: bool,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(
            state,
            CoreCommand::ApplyUpdate {
                repo,
                target_package: UpdatePackage::Gui,
                force,
            },
            CancellationToken::new(),
        )
        .await
    }

    /// Generates a deterministic, SHA-256-verified [`broomie_core::CleanupPlan`].
    pub async fn generate_cleanup_plan(
        &self,
        state: &mut GuiState,
        profile: ScanProfile,
        deletion_mode: DeletionMode,
        filter: Option<ScanFilter>,
    ) -> Result<(), GuiError> {
        self.dispatch_command(
            state,
            CoreCommand::GenerateCleanupPlan {
                profile,
                deletion_mode,
                filter,
            },
        )
        .await
    }

    /// Scans local AI/LLM model runtimes, orphan blobs, and duplicate weights.
    pub async fn scan_ai_models(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::ScanAiModels)
            .await
    }

    /// Scans AI coding agent storage (Cursor, Claude Code, Cline, etc.).
    pub async fn scan_agent_storage(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::ScanAgentStorage)
            .await
    }

    /// Scans Git repositories under `roots` for bloat and orphaned worktrees.
    pub async fn scan_git_hygiene(
        &self,
        state: &mut GuiState,
        roots: Vec<PathBuf>,
    ) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::ScanGitHygiene { roots })
            .await
    }

    /// Scans Mobile SDKs, toolchains, containers, and VM virtual disks.
    pub async fn scan_dev_infra(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::ScanDevInfra)
            .await
    }

    /// Audits OS persistence items with local signature/package trust verification.
    pub async fn audit_persistence(
        &self,
        state: &mut GuiState,
        hide_verified_os: bool,
    ) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::AuditPersistence { hide_verified_os })
            .await
    }

    /// Performs an opt-in VirusTotal SHA-256 reputation lookup.
    pub async fn lookup_virustotal_hash(
        &self,
        state: &mut GuiState,
        sha256: String,
    ) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::LookupVirusTotalHash { sha256 })
            .await
    }

    /// Inspects embedded metadata (EXIF/XMP/PDF) on `path`.
    pub async fn inspect_file_metadata(
        &self,
        state: &mut GuiState,
        path: PathBuf,
    ) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::InspectFileMetadata { path })
            .await
    }

    /// Losslessly scrubs embedded metadata from `paths`.
    pub async fn scrub_file_metadata(
        &self,
        state: &mut GuiState,
        paths: Vec<PathBuf>,
        dry_run: bool,
    ) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::ScrubFileMetadata { paths, dry_run })
            .await
    }

    /// Discovers OS activity traces (XBEL, macOS SharedFileList, Windows Jump Lists).
    pub async fn scan_os_traces(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::ScanOsTraces)
            .await
    }

    /// Runs a strictly-redacted developer secret hygiene audit.
    pub async fn audit_secret_hygiene(
        &self,
        state: &mut GuiState,
        max_files: usize,
    ) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::AuditSecretHygiene { max_files })
            .await
    }

    /// Fixes weak SSH private key permissions inside `~/.ssh` to `0600`.
    pub async fn fix_ssh_key_permissions(
        &self,
        state: &mut GuiState,
        path: PathBuf,
        dry_run: bool,
    ) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::FixSshKeyPermissions { path, dry_run })
            .await
    }

    /// Audits cross-platform application privacy permissions (Flatpak / TCC / ConsentStore).
    pub async fn audit_privacy_permissions(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::AuditPrivacyPermissions)
            .await
    }

    /// Probes storage media characteristics for NIST SP 800-88 Rev. 2 sanitization guidance.
    pub async fn probe_volume_sanitization(
        &self,
        state: &mut GuiState,
        path: PathBuf,
    ) -> Result<(), GuiError> {
        self.dispatch_command(state, CoreCommand::ProbeVolumeSanitization { path })
            .await
    }

    /// Queries live daemon status and background jobs when connected to a shared daemon.
    pub async fn refresh_daemon_jobs(
        &self,
    ) -> Result<(broomie_core::DaemonStatusInfo, Vec<BackgroundJobInfo>), GuiError> {
        let Some(ctrl) = self.daemon_control() else {
            return Err(GuiError::Other(
                "Not connected to background daemon".to_string(),
            ));
        };
        let status = ctrl.daemon_status().await?;
        let jobs = ctrl.list_background_jobs().await?;
        Ok((status, jobs))
    }

    /// Submits a detached background job to the daemon.
    pub async fn submit_background_job(
        &self,
        label: String,
        cmd: CoreCommand,
    ) -> Result<BackgroundJobInfo, GuiError> {
        let Some(ctrl) = self.daemon_control() else {
            return Err(GuiError::Other(
                "Not connected to background daemon".to_string(),
            ));
        };
        Ok(ctrl.submit_background_job(label, cmd).await?)
    }

    /// Cancels a running daemon background job by `job_id`.
    pub async fn cancel_background_job(&self, job_id: String) -> Result<bool, GuiError> {
        let Some(ctrl) = self.daemon_control() else {
            return Err(GuiError::Other(
                "Not connected to background daemon".to_string(),
            ));
        };
        Ok(ctrl.cancel_background_job(job_id).await?)
    }

    /// Requests graceful or forced shutdown of the background daemon.
    pub async fn request_daemon_shutdown(
        &self,
        graceful: bool,
        force: bool,
    ) -> Result<(bool, String), GuiError> {
        let Some(ctrl) = self.daemon_control() else {
            return Err(GuiError::Other(
                "Not connected to background daemon".to_string(),
            ));
        };
        Ok(ctrl.request_shutdown(graceful, force).await?)
    }

    /// Refreshes all read-only sections while preserving the caller's active `state.section`.
    pub async fn refresh_all(&self, state: &mut GuiState) -> Result<(), GuiError> {
        self.refresh_all_cancellable(state, CancellationToken::new())
            .await
    }

    /// Refreshes all read-only sections respecting `cancel`.
    pub async fn refresh_all_cancellable(
        &self,
        state: &mut GuiState,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        let original_section = state.section;
        let res = async {
            for section in GuiSection::ALL {
                self.refresh_section_cancellable(state, section, cancel.clone())
                    .await?;
            }
            Ok(())
        }
        .await;
        state.section = original_section;
        res
    }

    /// Executes a single [`CoreCommand`] against the backend and drains every emitted
    /// [`CoreEvent`] into `state`.
    pub async fn dispatch_command(
        &self,
        state: &mut GuiState,
        cmd: CoreCommand,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(state, cmd, CancellationToken::new())
            .await
    }

    /// Executes a single [`CoreCommand`] with an explicit [`CancellationToken`] and drains
    /// emitted [`CoreEvent`]s into `state`.
    pub async fn dispatch_command_cancellable(
        &self,
        state: &mut GuiState,
        cmd: CoreCommand,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        Box::pin(self.dispatch_command_cancellable_inner(state, cmd, cancel)).await
    }

    #[inline(never)]
    async fn dispatch_command_cancellable_inner(
        &self,
        state: &mut GuiState,
        cmd: CoreCommand,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        if cancel.is_cancelled() {
            state.busy = false;
            return Err(GuiError::Cancelled);
        }

        state.busy = true;
        let automatic_check = matches!(&cmd, CoreCommand::CheckUpdate { force: false, .. });
        let (cmd_module, cmd_feature) = cmd.feature_context();
        let (tx, mut rx) = mpsc::channel::<CoreEvent>(64);
        let backend = Arc::clone(&self.backend);
        let cancel_bg = cancel.clone();

        let exec_fut = async move { backend.execute(cmd, tx, cancel_bg).await };
        let drain_fut = async {
            while let Some(event) = rx.recv().await {
                state.apply_event(event);
            }
        };

        let (exec_res, ()) = tokio::join!(exec_fut, drain_fut);
        state.busy = false;
        if let Err(err) = exec_res {
            if matches!(err, BroomieError::Cancelled) || cancel.is_cancelled() {
                return Err(GuiError::Cancelled);
            }
            if let BroomieError::ElevationAuthFailed(msg) = err {
                if let Some(prompt) = &state.elevation_prompt
                    && prompt.submitting
                {
                    state.apply_event(CoreEvent::ElevationAuthFailed(msg.clone()));
                }
                return Err(GuiError::ElevationAuthFailed(msg));
            }
            if automatic_check && matches!(&err, BroomieError::UpdateCheckUnavailable(_)) {
                state.record_silent_update_check_failure(cmd_module, cmd_feature, err.to_string());
                return Ok(());
            }
            state.status_message = format!("Command failed: {err}");
            return Err(GuiError::Core(err));
        }
        Ok(())
    }

    async fn dispatch_section_commands(
        &self,
        state: &mut GuiState,
        section_label: &str,
        cmds: impl IntoIterator<Item = CoreCommand>,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        let cmds: Vec<CoreCommand> = cmds.into_iter().collect();
        Box::pin(async move {
            let mut first_err: Option<GuiError> = None;
            for cmd in cmds {
                match self
                    .dispatch_command_cancellable(state, cmd, cancel.clone())
                    .await
                {
                    Ok(()) => {}
                    Err(GuiError::Cancelled) => return Err(GuiError::Cancelled),
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
            if let Some(err) = first_err {
                state.status_message = format!("{section_label} partially updated ({err})");
                return Err(err);
            }
            Ok(())
        })
        .await
    }
}
