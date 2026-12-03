use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::LargeOldFilter;
use broomie_core::cleaners::CleanItem;
use broomie_core::platform::ElevationCredential;
use broomie_core::{
    AutoStartMode, BackendRuntimeInfo, BroomieError, CoreBackend, CoreCommand, CoreEvent,
    DeletionMode, OptimizationRecommendation, ScanProfile,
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
                    },
                    CoreCommand::SampleResources,
                    CoreCommand::SampleHardwareHealth,
                    CoreCommand::ScanAgents,
                    CoreCommand::GetAutoStartStatus,
                ];
                self.dispatch_section_commands(state, "Dashboard", cmds, cancel)
                    .await?;
            }
            GuiSection::Cleaner => {
                self.dispatch_command_cancellable(
                    state,
                    CoreCommand::ScanCleaners {
                        profile: ScanProfile::Quick,
                        filter: None,
                        idle_days_override: None,
                        include_recent_projects: false,
                    },
                    cancel,
                )
                .await?;
            }
            GuiSection::DevCaches => {
                self.dispatch_command_cancellable(
                    state,
                    CoreCommand::ScanCleaners {
                        profile: ScanProfile::Dev,
                        filter: None,
                        idle_days_override: Some(state.config.idle_days),
                        include_recent_projects: true,
                    },
                    cancel,
                )
                .await?;
            }
            GuiSection::Disk => {
                let home = self.backend.paths().home;
                let cmds = [
                    CoreCommand::ScanDisk {
                        root: home.clone(),
                        max_depth: Some(3),
                    },
                    CoreCommand::FindLargeOld {
                        root: home,
                        filter: LargeOldFilter {
                            min_size_bytes: state.large_min_size_mb.saturating_mul(1024 * 1024),
                            min_age_days: None,
                            top: 50,
                        },
                    },
                    CoreCommand::ListHiddenSpaceInsights,
                ];
                self.dispatch_section_commands(state, "Disk scan", cmds, cancel)
                    .await?;
            }
            GuiSection::Monitor => {
                let cmds = [
                    CoreCommand::SampleResources,
                    CoreCommand::SampleHardwareHealth,
                    CoreCommand::SampleProcessNetwork { top: 10 },
                ];
                self.dispatch_section_commands(state, "Monitor", cmds, cancel)
                    .await?;
            }
            GuiSection::Agents => {
                self.dispatch_command_cancellable(state, CoreCommand::ScanAgents, cancel)
                    .await?;
            }
            GuiSection::JunkRadar => {
                let cmds = [
                    CoreCommand::GenerateJunkReport {
                        since_hours: 24 * 7,
                    },
                    CoreCommand::SentinelStatus,
                    CoreCommand::ListSentinelEvents { limit: 20 },
                ];
                self.dispatch_section_commands(state, "Junk Radar", cmds, cancel)
                    .await?;
            }
            GuiSection::Optimize => {
                self.dispatch_command_cancellable(state, CoreCommand::ScanOptimizations, cancel)
                    .await?;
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
    pub async fn clean_items_elevated_cancellable(
        &self,
        state: &mut GuiState,
        items: Vec<CleanItem>,
        mode: DeletionMode,
        allow_active: bool,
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
                recommendation,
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

    /// Refreshes Sentinel service status and the 20 most recent read-only Sentinel events.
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
            CoreCommand::ListSentinelEvents { limit: 20 },
        ];
        self.dispatch_section_commands(state, "Sentinel", cmds, cancel)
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

    /// Refreshes all read-only sections (including Sentinel status and recent events) while
    /// preserving the caller's active `state.section`.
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
        if cancel.is_cancelled() {
            state.busy = false;
            return Err(GuiError::Cancelled);
        }

        state.busy = true;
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
    }
}
