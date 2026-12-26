use crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};

use crate::app::{
    AgentStorageAgeFilter, AgentStorageSortBy, AgentsSubView, AppState, CleanerCategoryFilter,
    CleanerSubView, CleanupSortBy, CloudSortBy, DevEcosystem, DevSortBy, DevSubView, DiskSubView,
    DomainFilterMode, DomainSortBy, LogsJobsOverlayTab, MonitorSubView, OrphanConfidenceFilter,
    OrphanSortBy, RadarSubView, RecoverySubView, TabId, ToolsSubView,
};

/// Semantic actions driving the Elm/TEA update loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    NextTab,
    PrevTab,
    SelectTab(TabId),
    MoveUp,
    MoveDown,
    PageUp,
    PageDown,
    MoveLeft,
    MoveRight,
    EnterItem,
    GoBack,
    ToggleSelect,
    SelectSafe,
    OpenSearch,
    OpenCommandPalette,
    ToggleHelp,
    TriggerScan,
    TriggerClean,
    OpenElevationModal,
    SubmitElevationPassword,
    ToggleElevationMode,
    ExecuteElevation,
    CopyElevationCmd,
    ClearSessionElevationPassword,
    ReapSelected,
    ForceTreeKill,
    ReapParent,
    ReapAllOrphans,
    TakeSnapshot,
    InstallRadarTimer,
    UninstallRadarTimer,
    ToggleSentinelService,
    ToggleAutoStart,
    SaveConfig,
    Confirm,
    Cancel,
    Quit,
    CycleTheme,
    CycleLanguage,
    CycleIconSet,
    ToggleFocusPane,
    SortProcesses,
    CycleAppsSort,
    ToggleAppsSortDir,
    CycleCleanupSort,
    ToggleCleanupSortDir,
    SortCleanupBySize,
    SetCleanerItemsSort(CleanupSortBy),
    SetOsTracesSort(CleanupSortBy),
    SetExternalSort(CleanupSortBy),
    SetDomainSort(DomainSortBy),
    SetCloudSort(CloudSortBy),
    CycleDevSort,
    ToggleDevSortDir,
    SetDevSort(DevSortBy),
    CycleOrphanSort,
    ToggleOrphanSortDir,
    SetOrphanSort(OrphanSortBy),
    SetCleanerCategoryFilter(CleanerCategoryFilter),
    SetDomainFilterMode(DomainFilterMode),
    SetDevEcosystemFilter(Option<DevEcosystem>),
    SetOrphanConfidenceFilter(OrphanConfidenceFilter),
    InspectVolumeSpaceBreakdown,
    CycleDiskColorMode,
    BasketAddFocused,
    BasketConfirmClean,
    BasketClear,
    OpenUpgradesSubView,
    PlanUniversalUpgrade,
    ApplyUniversalUpgrade,
    ExportMachineBundle,
    RecoveryCreateDdrescueImage,
    RecoverySearchLostPartitions,
    RecoveryScanSelectedPartition,
    SelectMonitorSubView(MonitorSubView),
    SelectAgentsSubView(AgentsSubView),
    SelectToolsSubView(ToolsSubView),
    ToggleLogsJobsOverlay,
    OpenJobsOverlay,
    SwitchLogsJobsOverlayTab,
    SelectLogsJobsOverlayTab(LogsJobsOverlayTab),
    NextInnerSubView,
    PrevInnerSubView,
    CycleLogFilter,
    CycleLogSessionFilter,
    CycleCleanerCategoryFilter,
    CycleDevEcosystemFilter,
    CycleDomainFilterMode,
    ToggleDomainAllowlist,
    CleanSafeItems,
    CopyBugReport,
    CopyAllBugReports,
    SaveDiagnosticReport,
    CopyOptimizationCmd,
    DryRunSelectedOptimization,
    CopyReleaseUrl,
    ApplyUpdate,
    ToggleAutoCheckUpdates,
    ResetSkippedUpdateVersion,
    CopySystemInfo,
    ForceUpdate,
    ConfirmForceUpdate,
    SkipUpdateVersion,
    RemindLaterUpdate,
    OpenUpdateNotesFromModal,
    ClearDiagnosticLogs,
    DismissToasts,
    CycleLargeThreshold,
    ToggleDiskBarMode,
    ToggleDiskSizeBasis,
    CycleSpaceLensViewMode,
    ToggleMediaDupeMode,
    SelectMediaSimilars,
    CycleMediaSelectStrategy,
    MediaPrevPage,
    MediaNextPage,
    RecoveryUndo,
    RecoveryEmptyTrash,
    RecoveryToggleScanMode,
    RecoveryToggleTreeView,
    RecoveryCreateImage,
    RecoveryDeleteSession,
    RecoveryPreview,
    RecoveryToggleAllowFailingDrive,
    DedupeZeroLossReflink,
    DedupeZeroLossHardlink,
    DedupeZeroLossExtent,
    SaveDiskSnapshot,
    ListDiskSnapshots,
    DiffDiskSnapshots,
    ExportDiskSnapshotNcdu,
    AppFactoryReset,
    ForcedUninstall,
    CleanSentinelLeftovers,
    GenerateCleanupPlan,
    ToggleShredMode,
    ScanOsTraces,
    ScanAiModels,
    DedupeAiModelsReflink,
    ScanAgentStorage,
    CycleAgentStorageAgeFilter,
    SetAgentStorageAgeFilter(AgentStorageAgeFilter),
    PromptAgentStorageCustomAgeDays,
    SelectFilteredAgentStorage,
    SetAgentStorageSort(AgentStorageSortBy),
    ScanGitHygiene,
    ScanDevInfra,
    AuditPersistence,
    TogglePersistenceHideVerifiedOs,
    LookupVirusTotalHash,
    AuditSecretHygiene,
    FixSshKeyPermissions,
    AuditPrivacyPermissions,
    InspectFileMetadata,
    ScrubFileMetadata,
    CaptureInstallBaseline,
    DiffInstallTrace,
    DeleteSelectedInstallTrace,
    OpenInstallTraces,
    OpenRecoveryVault,
    RecoveryVaultRestore,
    RecoveryVaultPrune,
    RecoveryRepairMp4,
    RefreshSpaceAnalytics,
    EvaluateSmartCareContext,
    InspectPackageDiskOwnership,
    CycleDeletionMode,
    CycleDockerRuntimeFilter,
    SelectAllDockerSafeModerate,
    DryRunCleanupPlan,
    ExportCleanReportMarkdown,
    PromptExportCleanupPlan,
    PromptVerifyCleanupPlan,
    PromptExternalVolumeScan,
    CycleIdleDaysPreset,
    ToggleIncludeRecentProjects,
    CycleCargoSweepOption,
    PromptDiskRoot,
    CycleLargeAgeFilter,
    CycleMediaHammingDistance,
    ToggleMediaIncludeVideo,
    CleanSelectedBrokenOrBadExt,
    PromptSaveDiskSnapshotLabel,
    PromptDiffDiskSnapshots,
    DeleteSelectedDiskSnapshot,
    JumpToRecoveryImageFirst,
    ReapAllOrphansDryRun,
    ToggleAgentsCatalog,
    CycleAuditModeFilter,
    CycleAuditOutcomeFilter,
    OpenUninstallReview,
    ToggleUninstallRemnantsOnly,
    ToggleUninstallKeepData,
    CleanSelectedInstallTraceItems,
    PromptInstallBaselineLabel,
    PromptInstallDiffAppName,
    CycleOrphanConfidenceFilter,
    CycleExtensionFilter,
    ToggleUpgradeDryRun,
    CycleUpgradeManagerFilter,
    TogglePinSelectedPackage,
    PromptDiffMachineBundles,
    RunHygieneProfile { dry_run: bool },
    CycleHygieneProfile,
    CycleHygieneCadence,
    ToggleHygieneTimer,
    CycleHygieneCategory { dir: isize },
    ToggleHygieneCategory,
    SchedulesTogglePane,
    SchedulesActivateRow,
    SchedulesStepValue { dir: isize },
    ToggleDevCacheSweepSchedule,
    RunDevCacheSweep { dry_run: bool },
    ToggleTouchId { dry_run: bool },
    ScanUniversalApps,
    SlimUniversalApps,
    PromptSlimUniversalAppsRoot,
    PromptScrubMetadata { dry_run: bool },
    CancelSelectedDaemonJob,
    RequestDaemonShutdown,
    GrantSelectedPermission,
    PromptVaultProtectFile,
    PromptVaultRestoreDest,
    RecoveryPromptCustomSourceOrDest,
    RecoveryToggleConflictPolicy,
    RecoveryToggleDryRun,
    RecoveryCycleRecoverabilityFilter,
    RecoveryCycleMediaCategoryFilter,
    RecoveryHexStep(isize),
    RecoveryPromptHexOffset,
    RecoveryCycleDdrescueRetries,
    RecoveryPromptDdrescueMapfile,
    RecoveryPromptMp4Repair,
    ScanAgentUsage,
    ToggleMcpProbeLive,
    PinMcpBaseline,
    MigrateMcpSecret,
    SampleMcpFirewall,
    IsolateMcpSubtree,
    CaptureFlightCheckpoint,
    RewindFlightSession,
    ToggleFlightTerminateOnRewind,
    CreateSignedProposal,
    VerifySignedProposal,
    ApplySignedProposal,
    DryRunSignedProposal,
    DedupeWorktreeReflinks,
    DryRunWorktreeReflinks,
    BuildCausalForensics,
    RemediateCausalSpike,
    RefreshHelperStatus,
    InstallHelperService,
    UninstallHelperService,
    DryRunHelperInstall,
    // v0.13.0 actions
    ToggleMonitorPresetMode,
    MonitorPreset(u8),
    OpenPortFilter,
    ToggleMonitorAppGroups,
    ToggleMonitorBgServices,
    ExplainSelectedItem,
    ExplainSelectedItemWithAi,
    PromptInspectFileLocks,
    InspectSelectedMonitorLocks,
    SleepSelectedApp,
    WakeSelectedApp,
    RunProBalancePass { dry_run: bool },
    ToggleProBalance,
    CycleNetworkTimelineWindow,
    ToggleNetworkSilentMode,
    PromptExportNetworkPcap,
    PromptInspectNetworkPcap,
    EvaluateTriggersNow,
    PromptAddTriggerRule,
    DeleteSelectedTriggerRule,
    OpenCleanerUndo,
    PromptEmitCleanupScript,
    PromptImportWinapp2Ini,
    PromptWipeFreeSpace,
    ScanPupThreats,
    BatchQueueAddFocused,
    RunBatchUninstallQueue { dry_run: bool },
    ClearBatchUninstallQueue,
    PickWindowTarget,
    OpenQuarantineVault,
    PromptQuarantineFile,
    QuarantinePurgeSelected,
    ScanFilenameSanitize,
    ScanCorruptedVideosAndElf,
    // v0.14.0 Recovery Stage A/B/C & Homelab actions
    RecoveryPromptUnlockVolume,
    RecoveryCloseUnlockedVolume,
    RecoveryToggleDdrescueDomainMap,
    RecoveryPromptDdrescueFillMode,
    RecoveryAnalyzeBadSectorImpact,
    RecoveryCycleMp4Strategy,
    RecoveryRepairMp4Streaming,
    RecoveryBuildMacbTimeline,
    RecoveryPromptKeywordSearch,
    RecoveryToggleNsrlFilter,
    RecoveryDiffSnapper,
    RecoveryRollbackSnapper,
    RecoveryReloadCarvingRules,
    RecoveryPromptAcrStitch,
    RecoveryPromptVirtualRaid,
    RecoveryPromptEvacuationPlan,
    RecoveryExecuteEvacuation,
    ProbeSmartStoryAndBenchmark,
    PromptExportRmaBundle,
    PromptEcmpTraceroute,
    PreviewPrometheusMetrics,
    PromptRemoteUpgrade,
    ApplyRemoteUpgrade { dry_run: bool },
    PromptRemoteDiskSsh,
    // M4 Track C & D actions
    ForecastDiskExhaustion,
    InspectStoragePools,
    InspectNixGcRoots,
    RunFleetStatus,
    RunFleetProposals,
    // Feature-parity sync Waves 1, 2, 3
    ToggleUiMode,
    ToggleLargeIncludeCloud,
    CycleLargeCategoryFilter,
    CycleLargeSort,
    StabilizeMacosSigning,
    BlockerQuitAndClean,
    BlockerSkipRunning,
    BlockerForceClean,
    QuickUndoLastTrash,
    CycleMountedVolume,
    ToggleDiskReadonlyMounts,
    OpenPermissionsFromDisk,
    RunCustomDiskHook,
    InspectBtrfsCompsize,
    ExportDiskSnapshotNcdu2,
    SelectAllMediaNonKeep,
    OptimizeGitRepos,
    CompactWslVhdx,
    ApplyFilenameSanitize,
    AuditSecretHygieneAdvanced,
    PromptVerifyMachineBundle,
    UpdateAndRestart,
    CycleUpdateChannel,
    CloseLlmOverlay,
    LlmOverlayToggleOptIn,
    LlmOverlayConfirm,
    LlmOverlayOpenPresetPicker,
    LlmOverlayPromptApiKey,
    LlmOverlayFetchModels,
    LlmOverlayTestConnection,
    LlmOverlayDeleteProfile,
    VerifyAuditChain,
    RollbackAuditSnapshot,
    CyclePreMutationMode,
    RefreshBackupAudit,
    DedupeAiWeightsCow,
    EvaluateAgentQuotas,
    OpenPolicyEnvelopeOverlay,
    ClosePolicyEnvelopeOverlay,
    PolicyEnvelopeRefresh,
    PolicyEnvelopeDryRunSelected,
    PolicyEnvelopeRevokeSelected,
    ExportViewSvg,
    ToggleMonitorPaused,
    ToggleMonitorProcessSortDir,
    ToggleMonitorProcessTreeMode,
    CycleMonitorTimeWindow,
    CycleMonitorRefreshCadence,
    CycleProcessQuickFilter,
    ToggleMonitorProcessInspector,
    RequestQuitMonitorProcess { force: bool },
    ReniceSelectedMonitorProcess,
    CopyMonitorProcessCmd,
    ApplyNamedMonitorPreset(crate::app::MonitorPreset),
    ExportMonitorSnapshot(broomie_core::MonitorExportFormat),
    MonitorJumpProcessesByRam,
    PushOtlpMetricsNow,
    TestAlertSinksNow,
    ProbeSsdReadBenchmark,
    TogglePinSelectedMonitorProcess,
    ToggleMonitorProcessPinnedOnly,
    ToggleMonitorNetworkPortsView,
    CycleMonitorSocketStateFilter,
    CopySelectedListeningPortUrl,
    JumpToSelectedListeningPortProcess,
    ExportBootProfileCsv,
    MouseClick(u16, u16),
    MouseScroll(i16),
    MouseScrollAt { delta: i16, col: u16, row: u16 },
    InputEvent(KeyEvent),
    Noop,
}

/// Maps a crossterm [`KeyEvent`] into a semantic [`Action`] taking active modals/input focus into account.
pub fn map_key_event(key: KeyEvent, state: &AppState) -> Action {
    if key.kind == KeyEventKind::Release {
        return Action::Noop;
    }

    // Global quit shortcut (handles Ctrl+c, Ctrl+Shift+C / CapsLock, and raw ETX \x03)
    if (matches!(key.code, KeyCode::Char('c' | 'C'))
        && key.modifiers.contains(KeyModifiers::CONTROL))
        || key.code == KeyCode::Char('\x03')
    {
        return Action::Quit;
    }

    // Help overlay captures keys cleanly
    if state.show_help {
        return match key.code {
            KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q') => Action::ToggleHelp,
            KeyCode::Up | KeyCode::Char('k') => Action::MoveUp,
            KeyCode::Down | KeyCode::Char('j') => Action::MoveDown,
            _ => Action::Noop,
        };
    }

    // Command palette active
    if state.command_palette.is_some() {
        return match key.code {
            KeyCode::Esc => Action::Cancel,
            KeyCode::Enter => Action::Confirm,
            KeyCode::Up => Action::MoveUp,
            KeyCode::Down => Action::MoveDown,
            KeyCode::Char('p') if key.modifiers.contains(KeyModifiers::CONTROL) => Action::Cancel,
            _ => Action::InputEvent(key),
        };
    }

    // Elevation modal active
    if let Some(modal) = &state.elevation_modal {
        if modal.submitting {
            return Action::Noop;
        }
        if modal.entering_password {
            return match key.code {
                KeyCode::Esc => Action::Cancel,
                KeyCode::Enter => Action::SubmitElevationPassword,
                KeyCode::Tab => Action::ToggleElevationMode,
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    Action::InputEvent(key)
                }
                KeyCode::Char('y') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    Action::CopyElevationCmd
                }
                KeyCode::Char('e') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    Action::ExecuteElevation
                }
                KeyCode::Backspace => Action::InputEvent(key),
                KeyCode::Char(c)
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                        && !c.is_control() =>
                {
                    Action::InputEvent(key)
                }
                _ => Action::Noop,
            };
        }
        return match key.code {
            KeyCode::Char('p') | KeyCode::Tab if modal.password_supported => {
                Action::ToggleElevationMode
            }
            KeyCode::Char('e') | KeyCode::Enter => Action::ExecuteElevation,
            KeyCode::Char('y') => Action::CopyElevationCmd,
            KeyCode::Esc | KeyCode::Char('q') => Action::Cancel,
            _ => Action::Noop,
        };
    }

    // Text prompt modal active
    if state.prompt_modal.is_some() {
        return match key.code {
            KeyCode::Esc => Action::Cancel,
            KeyCode::Enter => Action::Confirm,
            _ => Action::InputEvent(key),
        };
    }

    // Running-apps pre-clean blocker modal active
    if state.running_apps_modal.is_some() {
        return match key.code {
            KeyCode::Char('q') | KeyCode::Enter => Action::BlockerQuitAndClean,
            KeyCode::Char('s') => Action::BlockerSkipRunning,
            KeyCode::Char('f') => Action::BlockerForceClean,
            KeyCode::Esc => Action::Cancel,
            _ => Action::Noop,
        };
    }

    // Confirm modal active
    if state.confirm_modal.is_some() {
        if state.uninstall_review.is_some() {
            return match key.code {
                KeyCode::Up | KeyCode::Char('k') => Action::MoveUp,
                KeyCode::Down | KeyCode::Char('j') => Action::MoveDown,
                KeyCode::Char(' ') => Action::ToggleSelect,
                KeyCode::Char('a') => Action::SelectSafe,
                KeyCode::Char('r') => Action::ToggleUninstallRemnantsOnly,
                KeyCode::Char('d') => Action::ToggleUninstallKeepData,
                KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => Action::Confirm,
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('q') => {
                    Action::Cancel
                }
                _ => Action::Noop,
            };
        }
        if let Some(modal) = &state.confirm_modal
            && matches!(
                modal.action,
                crate::app::ConfirmAction::UpdateAvailablePrompt
            )
        {
            return match key.code {
                KeyCode::Enter
                | KeyCode::Char('y')
                | KeyCode::Char('Y')
                | KeyCode::Char('u')
                | KeyCode::Char('U') => Action::Confirm,
                KeyCode::Char('s') | KeyCode::Char('S') => Action::SkipUpdateVersion,
                KeyCode::Char('l') | KeyCode::Char('L') => Action::RemindLaterUpdate,
                KeyCode::Char('0') => Action::OpenUpdateNotesFromModal,
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('q') => {
                    Action::RemindLaterUpdate
                }
                _ => Action::Noop,
            };
        }
        if let Some(modal) = &state.confirm_modal
            && matches!(
                modal.action,
                crate::app::ConfirmAction::ApplyUpdate
                    | crate::app::ConfirmAction::ForceApplyUpdate
            )
            && matches!(key.code, KeyCode::Char('f') | KeyCode::Char('F'))
        {
            return Action::ConfirmForceUpdate;
        }
        if let Some(modal) = &state.confirm_modal
            && matches!(
                modal.action,
                crate::app::ConfirmAction::CleanCollectorBasket { .. }
                    | crate::app::ConfirmAction::CleanLargeFiles { .. }
                    | crate::app::ConfirmAction::RecoveryEmptyTrash
            )
            && key.code == KeyCode::Char(' ')
        {
            return Action::ToggleSelect;
        }
        return match key.code {
            KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => Action::Confirm,
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('q') => {
                Action::Cancel
            }
            _ => Action::Noop,
        };
    }

    // Search input focused
    if state.search_active {
        return match key.code {
            KeyCode::Esc => Action::Cancel,
            KeyCode::Enter => Action::Confirm,
            _ => Action::InputEvent(key),
        };
    }

    // Normal mode global + view shortcuts
    if key.code == KeyCode::Char('p') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return Action::OpenCommandPalette;
    }

    if key.modifiers.contains(KeyModifiers::ALT)
        && matches!(key.code, KeyCode::Char('l') | KeyCode::Char('L'))
    {
        return Action::CycleLanguage;
    }

    if key.code == KeyCode::F(8)
        || (key.modifiers.contains(KeyModifiers::ALT)
            && matches!(key.code, KeyCode::Char('m') | KeyCode::Char('M')))
    {
        return Action::ToggleUiMode;
    }

    if key.modifiers.contains(KeyModifiers::ALT)
        && matches!(key.code, KeyCode::Char('e') | KeyCode::Char('E'))
        && state.trash_empty_shortcut_for_view().is_some()
    {
        return Action::RecoveryEmptyTrash;
    }

    if (key.code == KeyCode::Char('z') && key.modifiers.contains(KeyModifiers::CONTROL))
        || (key.modifiers.contains(KeyModifiers::ALT)
            && matches!(key.code, KeyCode::Char('u') | KeyCode::Char('U')))
    {
        return Action::QuickUndoLastTrash;
    }

    if key.modifiers.contains(KeyModifiers::ALT)
        && matches!(key.code, KeyCode::Char('n') | KeyCode::Char('N'))
        && (state.last_explanation.is_some() || state.selected_explainer_target().is_some())
    {
        return Action::ExplainSelectedItemWithAi;
    }

    if state.show_logs_jobs_overlay {
        return match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('L') | KeyCode::F(9) => {
                Action::ToggleLogsJobsOverlay
            }
            KeyCode::Tab
            | KeyCode::BackTab
            | KeyCode::Left
            | KeyCode::Right
            | KeyCode::Char('h')
            | KeyCode::Char('l')
            | KeyCode::Char('[')
            | KeyCode::Char(']') => Action::SwitchLogsJobsOverlayTab,
            KeyCode::Up | KeyCode::Char('k') => Action::MoveUp,
            KeyCode::Down | KeyCode::Char('j') => Action::MoveDown,
            KeyCode::PageUp => Action::PageUp,
            KeyCode::PageDown => Action::PageDown,
            KeyCode::Char('w') => Action::ToggleFocusPane,
            KeyCode::Char('s') | KeyCode::Char('r') => Action::TriggerScan,
            KeyCode::Char('e') if state.logs_jobs_tab == LogsJobsOverlayTab::Logs => {
                Action::SaveDiagnosticReport
            }
            KeyCode::Char('y') if state.logs_jobs_tab == LogsJobsOverlayTab::Logs => {
                Action::CopyBugReport
            }
            KeyCode::Char('Y') if state.logs_jobs_tab == LogsJobsOverlayTab::Logs => {
                Action::CopyAllBugReports
            }
            KeyCode::Char('f') if state.logs_jobs_tab == LogsJobsOverlayTab::Logs => {
                Action::CycleLogFilter
            }
            KeyCode::Char('o') if state.logs_jobs_tab == LogsJobsOverlayTab::Logs => {
                Action::CycleLogSessionFilter
            }
            KeyCode::Char('x') if state.logs_jobs_tab == LogsJobsOverlayTab::Logs => {
                Action::ClearDiagnosticLogs
            }
            KeyCode::Char('x') if state.logs_jobs_tab == LogsJobsOverlayTab::Jobs => {
                Action::CancelSelectedDaemonJob
            }
            KeyCode::Char('X') if state.logs_jobs_tab == LogsJobsOverlayTab::Jobs => {
                Action::RequestDaemonShutdown
            }
            KeyCode::Char('?') => Action::ToggleHelp,
            _ => Action::Noop,
        };
    }

    if state.show_policy_envelope_overlay {
        return match key.code {
            KeyCode::Esc | KeyCode::Char('q') => Action::ClosePolicyEnvelopeOverlay,
            KeyCode::Up | KeyCode::Char('k') => Action::MoveUp,
            KeyCode::Down | KeyCode::Char('j') => Action::MoveDown,
            KeyCode::Char('r') | KeyCode::Char('i') => Action::PolicyEnvelopeRefresh,
            KeyCode::Char('d') | KeyCode::Enter => Action::PolicyEnvelopeDryRunSelected,
            KeyCode::Char('x') | KeyCode::Char('R') => Action::PolicyEnvelopeRevokeSelected,
            KeyCode::Char('?') => Action::ToggleHelp,
            _ => Action::Noop,
        };
    }

    if state.show_llm_overlay {
        return match key.code {
            KeyCode::Esc | KeyCode::Char('q') => Action::CloseLlmOverlay,
            KeyCode::Up | KeyCode::Char('k') => Action::MoveUp,
            KeyCode::Down | KeyCode::Char('j') => Action::MoveDown,
            KeyCode::Enter => Action::LlmOverlayConfirm,
            KeyCode::Char('o') => Action::LlmOverlayToggleOptIn,
            KeyCode::Char('a') => Action::LlmOverlayOpenPresetPicker,
            KeyCode::Char('K') => Action::LlmOverlayPromptApiKey,
            KeyCode::Char('m') => Action::LlmOverlayFetchModels,
            KeyCode::Char('t') => Action::LlmOverlayTestConnection,
            KeyCode::Char('d') => Action::LlmOverlayDeleteProfile,
            KeyCode::Char('?') => Action::ToggleHelp,
            _ => Action::Noop,
        };
    }

    let is_disk = state.active_tab == TabId::Disk;
    let is_tools = matches!(state.active_tab, TabId::Apps | TabId::Optimize);
    let in_schedules = state.active_tab == TabId::Schedules;
    let in_hygiene = is_tools && state.tools_subview == ToolsSubView::Optimize;
    let in_settings = state.active_tab == TabId::Settings;
    let in_radar = state.active_tab == TabId::JunkRadar;
    let in_update = state.active_tab == TabId::Update;
    let in_about = state.active_tab == TabId::About;

    if key.modifiers.contains(KeyModifiers::ALT) && matches!(key.code, KeyCode::Char(',')) {
        return Action::SelectTab(TabId::Settings);
    }

    // Monitor preset mode (`p` + `0..9`, or `Esc` to cancel) without breaking global `0..9` tab switching
    if state.active_tab == TabId::Monitor && state.monitor_preset_mode {
        if let KeyCode::Char(c @ '0'..='9') = key.code
            && !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return Action::MonitorPreset((c as u8) - b'0');
        }
        return match key.code {
            KeyCode::Esc => Action::Cancel,
            KeyCode::Char('p') => Action::ToggleMonitorPresetMode,
            _ => Action::Noop,
        };
    }

    // Direct `Alt+0..Alt+9` Monitor presets
    if state.active_tab == TabId::Monitor
        && key.modifiers.contains(KeyModifiers::ALT)
        && let KeyCode::Char(c @ '0'..='9') = key.code
    {
        return Action::MonitorPreset((c as u8) - b'0');
    }

    if state.active_tab == TabId::Monitor && !in_radar {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('e' | 'E'))
        {
            return Action::ExportMonitorSnapshot(broomie_core::MonitorExportFormat::Markdown);
        }
        if key.modifiers == KeyModifiers::NONE && key.code == KeyCode::Char(' ') {
            return Action::ToggleMonitorPaused;
        }
        if key.modifiers == KeyModifiers::NONE
            && key.code == KeyCode::Char('t')
            && state.monitor_subview == MonitorSubView::Processes
        {
            return Action::ToggleMonitorProcessTreeMode;
        }
        if key.code == KeyCode::Char('T') && key.modifiers == KeyModifiers::SHIFT {
            return Action::CycleMonitorTimeWindow;
        }
        if key.code == KeyCode::Char('C') && key.modifiers == KeyModifiers::SHIFT {
            return Action::CycleMonitorRefreshCadence;
        }
        if key.code == KeyCode::Char('O') && key.modifiers == KeyModifiers::SHIFT {
            if state.config.ui_mode.is_power()
                && state.monitor_subview == MonitorSubView::Automation
            {
                return Action::PushOtlpMetricsNow;
            }
            return Action::ToggleMonitorProcessSortDir;
        }
        if key.code == KeyCode::Char('J') && key.modifiers == KeyModifiers::SHIFT {
            return Action::ExportMonitorSnapshot(broomie_core::MonitorExportFormat::Json);
        }
        if state.monitor_subview == MonitorSubView::Processes {
            match key.code {
                KeyCode::Char('i') if key.modifiers == KeyModifiers::NONE => {
                    return Action::ToggleMonitorProcessInspector;
                }
                KeyCode::Char('F') if key.modifiers == KeyModifiers::SHIFT => {
                    return Action::CycleProcessQuickFilter;
                }
                KeyCode::Char('x') if key.modifiers == KeyModifiers::NONE => {
                    return Action::RequestQuitMonitorProcess { force: false };
                }
                KeyCode::Char('K') if key.modifiers == KeyModifiers::SHIFT => {
                    return Action::RequestQuitMonitorProcess { force: true };
                }
                KeyCode::Char('n') if key.modifiers == KeyModifiers::NONE => {
                    return Action::ReniceSelectedMonitorProcess;
                }
                KeyCode::Char('*') => {
                    return Action::TogglePinSelectedMonitorProcess;
                }
                KeyCode::Char('M') if key.modifiers == KeyModifiers::SHIFT => {
                    return Action::ToggleMonitorProcessPinnedOnly;
                }
                _ => {}
            }
        }
        if state.monitor_subview == MonitorSubView::Network {
            match key.code {
                KeyCode::Char('L') if key.modifiers == KeyModifiers::SHIFT => {
                    return Action::ToggleMonitorNetworkPortsView;
                }
                KeyCode::Char('s')
                    if key.modifiers == KeyModifiers::NONE && !state.search_active =>
                {
                    return Action::CycleMonitorSocketStateFilter;
                }
                KeyCode::Char('y')
                    if key.modifiers == KeyModifiers::NONE && state.monitor_network_ports_view =>
                {
                    return Action::CopySelectedListeningPortUrl;
                }
                KeyCode::Char('x')
                    if key.modifiers == KeyModifiers::NONE && state.monitor_network_ports_view =>
                {
                    return Action::RequestQuitMonitorProcess { force: false };
                }
                KeyCode::Enter if state.monitor_network_ports_view => {
                    return Action::JumpToSelectedListeningPortProcess;
                }
                _ => {}
            }
        }
        if state.monitor_subview == MonitorSubView::Automation
            && state.config.ui_mode.is_power()
            && key.code == KeyCode::Char('X')
            && key.modifiers == KeyModifiers::SHIFT
        {
            return Action::ExportBootProfileCsv;
        }
    }

    match key.code {
        KeyCode::Char('q') => Action::Quit,
        KeyCode::Char('?') => Action::ToggleHelp,
        KeyCode::Char('/') => Action::OpenSearch,
        KeyCode::Tab | KeyCode::BackTab if in_schedules => Action::SchedulesTogglePane,
        KeyCode::Tab => Action::NextTab,
        KeyCode::BackTab => Action::PrevTab,
        KeyCode::Char('1') => Action::SelectTab(TabId::Dashboard),
        KeyCode::Char('2') => Action::SelectTab(TabId::Cleaner),
        KeyCode::Char('3') => Action::SelectTab(TabId::DevCaches),
        KeyCode::Char('4') => Action::SelectTab(TabId::Disk),
        KeyCode::Char('5') => Action::SelectTab(TabId::Apps),
        KeyCode::Char('6') => Action::SelectTab(TabId::Optimize),
        KeyCode::Char('7') => Action::SelectTab(TabId::Recovery),
        KeyCode::Char('8') => Action::SelectTab(TabId::Monitor),
        KeyCode::Char('9') => Action::SelectTab(TabId::Agents),
        KeyCode::Char('0') => Action::SelectTab(TabId::Settings),
        KeyCode::Char(',')
            if !(state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::SessionsImaging) =>
        {
            Action::SelectTab(TabId::Settings)
        }
        KeyCode::Char('R') if in_update => Action::UpdateAndRestart,
        KeyCode::Char('R') if state.active_tab != TabId::Agents => {
            Action::SelectTab(TabId::Recovery)
        }
        KeyCode::Char('L') => Action::ToggleLogsJobsOverlay,
        KeyCode::F(9) if !state.active_tasks.is_empty() || state.has_running_daemon_jobs() => {
            Action::OpenJobsOverlay
        }
        KeyCode::F(9) => Action::ToggleLogsJobsOverlay,

        KeyCode::Up | KeyCode::Char('k') => Action::MoveUp,
        KeyCode::Down | KeyCode::Char('j') => Action::MoveDown,
        KeyCode::PageUp => Action::PageUp,
        KeyCode::PageDown => Action::PageDown,
        KeyCode::Char('[') if in_radar => Action::PrevInnerSubView,
        KeyCode::Char(']') if in_radar => Action::NextInnerSubView,
        KeyCode::Char('[')
            if is_disk
                && state.disk_subview == DiskSubView::Duplicates
                && state.media_dupe_mode =>
        {
            Action::MediaPrevPage
        }
        KeyCode::Char(']')
            if is_disk
                && state.disk_subview == DiskSubView::Duplicates
                && state.media_dupe_mode =>
        {
            Action::MediaNextPage
        }
        KeyCode::Left | KeyCode::Char('h') if in_schedules => {
            Action::SchedulesStepValue { dir: -1 }
        }
        KeyCode::Right | KeyCode::Char('l') if in_schedules => {
            Action::SchedulesStepValue { dir: 1 }
        }
        KeyCode::Char('h') if in_hygiene => Action::CycleHygieneCategory { dir: -1 },
        KeyCode::Char('l') if in_hygiene => Action::CycleHygieneCategory { dir: 1 },
        KeyCode::Left | KeyCode::Char('h') | KeyCode::Char('[') => Action::MoveLeft,
        KeyCode::Right | KeyCode::Char('l') | KeyCode::Char(']') => Action::MoveRight,
        KeyCode::Enter if in_schedules => Action::SchedulesActivateRow,
        KeyCode::Enter => Action::EnterItem,
        KeyCode::Backspace => Action::GoBack,
        KeyCode::Esc => Action::Cancel,
        KeyCode::Char(' ') if in_schedules => Action::SchedulesActivateRow,
        KeyCode::Char(' ') => Action::ToggleSelect,

        KeyCode::Char('a') => {
            if is_tools && state.tools_subview == ToolsSubView::Optimize {
                Action::EnterItem
            } else if is_disk && state.disk_subview == DiskSubView::Tree {
                Action::BasketAddFocused
            } else if is_disk
                && state.disk_subview == DiskSubView::Duplicates
                && state.media_dupe_mode
            {
                Action::SelectMediaSimilars
            } else if is_tools && state.tools_subview == ToolsSubView::Apps {
                Action::BatchQueueAddFocused
            } else {
                Action::SelectSafe
            }
        }
        KeyCode::Char('s') | KeyCode::Char('r') => Action::TriggerScan,
        KeyCode::Char('c') if in_update => Action::CycleUpdateChannel,
        KeyCode::Char('c') if in_about => Action::CopySystemInfo,
        KeyCode::Char('c') if in_hygiene => Action::ToggleHygieneCategory,
        KeyCode::Char('c') => {
            if is_disk && state.disk_subview == DiskSubView::Tree {
                Action::CycleDiskColorMode
            } else {
                Action::TriggerClean
            }
        }
        KeyCode::Char('e') => {
            if is_tools && state.tools_subview == ToolsSubView::Upgrades {
                Action::ExportMachineBundle
            } else if state.active_tab == TabId::Monitor
                && state.monitor_subview == MonitorSubView::Automation
            {
                Action::EvaluateTriggersNow
            } else {
                Action::OpenElevationModal
            }
        }
        KeyCode::Char('y') => {
            if in_about {
                Action::CopySystemInfo
            } else if is_tools && state.tools_subview == ToolsSubView::Optimize {
                Action::CopyOptimizationCmd
            } else if in_update {
                Action::CopyReleaseUrl
            } else if state.active_tab == TabId::Monitor
                && state.monitor_subview == MonitorSubView::Processes
            {
                Action::CopyMonitorProcessCmd
            } else {
                Action::CopyElevationCmd
            }
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::Cleaner
                && state.cleaner_subview == CleanerSubView::Items =>
        {
            Action::CycleCleanerCategoryFilter
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::Cleaner
                && state.cleaner_subview == CleanerSubView::DomainPrivacy =>
        {
            Action::CycleDomainFilterMode
        }
        KeyCode::Char('u')
            if state.active_tab == TabId::Cleaner
                && state.cleaner_subview == CleanerSubView::DomainPrivacy =>
        {
            Action::ToggleDomainAllowlist
        }
        KeyCode::Char('F') if matches!(state.active_tab, TabId::Dashboard | TabId::Cleaner) => {
            Action::CleanSafeItems
        }
        KeyCode::Char('d') => Action::DismissToasts,
        KeyCode::Char('b') if is_disk && state.disk_subview == DiskSubView::Tree => {
            Action::ToggleDiskBarMode
        }
        KeyCode::Char('u') if is_disk && state.disk_subview == DiskSubView::Tree => {
            Action::ToggleDiskSizeBasis
        }
        KeyCode::Char('m') if is_disk && state.disk_subview == DiskSubView::Tree => {
            Action::CycleSpaceLensViewMode
        }
        KeyCode::Char('v') if is_disk => Action::InspectVolumeSpaceBreakdown,
        KeyCode::Char('B') if is_disk => Action::BasketConfirmClean,
        KeyCode::Char('X') if is_disk && state.disk_subview == DiskSubView::Tree => {
            Action::ExportViewSvg
        }
        KeyCode::Char('X')
            if is_disk
                && matches!(
                    state.disk_subview,
                    DiskSubView::LargeOld | DiskSubView::Duplicates
                ) =>
        {
            Action::RecoveryEmptyTrash
        }
        KeyCode::Char('X') if is_disk => Action::BasketClear,
        KeyCode::Char('X')
            if state.active_tab == TabId::Dashboard
                || (state.active_tab == TabId::Monitor && !in_radar) =>
        {
            Action::ExportViewSvg
        }
        KeyCode::Char('m') if is_disk && state.disk_subview == DiskSubView::LargeOld => {
            Action::CycleLargeThreshold
        }
        KeyCode::Char('m') if is_disk && state.disk_subview == DiskSubView::Duplicates => {
            Action::ToggleMediaDupeMode
        }
        KeyCode::Char('A')
            if is_disk
                && state.disk_subview == DiskSubView::Duplicates
                && state.media_dupe_mode =>
        {
            Action::CycleMediaSelectStrategy
        }
        KeyCode::Char('f') if is_disk && state.disk_subview == DiskSubView::Duplicates => {
            Action::DedupeZeroLossReflink
        }
        KeyCode::Char('H') if is_disk && state.disk_subview == DiskSubView::Duplicates => {
            Action::DedupeZeroLossHardlink
        }
        KeyCode::Char('z') if is_disk && state.disk_subview == DiskSubView::Duplicates => {
            Action::DedupeZeroLossExtent
        }
        KeyCode::Char('n') if is_disk => Action::SaveDiskSnapshot,
        KeyCode::Char('D') if is_disk => Action::DiffDiskSnapshots,
        KeyCode::Char('E') if is_disk => Action::ExportDiskSnapshotNcdu,
        KeyCode::Char('P') if is_disk => Action::InspectPackageDiskOwnership,
        KeyCode::Char('t') => Action::CycleTheme,
        KeyCode::Char('T') => Action::CycleDeletionMode,
        KeyCode::Char('M')
            if state.active_tab != TabId::Recovery
                && !(is_disk && state.disk_subview == DiskSubView::LargeOld) =>
        {
            Action::CycleDeletionMode
        }
        KeyCode::Char('I') => Action::CycleIconSet,
        KeyCode::Char('w') => Action::ToggleFocusPane,
        KeyCode::Char('W')
            if (is_tools && state.tools_subview != ToolsSubView::Upgrades)
                || in_radar
                || state.active_tab == TabId::Settings =>
        {
            Action::ToggleSentinelService
        }
        KeyCode::Char('W') if state.active_tab == TabId::DevCaches => Action::CycleCargoSweepOption,
        KeyCode::Char('f') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::AppFactoryReset
        }
        KeyCode::Char('x') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::ForcedUninstall
        }
        KeyCode::Char('u') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::OpenUninstallReview
        }
        KeyCode::Char('B') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::PromptInstallBaselineLabel
        }
        KeyCode::Char('G') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::PromptInstallDiffAppName
        }
        KeyCode::Char('K') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::CleanSelectedInstallTraceItems
        }
        KeyCode::Char('Q') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::RunBatchUninstallQueue { dry_run: false }
        }
        KeyCode::Char('C') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::ClearBatchUninstallQueue
        }
        KeyCode::Char('H') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::PickWindowTarget
        }
        KeyCode::Char('z') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::SleepSelectedApp
        }
        KeyCode::Char('Z') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::WakeSelectedApp
        }
        KeyCode::Char('N')
            if is_tools
                && matches!(
                    state.tools_subview,
                    ToolsSubView::Apps | ToolsSubView::Startup | ToolsSubView::Persistence
                ) =>
        {
            Action::ExplainSelectedItem
        }
        KeyCode::Char('B') if is_tools && state.tools_subview == ToolsSubView::Optimize => {
            Action::ToggleProBalance
        }
        KeyCode::Char('b') if is_tools && state.tools_subview == ToolsSubView::Optimize => {
            Action::RunProBalancePass { dry_run: false }
        }
        KeyCode::Char('f') if is_tools && state.tools_subview == ToolsSubView::Orphans => {
            Action::CycleOrphanConfidenceFilter
        }
        KeyCode::Char('f') if is_tools && state.tools_subview == ToolsSubView::Extensions => {
            Action::CycleExtensionFilter
        }
        KeyCode::Char('D') if is_tools && state.tools_subview == ToolsSubView::Upgrades => {
            Action::ToggleUpgradeDryRun
        }
        KeyCode::Char('f') if is_tools && state.tools_subview == ToolsSubView::Upgrades => {
            Action::CycleUpgradeManagerFilter
        }
        KeyCode::Char('p') if is_tools && state.tools_subview == ToolsSubView::Upgrades => {
            Action::TogglePinSelectedPackage
        }
        KeyCode::Char('b') if is_tools && state.tools_subview == ToolsSubView::Upgrades => {
            Action::PromptDiffMachineBundles
        }
        KeyCode::Char('p') if in_schedules || in_hygiene => {
            Action::RunHygieneProfile { dry_run: false }
        }
        KeyCode::Char('P') if in_schedules || in_hygiene => {
            Action::RunHygieneProfile { dry_run: true }
        }
        KeyCode::Char('g') if in_hygiene => Action::CycleHygieneProfile,
        KeyCode::Char('G') if in_hygiene => Action::CycleHygieneCadence,
        KeyCode::Char('n') if in_hygiene => Action::ToggleHygieneTimer,
        KeyCode::Char('u') if is_tools && state.tools_subview == ToolsSubView::Optimize => {
            Action::ToggleTouchId { dry_run: false }
        }
        KeyCode::Char('U') if is_tools && state.tools_subview == ToolsSubView::Optimize => {
            Action::ToggleTouchId { dry_run: true }
        }
        KeyCode::Char('z') if is_tools && state.tools_subview == ToolsSubView::Optimize => {
            Action::ScanUniversalApps
        }
        KeyCode::Char('Z') if is_tools && state.tools_subview == ToolsSubView::Optimize => {
            Action::SlimUniversalApps
        }
        KeyCode::Char('o') if is_tools && state.tools_subview == ToolsSubView::Optimize => {
            Action::PromptSlimUniversalAppsRoot
        }
        KeyCode::Char('D') if is_tools && state.tools_subview == ToolsSubView::Optimize => {
            Action::DryRunSelectedOptimization
        }
        KeyCode::Char('x') if in_settings => Action::CancelSelectedDaemonJob,
        KeyCode::Char('X') if in_settings => Action::RequestDaemonShutdown,
        KeyCode::Char('g') if is_tools && state.tools_subview == ToolsSubView::Permissions => {
            Action::GrantSelectedPermission
        }
        KeyCode::Char('K')
            if in_settings || (is_tools && state.tools_subview == ToolsSubView::Permissions) =>
        {
            Action::ClearSessionElevationPassword
        }
        KeyCode::Char('x') if is_tools && state.tools_subview == ToolsSubView::Permissions => {
            Action::ClearSessionElevationPassword
        }
        KeyCode::Char('p') | KeyCode::Char('P') if state.active_tab == TabId::Cleaner => {
            Action::GenerateCleanupPlan
        }
        KeyCode::Char('D') if state.active_tab == TabId::Cleaner => Action::DryRunCleanupPlan,
        KeyCode::Char('g') if state.active_tab == TabId::Cleaner => Action::PromptExportCleanupPlan,
        KeyCode::Char('V') if state.active_tab == TabId::Cleaner => Action::PromptVerifyCleanupPlan,
        KeyCode::Char('U') if state.active_tab == TabId::Cleaner => Action::OpenCleanerUndo,
        KeyCode::Char('K') if state.active_tab == TabId::Cleaner => Action::PromptEmitCleanupScript,
        KeyCode::Char('N') if state.active_tab == TabId::Cleaner => Action::ExplainSelectedItem,
        KeyCode::Char('Y') if state.active_tab == TabId::Cleaner => Action::PromptImportWinapp2Ini,
        KeyCode::Char('W') if state.active_tab == TabId::Cleaner => Action::PromptWipeFreeSpace,
        KeyCode::Char('Z') if state.active_tab == TabId::Cleaner => Action::ScanPupThreats,
        KeyCode::Char('X')
            if state.active_tab == TabId::DevCaches
                && state.dev_subview == DevSubView::GitHygiene =>
        {
            Action::RecoveryEmptyTrash
        }
        KeyCode::Char('X')
            if state.active_tab == TabId::Cleaner || state.active_tab == TabId::DevCaches =>
        {
            Action::ExportCleanReportMarkdown
        }
        KeyCode::Char('o')
            if state.active_tab == TabId::Cleaner
                && state.cleaner_subview == CleanerSubView::External =>
        {
            Action::PromptExternalVolumeScan
        }
        KeyCode::Char('v')
            if state.active_tab == TabId::Cleaner
                && state.cleaner_subview == CleanerSubView::External =>
        {
            Action::CycleCleanupSort
        }
        KeyCode::Char('o')
            if state.active_tab == TabId::Cleaner
                && state.cleaner_subview != CleanerSubView::External =>
        {
            Action::CycleCleanupSort
        }
        KeyCode::Char('O') if state.active_tab == TabId::Cleaner => Action::ToggleCleanupSortDir,
        KeyCode::Char('o') if state.active_tab == TabId::DevCaches => Action::CycleDevSort,
        KeyCode::Char('O') if state.active_tab == TabId::DevCaches => Action::ToggleDevSortDir,
        KeyCode::Char('i')
            if state.active_tab == TabId::Cleaner || state.active_tab == TabId::DevCaches =>
        {
            Action::CycleIdleDaysPreset
        }
        KeyCode::Char('C')
            if state.active_tab == TabId::Cleaner || state.active_tab == TabId::DevCaches =>
        {
            Action::ToggleIncludeRecentProjects
        }
        KeyCode::Char('m') if state.active_tab == TabId::Cleaner => Action::ToggleShredMode,
        KeyCode::Char('o') if is_disk => Action::PromptDiskRoot,
        KeyCode::Char('A') if is_disk && state.disk_subview == DiskSubView::LargeOld => {
            Action::CycleLargeAgeFilter
        }
        KeyCode::Char('C') if is_disk && state.disk_subview == DiskSubView::LargeOld => {
            Action::ToggleLargeIncludeCloud
        }
        KeyCode::Char('f') if is_disk && state.disk_subview == DiskSubView::LargeOld => {
            Action::CycleLargeCategoryFilter
        }
        KeyCode::Char('O') if is_disk && state.disk_subview == DiskSubView::LargeOld => {
            Action::CycleLargeSort
        }
        KeyCode::Char('K') if is_disk && state.disk_subview == DiskSubView::Tree => {
            Action::CycleMountedVolume
        }
        KeyCode::Char('Y') if is_disk && state.disk_subview == DiskSubView::Tree => {
            Action::ToggleDiskReadonlyMounts
        }
        KeyCode::Char('G') if is_disk => Action::OpenPermissionsFromDisk,
        KeyCode::Char('H') if is_disk && state.disk_subview == DiskSubView::Tree => {
            Action::RunCustomDiskHook
        }
        KeyCode::Char('Z')
            if is_disk
                && matches!(
                    state.disk_subview,
                    DiskSubView::Tree | DiskSubView::Insights
                ) =>
        {
            Action::InspectBtrfsCompsize
        }
        KeyCode::Char('J') if is_disk && state.disk_subview == DiskSubView::Insights => {
            Action::ExportDiskSnapshotNcdu2
        }
        KeyCode::Char('K')
            if is_disk
                && state.disk_subview == DiskSubView::Duplicates
                && state.media_dupe_mode =>
        {
            Action::SelectAllMediaNonKeep
        }
        KeyCode::Char('g')
            if state.active_tab == TabId::DevCaches
                && state.dev_subview == DevSubView::GitHygiene =>
        {
            Action::OptimizeGitRepos
        }
        KeyCode::Char('K')
            if state.active_tab == TabId::DevCaches
                && state.dev_subview == DevSubView::DevInfra =>
        {
            Action::CompactWslVhdx
        }
        KeyCode::Char('b') if is_tools && state.tools_subview == ToolsSubView::Permissions => {
            Action::StabilizeMacosSigning
        }
        KeyCode::Char('V') if is_tools && state.tools_subview == ToolsSubView::Secrets => {
            Action::AuditSecretHygieneAdvanced
        }
        KeyCode::Char('V') if is_tools && state.tools_subview == ToolsSubView::Upgrades => {
            Action::PromptVerifyMachineBundle
        }
        KeyCode::Char('F') if is_tools && state.tools_subview == ToolsSubView::Privacy => {
            Action::ScanFilenameSanitize
        }
        KeyCode::Char('A') if is_tools && state.tools_subview == ToolsSubView::Privacy => {
            Action::ApplyFilenameSanitize
        }
        KeyCode::Char('V') if is_tools && state.tools_subview == ToolsSubView::Privacy => {
            Action::ScanCorruptedVideosAndElf
        }
        KeyCode::Char('g') if is_disk && state.disk_subview == DiskSubView::Duplicates => {
            Action::CycleMediaHammingDistance
        }
        KeyCode::Char('V') if is_disk && state.disk_subview == DiskSubView::Duplicates => {
            Action::ToggleMediaIncludeVideo
        }
        KeyCode::Char('x') if is_disk && state.disk_subview == DiskSubView::Duplicates => {
            Action::CleanSelectedBrokenOrBadExt
        }
        KeyCode::Char('N') if is_disk => Action::PromptSaveDiskSnapshotLabel,
        KeyCode::Char('g') if is_disk && state.disk_subview == DiskSubView::Insights => {
            Action::PromptDiffDiskSnapshots
        }
        KeyCode::Char('x') if is_disk && state.disk_subview == DiskSubView::Insights => {
            Action::DeleteSelectedDiskSnapshot
        }
        KeyCode::Char('G') if state.active_tab == TabId::Monitor => {
            Action::JumpToRecoveryImageFirst
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::DevCaches && state.dev_subview == DevSubView::Caches =>
        {
            Action::CycleDevEcosystemFilter
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::DevCaches && state.dev_subview == DevSubView::Docker =>
        {
            Action::CycleDockerRuntimeFilter
        }
        KeyCode::Char('A')
            if state.active_tab == TabId::DevCaches && state.dev_subview == DevSubView::Docker =>
        {
            Action::SelectAllDockerSafeModerate
        }
        KeyCode::Char('V')
            if state.active_tab == TabId::DevCaches && state.dev_subview == DevSubView::Docker =>
        {
            Action::ScanDevInfra
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::DevCaches
                && state.dev_subview == DevSubView::AiModels =>
        {
            Action::DedupeAiModelsReflink
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::DevCaches
                && state.dev_subview == DevSubView::AgentStorage =>
        {
            Action::CycleAgentStorageAgeFilter
        }
        KeyCode::Char('F')
            if state.active_tab == TabId::DevCaches
                && state.dev_subview == DevSubView::AgentStorage =>
        {
            Action::PromptAgentStorageCustomAgeDays
        }
        KeyCode::Char('A')
            if state.active_tab == TabId::DevCaches
                && state.dev_subview == DevSubView::AgentStorage =>
        {
            Action::SelectFilteredAgentStorage
        }
        KeyCode::Char('M') if is_disk && state.disk_subview == DiskSubView::LargeOld => {
            Action::InspectFileMetadata
        }
        KeyCode::Char('v') if is_tools && state.tools_subview == ToolsSubView::Persistence => {
            Action::TogglePersistenceHideVerifiedOs
        }
        KeyCode::Char('V') if is_tools && state.tools_subview == ToolsSubView::Persistence => {
            Action::LookupVirusTotalHash
        }
        KeyCode::Char('f') if is_tools && state.tools_subview == ToolsSubView::Secrets => {
            Action::FixSshKeyPermissions
        }
        KeyCode::Char('x') if is_tools && state.tools_subview == ToolsSubView::Privacy => {
            Action::ScrubFileMetadata
        }
        KeyCode::Char('X') if is_tools && state.tools_subview == ToolsSubView::Privacy => {
            Action::PromptScrubMetadata { dry_run: true }
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Cleaner
                && state.cleaner_subview == CleanerSubView::OsTraces =>
        {
            Action::ScanOsTraces
        }
        KeyCode::Char('S') => Action::SaveConfig,
        KeyCode::Char('o') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::SortProcesses
        }
        KeyCode::Char('p') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::ToggleMonitorPresetMode
        }
        KeyCode::Char(':') if state.active_tab == TabId::Monitor => Action::OpenPortFilter,
        KeyCode::Char('g') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::ToggleMonitorAppGroups
        }
        KeyCode::Char('b') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::ToggleMonitorBgServices
        }
        KeyCode::Char('N')
            if state.active_tab == TabId::Monitor
                && matches!(
                    state.monitor_subview,
                    MonitorSubView::Overview | MonitorSubView::Processes | MonitorSubView::Network
                ) =>
        {
            Action::ExplainSelectedItem
        }
        KeyCode::Char('f') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::InspectSelectedMonitorLocks
        }
        KeyCode::Char('z') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::SleepSelectedApp
        }
        KeyCode::Char('u')
            if state.active_tab == TabId::Monitor
                && matches!(
                    state.monitor_subview,
                    MonitorSubView::Automation | MonitorSubView::Processes
                ) =>
        {
            Action::WakeSelectedApp
        }
        KeyCode::Char('P') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::RunProBalancePass { dry_run: false }
        }
        KeyCode::Char('W')
            if state.active_tab == TabId::Monitor
                && state.monitor_subview == MonitorSubView::Network =>
        {
            Action::CycleNetworkTimelineWindow
        }
        KeyCode::Char('v')
            if state.active_tab == TabId::Monitor
                && state.monitor_subview == MonitorSubView::Network =>
        {
            Action::PromptExportNetworkPcap
        }
        KeyCode::Char('V')
            if state.active_tab == TabId::Monitor
                && state.monitor_subview == MonitorSubView::Network =>
        {
            Action::PromptInspectNetworkPcap
        }
        KeyCode::Char('B')
            if state.active_tab == TabId::Monitor
                && state.monitor_subview == MonitorSubView::Network =>
        {
            Action::ToggleNetworkSilentMode
        }
        KeyCode::Char('B')
            if state.active_tab == TabId::Monitor
                && state.monitor_subview == MonitorSubView::Automation =>
        {
            Action::ToggleProBalance
        }
        KeyCode::Char('W')
            if state.active_tab == TabId::Monitor
                && state.config.ui_mode.is_power()
                && state.monitor_subview == MonitorSubView::Automation =>
        {
            Action::TestAlertSinksNow
        }
        KeyCode::Char('B')
            if state.active_tab == TabId::Monitor
                && state.monitor_subview == MonitorSubView::Hardware =>
        {
            Action::ProbeSsdReadBenchmark
        }
        KeyCode::Char('F')
            if state.active_tab == TabId::Monitor
                && state.monitor_subview == MonitorSubView::Automation =>
        {
            Action::PromptInspectFileLocks
        }
        KeyCode::Char('n')
            if state.active_tab == TabId::Monitor
                && state.monitor_subview == MonitorSubView::Automation =>
        {
            Action::PromptAddTriggerRule
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Monitor
                && state.monitor_subview == MonitorSubView::Automation =>
        {
            Action::DeleteSelectedTriggerRule
        }
        KeyCode::Char('o') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::CycleAppsSort
        }
        KeyCode::Char('O') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::ToggleAppsSortDir
        }
        KeyCode::Char('o') if is_tools && state.tools_subview == ToolsSubView::Orphans => {
            Action::CycleOrphanSort
        }
        KeyCode::Char('O') if is_tools && state.tools_subview == ToolsSubView::Orphans => {
            Action::ToggleOrphanSortDir
        }
        KeyCode::Char('b') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::CaptureInstallBaseline
        }
        KeyCode::Char('D') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::DiffInstallTrace
        }
        KeyCode::Char('X')
            if state.active_tab == TabId::Apps && state.tools_subview == ToolsSubView::Orphans =>
        {
            Action::RecoveryEmptyTrash
        }
        KeyCode::Char('X')
            if state.active_tab == TabId::Apps
                && state.tools_subview == ToolsSubView::Apps
                && state.install_traces.is_empty() =>
        {
            Action::RecoveryEmptyTrash
        }
        KeyCode::Char('X') if is_tools && state.tools_subview == ToolsSubView::Apps => {
            Action::DeleteSelectedInstallTrace
        }

        // Space Lens worktree reflink deduplication
        KeyCode::Char('W') if is_disk && state.disk_subview == DiskSubView::Tree => {
            Action::DedupeWorktreeReflinks
        }
        KeyCode::Char('V') if is_disk && state.disk_subview == DiskSubView::Tree => {
            Action::DryRunWorktreeReflinks
        }
        KeyCode::Char('U') if is_disk => Action::PromptRemoteDiskSsh,
        // Monitor v0.14.0 Homelab & DriveDx controls
        KeyCode::Char('m') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::ProbeSmartStoryAndBenchmark
        }
        KeyCode::Char('E') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::PromptExportRmaBundle
        }
        KeyCode::Char('U') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::PromptEcmpTraceroute
        }
        KeyCode::Char('K') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::PreviewPrometheusMetrics
        }
        KeyCode::Char('H') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::PromptRemoteUpgrade
        }
        KeyCode::Char('A') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::ApplyRemoteUpgrade { dry_run: false }
        }
        KeyCode::Char('D')
            if (state.active_tab == TabId::Monitor && !in_radar)
                || state.active_tab == TabId::Dashboard =>
        {
            Action::ForecastDiskExhaustion
        }
        KeyCode::Char('Z') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::InspectStoragePools
        }
        KeyCode::Char('Y') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::RunFleetStatus
        }
        KeyCode::Char('Q') if state.active_tab == TabId::Monitor && !in_radar => {
            Action::RunFleetProposals
        }
        KeyCode::Char('F')
            if is_disk
                && matches!(
                    state.disk_subview,
                    DiskSubView::Tree | DiskSubView::Insights
                ) =>
        {
            Action::ForecastDiskExhaustion
        }
        KeyCode::Char('C') if is_disk && state.disk_subview == DiskSubView::Insights => {
            Action::InspectStoragePools
        }
        KeyCode::Char('Q') if is_disk && state.disk_subview == DiskSubView::Insights => {
            Action::RunFleetStatus
        }
        KeyCode::Char('N')
            if state.active_tab == TabId::DevCaches
                && state.dev_subview == DevSubView::DevInfra =>
        {
            Action::InspectNixGcRoots
        }

        // System Helper controls in Settings (`H` refresh status, `i` install, `u` uninstall, `D` dry-run install)
        KeyCode::Char('H') if in_settings => Action::RefreshHelperStatus,
        KeyCode::Char('i') if in_settings => Action::InstallHelperService,
        KeyCode::Char('u') if in_settings => Action::UninstallHelperService,
        KeyCode::Char('D') if in_settings => Action::DryRunHelperInstall,

        // Agents-specific keys (`g` 41-agent catalog across Agents subviews; live-tree reap keys; Command Center 2.0 subviews)
        KeyCode::Char('p')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::McpSecurity =>
        {
            Action::PinMcpBaseline
        }
        KeyCode::Char('m')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::McpSecurity =>
        {
            Action::MigrateMcpSecret
        }
        KeyCode::Char('v')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::McpSecurity =>
        {
            Action::ToggleMcpProbeLive
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::FlightRecorder =>
        {
            Action::SampleMcpFirewall
        }
        KeyCode::Char('p')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::FlightRecorder =>
        {
            Action::CaptureFlightCheckpoint
        }
        KeyCode::Char('R')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::FlightRecorder =>
        {
            Action::RewindFlightSession
        }
        KeyCode::Char('v')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::FlightRecorder =>
        {
            Action::ToggleFlightTerminateOnRewind
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::FlightRecorder =>
        {
            Action::IsolateMcpSubtree
        }
        KeyCode::Char('n')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::Proposals =>
        {
            Action::CreateSignedProposal
        }
        KeyCode::Char('v')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::Proposals =>
        {
            Action::VerifySignedProposal
        }
        KeyCode::Char('D')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::Proposals =>
        {
            Action::DryRunSignedProposal
        }
        KeyCode::Char('p')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::Proposals =>
        {
            Action::ApplySignedProposal
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::Agents =>
        {
            Action::ReapSelected
        }
        KeyCode::Char('X')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::Agents =>
        {
            Action::ForceTreeKill
        }
        KeyCode::Char('z')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::Agents =>
        {
            Action::ReapParent
        }
        KeyCode::Char('R')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::Agents =>
        {
            Action::ReapAllOrphans
        }
        KeyCode::Char('D')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::Agents =>
        {
            Action::ReapAllOrphansDryRun
        }
        KeyCode::Char('g') if state.active_tab == TabId::Agents && !in_radar => {
            Action::ToggleAgentsCatalog
        }

        // Junk Radar snapshot, timer, audit filter, Causal Forensics & sentinel controls
        KeyCode::Char('F') if in_radar => Action::BuildCausalForensics,
        KeyCode::Char('K') if in_radar => Action::RemediateCausalSpike,
        KeyCode::Char('f') if in_radar && state.radar_subview == RadarSubView::Audit => {
            Action::CycleAuditModeFilter
        }
        KeyCode::Char('o') if in_radar && state.radar_subview == RadarSubView::Audit => {
            Action::CycleAuditOutcomeFilter
        }
        KeyCode::Char('n') if in_radar => Action::TakeSnapshot,
        KeyCode::Char('i') if in_radar => Action::InstallRadarTimer,
        KeyCode::Char('u') if in_radar => Action::UninstallRadarTimer,
        KeyCode::Char('x') if in_radar && state.radar_subview == RadarSubView::Sentinel => {
            Action::CleanSentinelLeftovers
        }
        KeyCode::Char('u') if in_about => Action::SelectTab(TabId::Update),
        KeyCode::Char('u') if in_update => Action::ApplyUpdate,
        KeyCode::Char('F') if in_update => Action::ForceUpdate,
        KeyCode::Char('x') if in_update => Action::SkipUpdateVersion,
        KeyCode::Char('A') if in_update => Action::ToggleAutoCheckUpdates,
        KeyCode::Char('X') if in_update => Action::ResetSkippedUpdateVersion,
        KeyCode::Char('V') if in_radar && state.radar_subview == RadarSubView::Audit => {
            Action::VerifyAuditChain
        }
        KeyCode::Char('X')
            if state.active_tab == TabId::Agents
                && state.agents_subview == AgentsSubView::Proposals =>
        {
            Action::RecoveryEmptyTrash
        }
        KeyCode::Char('X') if in_radar && state.radar_subview == RadarSubView::Audit => {
            Action::RollbackAuditSnapshot
        }
        KeyCode::Char('X') if in_radar && state.radar_subview != RadarSubView::Audit => {
            Action::RecoveryEmptyTrash
        }
        KeyCode::Char('V')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Snapshots =>
        {
            Action::VerifyAuditChain
        }
        KeyCode::Char('E')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Snapshots =>
        {
            Action::RollbackAuditSnapshot
        }
        KeyCode::Char('G') if state.active_tab == TabId::Cleaner => Action::CyclePreMutationMode,
        KeyCode::Char('g')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Snapshots =>
        {
            Action::CyclePreMutationMode
        }
        KeyCode::Char('P') if in_settings => Action::CyclePreMutationMode,
        KeyCode::Char('B') if state.active_tab == TabId::Dashboard => Action::RefreshBackupAudit,
        KeyCode::Char('F')
            if state.active_tab == TabId::Recovery
                && matches!(
                    state.recovery_subview,
                    RecoverySubView::TrashUndo | RecoverySubView::Snapshots
                ) =>
        {
            Action::RefreshBackupAudit
        }
        KeyCode::Char('D')
            if state.active_tab == TabId::DevCaches
                && state.dev_subview == DevSubView::AiModels =>
        {
            Action::DedupeAiWeightsCow
        }
        KeyCode::Char('Q') if state.active_tab == TabId::Agents => Action::EvaluateAgentQuotas,

        // Recovery-specific keys
        KeyCode::Char('u')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::TrashUndo =>
        {
            Action::RecoveryUndo
        }
        KeyCode::Char('E')
            if (state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::TrashUndo)
                || state.active_tab == TabId::Cleaner =>
        {
            Action::RecoveryEmptyTrash
        }
        KeyCode::Char('m')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::DeepScan =>
        {
            Action::RecoveryToggleScanMode
        }
        KeyCode::Char('v')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::DeepScan =>
        {
            Action::RecoveryToggleTreeView
        }
        KeyCode::Char('p')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::DeepScan =>
        {
            Action::RecoveryPreview
        }
        KeyCode::Char('F')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::DeepScan =>
        {
            Action::RecoveryToggleAllowFailingDrive
        }
        KeyCode::Char('i')
            if state.active_tab == TabId::Recovery
                && matches!(
                    state.recovery_subview,
                    RecoverySubView::SessionsImaging | RecoverySubView::DeepScan
                ) =>
        {
            Action::RecoveryCreateImage
        }
        KeyCode::Char('D') if state.active_tab == TabId::Recovery => {
            Action::RecoveryCreateDdrescueImage
        }
        KeyCode::Char('P') if state.active_tab == TabId::Recovery => {
            Action::RecoverySearchLostPartitions
        }
        KeyCode::Char('v')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Partitions =>
        {
            Action::RecoveryScanSelectedPartition
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::SessionsImaging =>
        {
            Action::RecoveryDeleteSession
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Vault =>
        {
            Action::RecoveryVaultPrune
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Quarantine =>
        {
            Action::QuarantinePurgeSelected
        }
        KeyCode::Char('p')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Quarantine =>
        {
            Action::PromptQuarantineFile
        }
        KeyCode::Char('W')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Quarantine =>
        {
            Action::ScanPupThreats
        }
        KeyCode::Char('M') if state.active_tab == TabId::Recovery => Action::RecoveryRepairMp4,
        KeyCode::Char('G') if state.active_tab == TabId::Recovery => {
            Action::RecoveryPromptMp4Repair
        }
        KeyCode::Char('p')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Vault =>
        {
            Action::PromptVaultProtectFile
        }
        KeyCode::Char('o')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Vault =>
        {
            Action::PromptVaultRestoreDest
        }
        KeyCode::Char('o') if state.active_tab == TabId::Recovery => {
            Action::RecoveryPromptCustomSourceOrDest
        }
        KeyCode::Char('C') if state.active_tab == TabId::Recovery => {
            Action::RecoveryToggleConflictPolicy
        }
        KeyCode::Char('N') if state.active_tab == TabId::Recovery => Action::RecoveryToggleDryRun,
        KeyCode::Char('f')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::DeepScan =>
        {
            Action::RecoveryCycleRecoverabilityFilter
        }
        KeyCode::Char('g')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::DeepScan =>
        {
            Action::RecoveryCycleMediaCategoryFilter
        }
        KeyCode::Char('<') | KeyCode::Char(',')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::SessionsImaging =>
        {
            Action::RecoveryHexStep(-1)
        }
        KeyCode::Char('>') | KeyCode::Char('.')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::SessionsImaging =>
        {
            Action::RecoveryHexStep(1)
        }
        KeyCode::Char('H')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::SessionsImaging =>
        {
            Action::RecoveryPromptHexOffset
        }
        KeyCode::Char('K') if state.active_tab == TabId::Recovery => {
            Action::RecoveryCycleDdrescueRetries
        }
        KeyCode::Char('O') if state.active_tab == TabId::Recovery => {
            Action::RecoveryPromptDdrescueMapfile
        }
        // Recovery v0.14.0 Stage A/B/C shortcuts
        KeyCode::Char('z') if state.active_tab == TabId::Recovery => {
            Action::RecoveryPromptUnlockVolume
        }
        KeyCode::Char('Z') if state.active_tab == TabId::Recovery => {
            Action::RecoveryCloseUnlockedVolume
        }
        KeyCode::Char('U') if state.active_tab == TabId::Recovery => {
            Action::RecoveryToggleDdrescueDomainMap
        }
        KeyCode::Char('X')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::SessionsImaging =>
        {
            Action::RecoveryPromptDdrescueFillMode
        }
        KeyCode::Char('X')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::DeepScan =>
        {
            Action::RecoveryAnalyzeBadSectorImpact
        }
        KeyCode::Char('W')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview != RecoverySubView::Quarantine =>
        {
            Action::RecoveryCycleMp4Strategy
        }
        KeyCode::Char('\\') if state.active_tab == TabId::Recovery => {
            Action::RecoveryRepairMp4Streaming
        }
        KeyCode::Char('B') if state.active_tab == TabId::Recovery => {
            Action::RecoveryBuildMacbTimeline
        }
        KeyCode::Char('Q') if state.active_tab == TabId::Recovery => {
            Action::RecoveryPromptKeywordSearch
        }
        KeyCode::Char('b') if state.active_tab == TabId::Recovery => {
            Action::RecoveryToggleNsrlFilter
        }
        KeyCode::Char('n')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Snapshots =>
        {
            Action::RecoveryDiffSnapper
        }
        KeyCode::Char('X')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Snapshots =>
        {
            Action::RecoveryRollbackSnapper
        }
        KeyCode::Char('n')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::DeepScan =>
        {
            Action::RecoveryReloadCarvingRules
        }
        KeyCode::Char('A') if state.active_tab == TabId::Recovery => {
            Action::RecoveryPromptAcrStitch
        }
        KeyCode::Char('V')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::Partitions =>
        {
            Action::RecoveryPromptVirtualRaid
        }
        KeyCode::Char('J') if state.active_tab == TabId::Recovery => {
            Action::RecoveryPromptEvacuationPlan
        }
        KeyCode::Char('Y') if state.active_tab == TabId::Recovery => {
            Action::RecoveryExecuteEvacuation
        }

        _ => Action::Noop,
    }
}

/// Maps a crossterm [`MouseEvent`] into a semantic [`Action`].
pub fn map_mouse_event(mouse: MouseEvent) -> Action {
    match mouse.kind {
        MouseEventKind::Down(MouseButton::Left) => Action::MouseClick(mouse.column, mouse.row),
        MouseEventKind::ScrollUp => Action::MouseScrollAt {
            delta: -1,
            col: mouse.column,
            row: mouse.row,
        },
        MouseEventKind::ScrollDown => Action::MouseScrollAt {
            delta: 1,
            col: mouse.column,
            row: mouse.row,
        },
        _ => Action::Noop,
    }
}

#[cfg(test)]
mod mouse_action_tests {
    use super::*;
    use crossterm::event::KeyModifiers;

    #[test]
    fn map_mouse_event_ignores_right_and_middle_clicks() {
        let left = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 10,
            row: 5,
            modifiers: KeyModifiers::NONE,
        };
        let right = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Right),
            column: 10,
            row: 5,
            modifiers: KeyModifiers::NONE,
        };
        let middle = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Middle),
            column: 10,
            row: 5,
            modifiers: KeyModifiers::NONE,
        };
        assert_eq!(map_mouse_event(left), Action::MouseClick(10, 5));
        assert_eq!(map_mouse_event(right), Action::Noop);
        assert_eq!(map_mouse_event(middle), Action::Noop);
    }
}
