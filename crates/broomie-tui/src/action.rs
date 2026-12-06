use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind};

use crate::app::{
    AppState, CleanerCategoryFilter, CleanerSubView, CleanupSortBy, CloudSortBy, DevEcosystem,
    DevSortBy, DevSubView, DiskSubView, DomainFilterMode, DomainSortBy, MonitorSubView,
    OrphanConfidenceFilter, OrphanSortBy, RadarSubView, RecoverySubView, TabId, ToolsSubView,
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
    ForceUpdate,
    ConfirmForceUpdate,
    SkipUpdateVersion,
    RemindLaterUpdate,
    OpenUpdateNotesFromModal,
    ClearDiagnosticLogs,
    DismissToasts,
    CycleLargeThreshold,
    ToggleDiskBarMode,
    ToggleMediaDupeMode,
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
    MouseClick(u16, u16),
    MouseScroll(i16),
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

    match key.code {
        KeyCode::Char('q') => Action::Quit,
        KeyCode::Char('?') => Action::ToggleHelp,
        KeyCode::Char('/') => Action::OpenSearch,
        KeyCode::Tab => Action::NextTab,
        KeyCode::BackTab => Action::PrevTab,
        KeyCode::Char('1') => Action::SelectTab(TabId::Dashboard),
        KeyCode::Char('2') => Action::SelectTab(TabId::Cleaner),
        KeyCode::Char('3') => Action::SelectTab(TabId::DevCaches),
        KeyCode::Char('4') => Action::SelectTab(TabId::Disk),
        KeyCode::Char('5') => Action::SelectTab(TabId::Monitor),
        KeyCode::Char('6') => Action::SelectTab(TabId::Agents),
        KeyCode::Char('7') => Action::SelectTab(TabId::JunkRadar),
        KeyCode::Char('8') => Action::SelectTab(TabId::Tools),
        KeyCode::Char('9') => Action::SelectTab(TabId::Logs),
        KeyCode::Char('0') => Action::SelectTab(TabId::Update),
        KeyCode::Char('R') if state.active_tab != TabId::Agents => {
            Action::SelectTab(TabId::Recovery)
        }

        KeyCode::Up | KeyCode::Char('k') => Action::MoveUp,
        KeyCode::Down | KeyCode::Char('j') => Action::MoveDown,
        KeyCode::PageUp => Action::PageUp,
        KeyCode::PageDown => Action::PageDown,
        KeyCode::Left | KeyCode::Char('h') | KeyCode::Char('[') => Action::MoveLeft,
        KeyCode::Right | KeyCode::Char('l') | KeyCode::Char(']') => Action::MoveRight,
        KeyCode::Enter => Action::EnterItem,
        KeyCode::Backspace => Action::GoBack,
        KeyCode::Esc => Action::Cancel,
        KeyCode::Char(' ') => Action::ToggleSelect,

        KeyCode::Char('a') => {
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Optimize {
                Action::EnterItem
            } else if state.active_tab == TabId::Disk
                && matches!(
                    state.disk_subview,
                    DiskSubView::Tree | DiskSubView::LargeOld
                )
            {
                Action::BasketAddFocused
            } else {
                Action::SelectSafe
            }
        }
        KeyCode::Char('s') | KeyCode::Char('r') => Action::TriggerScan,
        KeyCode::Char('c') => {
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::Tree {
                Action::CycleDiskColorMode
            } else {
                Action::TriggerClean
            }
        }
        KeyCode::Char('e') => {
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Upgrades {
                Action::ExportMachineBundle
            } else if state.active_tab == TabId::Logs {
                Action::SaveDiagnosticReport
            } else {
                Action::OpenElevationModal
            }
        }
        KeyCode::Char('y') => {
            if state.active_tab == TabId::Logs {
                Action::CopyBugReport
            } else if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize
            {
                Action::CopyOptimizationCmd
            } else if state.active_tab == TabId::Update {
                Action::CopyReleaseUrl
            } else {
                Action::CopyElevationCmd
            }
        }
        KeyCode::Char('Y') if state.active_tab == TabId::Logs => Action::CopyAllBugReports,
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
        KeyCode::Char('f') if state.active_tab == TabId::Logs => Action::CycleLogFilter,
        KeyCode::Char('o') if state.active_tab == TabId::Logs => Action::CycleLogSessionFilter,
        KeyCode::Char('x') if state.active_tab == TabId::Logs => Action::ClearDiagnosticLogs,
        KeyCode::Char('d') => Action::DismissToasts,
        KeyCode::Char('b')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::Tree =>
        {
            Action::ToggleDiskBarMode
        }
        KeyCode::Char('v') if state.active_tab == TabId::Disk => {
            Action::InspectVolumeSpaceBreakdown
        }
        KeyCode::Char('B') if state.active_tab == TabId::Disk => Action::BasketConfirmClean,
        KeyCode::Char('X') if state.active_tab == TabId::Disk => Action::BasketClear,
        KeyCode::Char('m')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::LargeOld =>
        {
            Action::CycleLargeThreshold
        }
        KeyCode::Char('m')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::Duplicates =>
        {
            Action::ToggleMediaDupeMode
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::Duplicates =>
        {
            Action::DedupeZeroLossReflink
        }
        KeyCode::Char('H')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::Duplicates =>
        {
            Action::DedupeZeroLossHardlink
        }
        KeyCode::Char('n') if state.active_tab == TabId::Disk => Action::SaveDiskSnapshot,
        KeyCode::Char('D') if state.active_tab == TabId::Disk => Action::DiffDiskSnapshots,
        KeyCode::Char('E') if state.active_tab == TabId::Disk => Action::ExportDiskSnapshotNcdu,
        KeyCode::Char('P') if state.active_tab == TabId::Disk => {
            Action::InspectPackageDiskOwnership
        }
        KeyCode::Char('t') => Action::CycleTheme,
        KeyCode::Char('T') => Action::CycleDeletionMode,
        KeyCode::Char('M')
            if state.active_tab != TabId::Recovery
                && !(state.active_tab == TabId::Disk
                    && state.disk_subview == DiskSubView::LargeOld) =>
        {
            Action::CycleDeletionMode
        }
        KeyCode::Char('L') => Action::CycleLanguage,
        KeyCode::Char('I') => Action::CycleIconSet,
        KeyCode::Char('w') => Action::ToggleFocusPane,
        KeyCode::Char('W')
            if state.active_tab == TabId::Tools
                && state.tools_subview != ToolsSubView::Upgrades
                || state.active_tab == TabId::JunkRadar =>
        {
            Action::ToggleSentinelService
        }
        KeyCode::Char('W') if state.active_tab == TabId::DevCaches => Action::CycleCargoSweepOption,
        KeyCode::Char('f')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Apps =>
        {
            Action::AppFactoryReset
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Apps =>
        {
            Action::ForcedUninstall
        }
        KeyCode::Char('u')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Apps =>
        {
            Action::OpenUninstallReview
        }
        KeyCode::Char('B')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Apps =>
        {
            Action::PromptInstallBaselineLabel
        }
        KeyCode::Char('G')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Apps =>
        {
            Action::PromptInstallDiffAppName
        }
        KeyCode::Char('K')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Apps =>
        {
            Action::CleanSelectedInstallTraceItems
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Orphans =>
        {
            Action::CycleOrphanConfidenceFilter
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Extensions =>
        {
            Action::CycleExtensionFilter
        }
        KeyCode::Char('D')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Upgrades =>
        {
            Action::ToggleUpgradeDryRun
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Upgrades =>
        {
            Action::CycleUpgradeManagerFilter
        }
        KeyCode::Char('p')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Upgrades =>
        {
            Action::TogglePinSelectedPackage
        }
        KeyCode::Char('b')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Upgrades =>
        {
            Action::PromptDiffMachineBundles
        }
        KeyCode::Char('p')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize =>
        {
            Action::RunHygieneProfile { dry_run: false }
        }
        KeyCode::Char('P')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize =>
        {
            Action::RunHygieneProfile { dry_run: true }
        }
        KeyCode::Char('g')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize =>
        {
            Action::CycleHygieneProfile
        }
        KeyCode::Char('G')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize =>
        {
            Action::CycleHygieneCadence
        }
        KeyCode::Char('n')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize =>
        {
            Action::ToggleHygieneTimer
        }
        KeyCode::Char('u')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize =>
        {
            Action::ToggleTouchId { dry_run: false }
        }
        KeyCode::Char('U')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize =>
        {
            Action::ToggleTouchId { dry_run: true }
        }
        KeyCode::Char('z')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize =>
        {
            Action::ScanUniversalApps
        }
        KeyCode::Char('Z')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize =>
        {
            Action::SlimUniversalApps
        }
        KeyCode::Char('o')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize =>
        {
            Action::PromptSlimUniversalAppsRoot
        }
        KeyCode::Char('D')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Optimize =>
        {
            Action::DryRunSelectedOptimization
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Settings =>
        {
            Action::CancelSelectedDaemonJob
        }
        KeyCode::Char('X')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Settings =>
        {
            Action::RequestDaemonShutdown
        }
        KeyCode::Char('g')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Permissions =>
        {
            Action::GrantSelectedPermission
        }
        KeyCode::Char('K')
            if state.active_tab == TabId::Tools
                && matches!(
                    state.tools_subview,
                    ToolsSubView::Settings | ToolsSubView::Permissions
                ) =>
        {
            Action::ClearSessionElevationPassword
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Permissions =>
        {
            Action::ClearSessionElevationPassword
        }
        KeyCode::Char('p') | KeyCode::Char('P') if state.active_tab == TabId::Cleaner => {
            Action::GenerateCleanupPlan
        }
        KeyCode::Char('D') if state.active_tab == TabId::Cleaner => Action::DryRunCleanupPlan,
        KeyCode::Char('g') if state.active_tab == TabId::Cleaner => Action::PromptExportCleanupPlan,
        KeyCode::Char('V') if state.active_tab == TabId::Cleaner => Action::PromptVerifyCleanupPlan,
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
        KeyCode::Char('o') if state.active_tab == TabId::Disk => Action::PromptDiskRoot,
        KeyCode::Char('A')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::LargeOld =>
        {
            Action::CycleLargeAgeFilter
        }
        KeyCode::Char('g')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::Duplicates =>
        {
            Action::CycleMediaHammingDistance
        }
        KeyCode::Char('V')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::Duplicates =>
        {
            Action::ToggleMediaIncludeVideo
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::Duplicates =>
        {
            Action::CleanSelectedBrokenOrBadExt
        }
        KeyCode::Char('N') if state.active_tab == TabId::Disk => {
            Action::PromptSaveDiskSnapshotLabel
        }
        KeyCode::Char('g')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::Insights =>
        {
            Action::PromptDiffDiskSnapshots
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::Insights =>
        {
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
            if state.active_tab == TabId::DevCaches
                && state.dev_subview == DevSubView::AiModels =>
        {
            Action::DedupeAiModelsReflink
        }
        KeyCode::Char('M')
            if state.active_tab == TabId::Disk && state.disk_subview == DiskSubView::LargeOld =>
        {
            Action::InspectFileMetadata
        }
        KeyCode::Char('v')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Persistence =>
        {
            Action::TogglePersistenceHideVerifiedOs
        }
        KeyCode::Char('V')
            if state.active_tab == TabId::Tools
                && state.tools_subview == ToolsSubView::Persistence =>
        {
            Action::LookupVirusTotalHash
        }
        KeyCode::Char('f')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Secrets =>
        {
            Action::FixSshKeyPermissions
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Privacy =>
        {
            Action::ScrubFileMetadata
        }
        KeyCode::Char('X')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Privacy =>
        {
            Action::PromptScrubMetadata { dry_run: true }
        }
        KeyCode::Char('x')
            if state.active_tab == TabId::Cleaner
                && state.cleaner_subview == CleanerSubView::OsTraces =>
        {
            Action::ScanOsTraces
        }
        KeyCode::Char('S') => Action::SaveConfig,
        KeyCode::Char('o') if state.active_tab == TabId::Monitor => Action::SortProcesses,
        KeyCode::Char('o')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Apps =>
        {
            Action::CycleAppsSort
        }
        KeyCode::Char('O')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Apps =>
        {
            Action::ToggleAppsSortDir
        }
        KeyCode::Char('o')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Orphans =>
        {
            Action::CycleOrphanSort
        }
        KeyCode::Char('O')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Orphans =>
        {
            Action::ToggleOrphanSortDir
        }
        KeyCode::Char('b')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Apps =>
        {
            Action::CaptureInstallBaseline
        }
        KeyCode::Char('D')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Apps =>
        {
            Action::DiffInstallTrace
        }
        KeyCode::Char('X')
            if state.active_tab == TabId::Tools && state.tools_subview == ToolsSubView::Apps =>
        {
            Action::DeleteSelectedInstallTrace
        }

        // Agents-specific keys (`x` graceful reap, `X` force tree kill, `z` zombie parent, `R` reap all orphans, `D` dry-run reap, `g` 41-agent catalog)
        KeyCode::Char('x') if state.active_tab == TabId::Agents => Action::ReapSelected,
        KeyCode::Char('X') if state.active_tab == TabId::Agents => Action::ForceTreeKill,
        KeyCode::Char('z') if state.active_tab == TabId::Agents => Action::ReapParent,
        KeyCode::Char('R') if state.active_tab == TabId::Agents => Action::ReapAllOrphans,
        KeyCode::Char('D') if state.active_tab == TabId::Agents => Action::ReapAllOrphansDryRun,
        KeyCode::Char('g') if state.active_tab == TabId::Agents => Action::ToggleAgentsCatalog,

        // Junk Radar snapshot, timer, audit filter & sentinel controls
        KeyCode::Char('f')
            if state.active_tab == TabId::JunkRadar
                && state.radar_subview == RadarSubView::Audit =>
        {
            Action::CycleAuditModeFilter
        }
        KeyCode::Char('o')
            if state.active_tab == TabId::JunkRadar
                && state.radar_subview == RadarSubView::Audit =>
        {
            Action::CycleAuditOutcomeFilter
        }
        KeyCode::Char('n') if state.active_tab == TabId::JunkRadar => Action::TakeSnapshot,
        KeyCode::Char('i') if state.active_tab == TabId::JunkRadar => Action::InstallRadarTimer,
        KeyCode::Char('u') if state.active_tab == TabId::JunkRadar => Action::UninstallRadarTimer,
        KeyCode::Char('x')
            if state.active_tab == TabId::JunkRadar
                && state.radar_subview == RadarSubView::Sentinel =>
        {
            Action::CleanSentinelLeftovers
        }
        KeyCode::Char('u') if state.active_tab == TabId::Update => Action::ApplyUpdate,
        KeyCode::Char('F') if state.active_tab == TabId::Update => Action::ForceUpdate,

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

        _ => Action::Noop,
    }
}

/// Maps a crossterm [`MouseEvent`] into a semantic [`Action`].
pub fn map_mouse_event(mouse: MouseEvent) -> Action {
    match mouse.kind {
        MouseEventKind::Down(_) => Action::MouseClick(mouse.column, mouse.row),
        MouseEventKind::ScrollUp => Action::MouseScroll(-1),
        MouseEventKind::ScrollDown => Action::MouseScroll(1),
        _ => Action::Noop,
    }
}
