use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind};

use crate::app::{
    AppState, CleanerSubView, DevSubView, DiskSubView, MonitorSubView, RadarSubView,
    RecoverySubView, TabId, ToolsSubView,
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
    CopyBugReport,
    CopyOptimizationCmd,
    CopyReleaseUrl,
    ApplyUpdate,
    ClearDiagnosticLogs,
    DismissToasts,
    CycleLargeThreshold,
    ToggleDiskBarMode,
    ToggleMediaDupeMode,
    RecoveryUndo,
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

    // Global quit shortcut
    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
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

    // Confirm modal active
    if state.confirm_modal.is_some() {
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
        KeyCode::Char('f') if state.active_tab == TabId::Logs => Action::CycleLogFilter,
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
        KeyCode::Char('L') => Action::CycleLanguage,
        KeyCode::Char('I') => Action::CycleIconSet,
        KeyCode::Char('w') => Action::ToggleFocusPane,
        KeyCode::Char('W')
            if state.active_tab == TabId::Tools || state.active_tab == TabId::JunkRadar =>
        {
            Action::ToggleSentinelService
        }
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
        KeyCode::Char('p') | KeyCode::Char('P') if state.active_tab == TabId::Cleaner => {
            Action::GenerateCleanupPlan
        }
        KeyCode::Char('m') if state.active_tab == TabId::Cleaner => Action::ToggleShredMode,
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

        // Agents-specific keys (`x` graceful reap, `X` force tree kill, `z` zombie parent, `R` reap all orphans)
        KeyCode::Char('x') if state.active_tab == TabId::Agents => Action::ReapSelected,
        KeyCode::Char('X') if state.active_tab == TabId::Agents => Action::ForceTreeKill,
        KeyCode::Char('z') if state.active_tab == TabId::Agents => Action::ReapParent,
        KeyCode::Char('R') if state.active_tab == TabId::Agents => Action::ReapAllOrphans,

        // Junk Radar snapshot, timer & sentinel controls (`n` snapshot, `i` install timer, `u` uninstall, `x` clean sentinel leftovers)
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

        // Recovery-specific keys
        KeyCode::Char('u')
            if state.active_tab == TabId::Recovery
                && state.recovery_subview == RecoverySubView::TrashUndo =>
        {
            Action::RecoveryUndo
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
