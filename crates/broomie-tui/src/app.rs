use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use broomie_core::analyzer::{
    AppRemnant, BadExtensionEntry, BrokenFileEntry, BrokenFilesReport, ConfigReference,
    DiskTreeNode, DuplicateGroup, DuplicateReport, HiddenSpaceInsight, HygieneScanReport,
    InstalledApp, LargeFileEntry, LargeOldFilter, MediaDuplicateGroup, MediaDuplicateReport,
    MediaItem, MediaKind, NestedBarRow, OrphanedAppEntry, OutdatedReport, StartupEntry,
    build_nested_bar_rows, official_uninstaller_warning,
};
use broomie_core::cleaners::dev::docker::{
    DOCKER_SYSTEM_PRUNE_ID, PODMAN_SYSTEM_PRUNE_ID, conflicting_prune_item_ids,
};
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel, ScanFilter,
};
use broomie_core::monitor::{
    AgentNode, AgentState, AgentTreeSnapshot, HardwareHealthSnapshot, JunkReport,
    ProcessSocketSummary, ReapAction, ReapReport, ResourceSnapshot, SentinelStatus,
    SystemHealthScore, TimerStatus, TopProcessEntry, compute_health_score_with_hardware,
};
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, ElevationPlan, ElevationTool, PlatformProfile,
    PrivilegeLevel, StandardPaths,
};
use broomie_core::recovery::{
    AuditUndoSession, ConflictPolicy, DestinationCheck, DiskImageProgress, DiskImageSummary,
    DriveEntry, DriveInspection, PreviewPayload, RecoveryCandidate, RecoveryExportSummary,
    RecoveryScanProgress, RecoveryScanSummary, ScanMode, SnapshotEntry, SnapshotInfo, TrashItem,
    VirtualTreeNode,
};
use broomie_core::storage::{
    AuditRecord, DirGrowthRecord, ProcessWriteSummary, SentinelEventRecord,
};
use broomie_core::{
    AutoStartMode, AutoStartStatus, BackendMode, BackendRuntimeInfo, BroomieConfig, BroomieError,
    CleanSummary, CoreBackend, CoreCommand, CoreEvent, DEFAULT_UPDATE_REPO, DeletionMode,
    DiagnosticCounts, DiagnosticEntry, DiagnosticLevel, IconSet, Language, OptimizationAction,
    OptimizationOutcome, OptimizationRecommendation, OptimizationReport, RecoverySessionSummary,
    ScanProfile, ScanSummary, SmartCareApplyResult, SmartCareReport, ThemeKind, UpdateApplyResult,
    UpdateCheckResult, UpdatePackage, clean_item_from_duplicate_path, clean_item_from_hygiene_path,
    format_bug_report, global_diagnostics,
};
use chrono::Utc;
use crossterm::cursor::{Hide, Show};
use crossterm::event::{
    DisableMouseCapture, EnableMouseCapture, Event as CrosstermEvent, KeyCode, KeyEvent,
    KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Position, Rect};
use ratatui::widgets::{ListState, TableState};
use throbber_widgets_tui::ThrobberState;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tui_input::Input;
use tui_input::backend::crossterm::to_input_request;
use tui_tree_widget::TreeState;
use zeroize::{Zeroize, Zeroizing};

use crate::action::{Action, map_key_event, map_mouse_event};
use crate::components::toasts::{MAX_QUEUED_TOASTS, ToastNotification, toast_ttl};
use crate::components::widgets::{
    LayoutTier, format_autostart_backend_label, format_autostart_mode_label, format_bytes,
    format_optimization_category_label, format_pids_label, icon_set_name, next_icon_set,
};
use crate::components::{mini_hud, modals, toasts};
use crate::error::TuiError;
use crate::i18n::{language_name, next_language, tr};
use crate::theme::{ThemePalette, next_theme, theme_name};
use crate::views;

static PANIC_HOOK_ONCE: Once = Once::new();
static GUARD_PANIC_ACTIVE: AtomicBool = AtomicBool::new(false);
static GUARD_OWNER_THREAD: Mutex<Option<std::thread::ThreadId>> = Mutex::new(None);

/// Size threshold presets (in MiB) for `4: Disk -> Large/Old`.
pub const LARGE_FILE_THRESHOLDS_MB: [u64; 4] = [50, 100, 500, 1024];

/// Maximum number of diagnostic log entries retained in TUI state.
const MAX_DIAGNOSTIC_LOGS: usize = 500;

/// Number of settings entries in `8: Tools -> Settings`.
pub const SETTINGS_COUNT: usize = 13;

/// Number of interactive Quick Actions on `1: Dashboard`.
pub const DASHBOARD_ACTIONS_COUNT: usize = 5;

/// Identifies the 11 top-level tabs of `broomie-tui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TabId {
    Dashboard,
    Cleaner,
    DevCaches,
    Disk,
    Monitor,
    Agents,
    JunkRadar,
    Tools,
    Logs,
    Update,
    Recovery,
}

impl TabId {
    pub const ALL: [TabId; 11] = [
        TabId::Dashboard,
        TabId::Cleaner,
        TabId::DevCaches,
        TabId::Disk,
        TabId::Monitor,
        TabId::Agents,
        TabId::JunkRadar,
        TabId::Tools,
        TabId::Logs,
        TabId::Update,
        TabId::Recovery,
    ];

    pub fn index(self) -> usize {
        match self {
            TabId::Dashboard => 0,
            TabId::Cleaner => 1,
            TabId::DevCaches => 2,
            TabId::Disk => 3,
            TabId::Monitor => 4,
            TabId::Agents => 5,
            TabId::JunkRadar => 6,
            TabId::Tools => 7,
            TabId::Logs => 8,
            TabId::Update => 9,
            TabId::Recovery => 10,
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    pub fn i18n_key(self) -> &'static str {
        match self {
            TabId::Dashboard => "tab.dashboard",
            TabId::Cleaner => "tab.cleaner",
            TabId::DevCaches => "tab.dev_caches",
            TabId::Disk => "tab.disk",
            TabId::Monitor => "tab.monitor",
            TabId::Agents => "tab.agents",
            TabId::JunkRadar => "tab.junk_radar",
            TabId::Tools => "tab.tools",
            TabId::Logs => "tab.logs",
            TabId::Update => "tab.update",
            TabId::Recovery => "tab.recovery",
        }
    }
}

/// Active severity filter on Tab `[9] Logs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFilter {
    #[default]
    All,
    Errors,
    Warnings,
}

/// Active focus pane inside master-detail views (`w` toggles between them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FocusPane {
    #[default]
    Master,
    Inspector,
}

/// Sort column for Monitor -> Top Processes (`o` cycles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessSort {
    #[default]
    Cpu,
    Memory,
    Pid,
}

/// Severity level for the transient status banner in the Mini-HUD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusLevel {
    Info,
    Success,
    Warning,
    Error,
}

/// Transient notification banner displayed in the footer Mini-HUD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBanner {
    pub level: StatusLevel,
    pub message: String,
}

/// Confirmed action pending user approval inside [`ConfirmModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAction {
    CleanSelected,
    CleanLargeFiles,
    CleanDuplicatesAndHygiene,
    ReapAgent(ReapAction),
    UninstallApp {
        identifier: String,
        remnants_only: bool,
    },
    ApplyOptimization(Box<OptimizationRecommendation>),
    ApplySmartCareSafe,
    ApplyUpdate,
    RecoveryUndoSession {
        session_id: String,
        item_ids: Vec<String>,
    },
    RecoveryRestoreTrash {
        item_ids: Vec<String>,
        dest_dir: Option<PathBuf>,
    },
    RecoveryRestoreSnapshot {
        snapshot_id: String,
        rel_paths: Vec<PathBuf>,
        dest_dir: PathBuf,
    },
    RecoveryExport {
        session_id: String,
        candidate_ids: Vec<u64>,
        dest_dir: PathBuf,
        allow_unknown_destination: bool,
    },
    RecoveryDeleteSession {
        session_id: String,
    },
    RecoveryCreateImage {
        source_path: PathBuf,
        dest_img_path: PathBuf,
    },
}

/// Flattened visual row in `4: Disk -> Duplicates`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DupeListRow {
    GroupHeader {
        hash_hex: String,
        file_size: u64,
        copy_count: usize,
        wasted_bytes: u64,
        first_path: PathBuf,
        expanded: bool,
    },
    FileCopy {
        hash_hex: String,
        path: PathBuf,
        file_size: u64,
        copy_index: usize,
        total_copies: usize,
    },
}

/// Flattened row for the Perceptual Media Duplicates list in Tab `[4] Disk`.
#[derive(Debug, Clone)]
pub enum MediaDupeListRow {
    GroupHeader {
        group_key: String,
        kind: MediaKind,
        max_hamming_distance: u32,
        item_count: usize,
        wasted_bytes: u64,
        expanded: bool,
    },
    MediaFile {
        group_key: String,
        item: MediaItem,
    },
}

/// Confirmation dialog state.
#[derive(Debug, Clone)]
pub struct ConfirmModal {
    pub title: String,
    pub message: String,
    pub action: ConfirmAction,
}

/// Target operation guarded by [`ElevationModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevationTarget {
    CleanBatch,
    Optimize(Box<OptimizationRecommendation>),
}

/// Elevation dialog state supporting inline sudo password entry and native OS prompt fallback.
#[derive(Clone)]
pub struct ElevationModal {
    pub target: ElevationTarget,
    pub item: CleanItem,
    pub plan: ElevationPlan,
    pub items: Vec<CleanItem>,
    pub elevated_items: Vec<(CleanItem, ElevationPlan)>,
    pub mode: DeletionMode,
    pub password_supported: bool,
    pub entering_password: bool,
    pub password: Zeroizing<String>,
    pub error_message: Option<String>,
    pub attempts: u8,
    pub submitting: bool,
}

impl std::fmt::Debug for ElevationModal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElevationModal")
            .field("target", &self.target)
            .field("item", &self.item)
            .field("plan", &self.plan)
            .field("items_len", &self.items.len())
            .field("elevated_items_len", &self.elevated_items.len())
            .field("mode", &self.mode)
            .field("password_supported", &self.password_supported)
            .field("entering_password", &self.entering_password)
            .field("password", &"[REDACTED]")
            .field("error_message", &self.error_message)
            .field("attempts", &self.attempts)
            .field("submitting", &self.submitting)
            .finish()
    }
}

impl ElevationModal {
    /// Creates an [`ElevationModal`] targeting a single elevation-locked item.
    pub fn for_single(item: CleanItem, plan: ElevationPlan, password_supported: bool) -> Self {
        let password_supported = password_supported && plan.sudo_stdin_command().is_some();
        Self {
            target: ElevationTarget::CleanBatch,
            items: vec![item.clone()],
            elevated_items: vec![(item.clone(), plan.clone())],
            item,
            plan,
            mode: DeletionMode::Trash,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
        }
    }

    /// Creates an [`ElevationModal`] for a selected batch (normal + elevated items).
    pub fn for_batch(items: Vec<CleanItem>, mode: DeletionMode, password_supported: bool) -> Self {
        let elevated_items: Vec<(CleanItem, ElevationPlan)> = items
            .iter()
            .filter_map(|i| i.requires_elevation.clone().map(|p| (i.clone(), p)))
            .collect();
        let password_supported = password_supported
            && !elevated_items.is_empty()
            && elevated_items
                .iter()
                .all(|(_, p)| p.sudo_stdin_command().is_some());
        let (item, plan) = if let Some(first) = elevated_items.first().cloned() {
            first
        } else {
            let fallback_item = items.first().cloned().unwrap_or_else(|| CleanItem {
                id: String::new(),
                cleaner_id: String::new(),
                label: String::new(),
                path: PathBuf::new(),
                allowed_root: None,
                size_bytes: 0,
                file_count: 0,
                category: CleanerCategory::System,
                risk: RiskLevel::Caution,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: None,
            });
            let fallback_plan = ElevationPlan {
                tool: ElevationTool::Sudo,
                command: String::new(),
                args: Vec::new(),
                description: String::new(),
                requires_tty: false,
                target_program: String::new(),
                target_args: Vec::new(),
                supports_password_stdin: false,
            };
            (fallback_item, fallback_plan)
        };
        Self {
            target: ElevationTarget::CleanBatch,
            item,
            plan,
            items,
            elevated_items,
            mode,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
        }
    }

    /// Creates an [`ElevationModal`] targeting an elevated [`OptimizationRecommendation`].
    pub fn for_optimization(
        recommendation: OptimizationRecommendation,
        plan: ElevationPlan,
        password_supported: bool,
    ) -> Self {
        let password_supported = password_supported && plan.sudo_stdin_command().is_some();
        let placeholder_item = CleanItem {
            id: recommendation.id.clone(),
            cleaner_id: "optimizer".to_string(),
            label: recommendation.title.clone(),
            path: PathBuf::new(),
            allowed_root: None,
            size_bytes: 0,
            file_count: 0,
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: plan.target_program.clone(),
                args: plan.target_args.clone(),
            },
            selected_by_default: false,
            requires_elevation: Some(plan.clone()),
            active_pids: Vec::new(),
            activity: None,
            notes: None,
        };
        Self {
            target: ElevationTarget::Optimize(Box::new(recommendation)),
            item: placeholder_item,
            plan,
            items: Vec::new(),
            elevated_items: Vec::new(),
            mode: DeletionMode::Trash,
            password_supported,
            entering_password: password_supported,
            password: Zeroizing::new(String::new()),
            error_message: None,
            attempts: 0,
            submitting: false,
        }
    }
}

/// Entry inside the `Ctrl+P` Command Palette.
#[derive(Debug, Clone)]
pub struct PaletteCommand {
    pub id: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub action: Action,
}

/// State of the searchable `Ctrl+P` Command Palette.
#[derive(Debug, Clone)]
pub struct CommandPaletteState {
    pub input: Input,
    pub selected: usize,
    pub commands: Vec<PaletteCommand>,
}

impl Default for CommandPaletteState {
    fn default() -> Self {
        Self::for_language(Language::En)
    }
}

impl CommandPaletteState {
    /// Builds a localized [`CommandPaletteState`] for the given [`Language`].
    pub fn for_language(lang: Language) -> Self {
        Self {
            input: Input::default(),
            selected: 0,
            commands: localized_palette_commands(lang),
        }
    }
}

fn localized_palette_commands(lang: Language) -> Vec<PaletteCommand> {
    vec![
        PaletteCommand {
            id: "scan.smart",
            label: tr(lang, "palette.scan_smart"),
            hint: "s",
            action: Action::TriggerScan,
        },
        PaletteCommand {
            id: "clean.selected",
            label: tr(lang, "palette.clean_selected"),
            hint: "c",
            action: Action::TriggerClean,
        },
        PaletteCommand {
            id: "select.safe",
            label: tr(lang, "palette.select_safe"),
            hint: "a",
            action: Action::SelectSafe,
        },
        PaletteCommand {
            id: "tab.dashboard",
            label: tr(lang, "palette.tab_dashboard"),
            hint: "1",
            action: Action::SelectTab(TabId::Dashboard),
        },
        PaletteCommand {
            id: "tab.cleaner",
            label: tr(lang, "palette.tab_cleaner"),
            hint: "2",
            action: Action::SelectTab(TabId::Cleaner),
        },
        PaletteCommand {
            id: "tab.dev",
            label: tr(lang, "palette.tab_dev"),
            hint: "3",
            action: Action::SelectTab(TabId::DevCaches),
        },
        PaletteCommand {
            id: "tab.disk",
            label: tr(lang, "palette.tab_disk"),
            hint: "4",
            action: Action::SelectTab(TabId::Disk),
        },
        PaletteCommand {
            id: "tab.monitor",
            label: tr(lang, "palette.tab_monitor"),
            hint: "5",
            action: Action::SelectTab(TabId::Monitor),
        },
        PaletteCommand {
            id: "tab.agents",
            label: tr(lang, "palette.tab_agents"),
            hint: "6",
            action: Action::SelectTab(TabId::Agents),
        },
        PaletteCommand {
            id: "tab.radar",
            label: tr(lang, "palette.tab_radar"),
            hint: "7",
            action: Action::SelectTab(TabId::JunkRadar),
        },
        PaletteCommand {
            id: "tab.tools",
            label: tr(lang, "palette.tab_tools"),
            hint: "8",
            action: Action::SelectTab(TabId::Tools),
        },
        PaletteCommand {
            id: "tab.logs",
            label: tr(lang, "palette.tab_logs"),
            hint: "9",
            action: Action::SelectTab(TabId::Logs),
        },
        PaletteCommand {
            id: "tab.update",
            label: tr(lang, "palette.tab_update"),
            hint: "0",
            action: Action::SelectTab(TabId::Update),
        },
        PaletteCommand {
            id: "tab.recovery",
            label: tr(lang, "recovery.title"),
            hint: "R",
            action: Action::SelectTab(TabId::Recovery),
        },
        PaletteCommand {
            id: "logs.clear",
            label: tr(lang, "palette.logs_clear"),
            hint: "x",
            action: Action::ClearDiagnosticLogs,
        },
        PaletteCommand {
            id: "toasts.dismiss",
            label: tr(lang, "palette.toasts_dismiss"),
            hint: "d",
            action: Action::DismissToasts,
        },
        PaletteCommand {
            id: "agents.reap_orphans",
            label: tr(lang, "palette.agents_reap_orphans"),
            hint: "R",
            action: Action::ReapAllOrphans,
        },
        PaletteCommand {
            id: "radar.snapshot",
            label: tr(lang, "palette.radar_snapshot"),
            hint: "n",
            action: Action::TakeSnapshot,
        },
        PaletteCommand {
            id: "radar.timer_install",
            label: tr(lang, "palette.radar_timer_install"),
            hint: "i",
            action: Action::InstallRadarTimer,
        },
        PaletteCommand {
            id: "radar.timer_uninstall",
            label: tr(lang, "palette.radar_timer_uninstall"),
            hint: "u",
            action: Action::UninstallRadarTimer,
        },
        PaletteCommand {
            id: "config.save",
            label: tr(lang, "palette.config_save"),
            hint: "S",
            action: Action::SaveConfig,
        },
        PaletteCommand {
            id: "ui.theme",
            label: tr(lang, "palette.ui_theme"),
            hint: "t",
            action: Action::CycleTheme,
        },
        PaletteCommand {
            id: "ui.lang",
            label: tr(lang, "palette.ui_lang"),
            hint: "L",
            action: Action::CycleLanguage,
        },
        PaletteCommand {
            id: "ui.icons",
            label: tr(lang, "palette.ui_icons"),
            hint: "I",
            action: Action::CycleIconSet,
        },
        PaletteCommand {
            id: "ui.focus",
            label: tr(lang, "palette.ui_focus"),
            hint: "w",
            action: Action::ToggleFocusPane,
        },
        PaletteCommand {
            id: "ui.help",
            label: tr(lang, "palette.ui_help"),
            hint: "?",
            action: Action::ToggleHelp,
        },
        PaletteCommand {
            id: "tools.sentinel_toggle",
            label: tr(lang, "palette.sentinel_toggle"),
            hint: "W",
            action: Action::ToggleSentinelService,
        },
        PaletteCommand {
            id: "tools.autostart_toggle",
            label: tr(lang, "palette.autostart_toggle"),
            hint: "",
            action: Action::ToggleAutoStart,
        },
    ]
}

/// Active subview within Tab `[4] Disk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskSubView {
    Tree,
    LargeOld,
    Duplicates,
}

/// Active subview within Tab `[7] Junk Radar`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadarSubView {
    Writers,
    Growth,
    Audit,
}

/// Active subview within Tab `[8] Tools`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolsSubView {
    Apps,
    Startup,
    Optimize,
    Settings,
}

/// Active subview within Tab `[R] Recovery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverySubView {
    TrashUndo,
    Snapshots,
    DeepScan,
    SessionsImaging,
}

/// Side-effect returned by [`AppState::apply_action`] for the runtime loop to execute.
#[derive(Debug, Clone)]
pub enum TuiEffect {
    DispatchCore(CoreCommand),
    RunElevated {
        item: CleanItem,
        plan: ElevationPlan,
    },
    RunElevatedCore(CoreCommand),
    CopyClipboard(String),
    Quit,
}

/// Foreground task slots used to keep `is_busy` accurate across concurrent commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BusyOp {
    CleanerScan,
    ExternalVolumeScan,
    SmartCareScan,
    Clean,
    SmartCareApply,
    HygieneProfile,
    Reap,
    DiskTree,
    DiskLargeOld,
    DiskDuplicates,
    DiskMediaDuplicates,
    DiskBrokenFiles,
    AgentsScan,
    Snapshot,
    JunkReport,
    RadarTimer,
    AuditLogs,
    DiagnosticLogs,
    ToolsApps,
    ToolsInstalledApps,
    ToolsOrphans,
    ToolsOutdated,
    ToolsStartup,
    SentinelStatus,
    SentinelService,
    SentinelEvents,
    AutoStartStatus,
    AutoStartSet,
    Optimizations,
    ApplyOptimization,
    Uninstall,
    UpdateCheck,
    UpdateApply,
    RecoveryTrash,
    RecoverySnapshots,
    RecoverySnapshotBrowse,
    RecoveryDrives,
    RecoverySourceInspect,
    RecoveryScan,
    RecoveryExport,
    RecoveryImage,
    RecoverySessions,
    RecoverySessionLoad,
    RecoverySessionDelete,
}

/// Complete Elm/TEA state for the 10-tab `broomie` terminal UI.
pub struct AppState {
    pub active_tab: TabId,
    pub theme_kind: ThemeKind,
    pub language: Language,
    pub icon_set: IconSet,
    pub focus_pane: FocusPane,
    pub inspector_scroll: u16,
    pub inspector_max_scroll: Option<u16>,
    pub config_dirty: bool,
    pub last_layout_tier: LayoutTier,
    pub last_terminal_width: u16,
    pub process_sort: ProcessSort,
    pub dashboard_action_selected: usize,
    pub dashboard_action_areas: Vec<(usize, Rect)>,
    pub config: BroomieConfig,
    pub profile: PlatformProfile,
    pub paths: StandardPaths,
    pub runtime_info: BackendRuntimeInfo,

    pub search_active: bool,
    pub search_input: Input,
    pub throbber_state: ThrobberState,
    pub is_busy: bool,
    pub busy_label: Option<String>,
    pub status_banner: Option<StatusBanner>,

    pub confirm_modal: Option<ConfirmModal>,
    pub elevation_modal: Option<ElevationModal>,
    pub command_palette: Option<CommandPaletteState>,
    pub show_help: bool,
    pub help_scroll: u16,
    pub help_max_scroll: Option<u16>,

    pub resources: Option<ResourceSnapshot>,
    pub hardware_health: Option<HardwareHealthSnapshot>,
    pub process_network: Vec<ProcessSocketSummary>,
    pub cpu_history: Vec<u64>,
    pub net_rx_history: Vec<u64>,
    pub net_tx_history: Vec<u64>,
    pub monitor_selected: usize,
    pub monitor_table_state: TableState,

    pub agents: Option<AgentTreeSnapshot>,
    pub agent_selected: usize,
    pub agent_tree_state: TreeState<u32>,
    seen_agent_paths: HashSet<Vec<u32>>,
    pub last_reap_report: Option<ReapReport>,

    pub scan_summary: Option<ScanSummary>,
    pub smart_care_report: Option<SmartCareReport>,
    pub last_smart_care_result: Option<SmartCareApplyResult>,
    pub selected_item_ids: HashSet<String>,
    pub cleaner_selected: usize,
    pub cleaner_row_map: Vec<Option<usize>>,
    pub dev_selected: usize,
    pub dev_row_map: Vec<Option<usize>>,
    pub last_clean_summary: Option<CleanSummary>,

    pub disk_tree: Option<DiskTreeNode>,
    pub hidden_space_insights: Vec<HiddenSpaceInsight>,
    pub disk_breadcrumb: Vec<String>,
    pub disk_breadcrumb_areas: Vec<(usize, Rect)>,
    pub disk_selected: usize,
    pub disk_subview: DiskSubView,
    pub disk_bar_mode: bool,
    pub large_files: Vec<LargeFileEntry>,
    pub large_threshold_idx: usize,
    pub selected_large_paths: HashSet<PathBuf>,
    pub duplicates: Option<DuplicateReport>,
    pub hygiene: Option<HygieneScanReport>,
    pub broken_files: Option<BrokenFilesReport>,
    pub expanded_dupe_groups: HashSet<String>,
    pub selected_dupe_paths: HashSet<PathBuf>,
    pub selected_hygiene_paths: HashSet<PathBuf>,
    pub hygiene_selected: usize,
    pub media_duplicates: Option<MediaDuplicateReport>,
    pub media_dupe_mode: bool,
    pub media_selected: BTreeSet<PathBuf>,
    pub media_cursor: usize,
    pub collapsed_media_groups: HashSet<String>,

    pub junk_report: Option<JunkReport>,
    pub audit_logs: Vec<AuditRecord>,
    pub radar_timer: Option<TimerStatus>,
    pub radar_subview: RadarSubView,
    pub radar_selected: usize,

    pub installed_apps: Vec<InstalledApp>,
    pub app_remnants: Vec<AppRemnant>,
    pub orphaned_app_data: Vec<OrphanedAppEntry>,
    pub outdated_report: Option<OutdatedReport>,
    pub sentinel_status: Option<SentinelStatus>,
    pub sentinel_events: Vec<SentinelEventRecord>,
    pub auto_start_status: Option<AutoStartStatus>,
    pub last_uninstall_refs: Option<(String, Vec<ConfigReference>, Option<String>)>,
    pub startup_entries: Vec<StartupEntry>,
    pub optimizations: Option<OptimizationReport>,
    pub tools_subview: ToolsSubView,
    pub tools_selected: usize,
    pub settings_selected: usize,

    pub diagnostic_logs: Vec<DiagnosticEntry>,
    pub log_filter: LogFilter,
    pub logs_selected: usize,
    pub unread_error_count: usize,
    pub update_check: Option<UpdateCheckResult>,
    pub last_update_apply: Option<UpdateApplyResult>,
    pub update_notified: bool,
    pub update_cooldown_notice: bool,
    pub toasts: Vec<ToastNotification>,
    pub toast_areas: Vec<(u64, Rect)>,

    pub tab_bar_areas: Vec<(TabId, Rect)>,
    pub subview_bar_areas: Vec<(usize, Rect)>,
    pub list_body_area: Rect,
    pub content_area: Rect,

    pub cleaner_list_state: ListState,
    pub dev_table_state: TableState,
    pub dev_list_state: ListState,
    pub disk_tree_table_state: TableState,
    pub disk_bar_list_state: ListState,
    pub disk_large_table_state: TableState,
    pub disk_dupes_list_state: ListState,
    pub disk_media_dupes_list_state: ListState,
    pub hygiene_list_state: ListState,
    pub hygiene_body_area: Rect,
    pub hygiene_row_map: Vec<usize>,
    pub radar_writers_table_state: TableState,
    pub radar_growth_table_state: TableState,
    pub radar_audit_table_state: TableState,
    pub tools_apps_table_state: TableState,
    pub tools_startup_table_state: TableState,
    pub tools_optimize_list_state: ListState,
    pub tools_settings_list_state: ListState,
    pub logs_table_state: TableState,
    pub palette_list_state: ListState,

    pub recovery_subview: RecoverySubView,
    pub recovery_undo_sessions: Vec<AuditUndoSession>,
    pub recovery_trash_items: Vec<TrashItem>,
    pub recovery_trash_selected: usize,
    pub recovery_selected_trash_ids: HashSet<String>,
    pub recovery_snapshots: Vec<SnapshotInfo>,
    pub recovery_snapshot_selected: usize,
    pub recovery_snapshot_browsing: Option<String>,
    pub recovery_snapshot_rel_path: PathBuf,
    pub recovery_snapshot_entries: Vec<SnapshotEntry>,
    pub recovery_snapshot_entry_selected: usize,
    pub recovery_selected_snapshot_paths: BTreeSet<PathBuf>,
    pub recovery_restore_dest: PathBuf,
    pub recovery_drives: Vec<DriveEntry>,
    pub recovery_drive_selected: usize,
    pub recovery_inspection: Option<DriveInspection>,
    pub recovery_scan_mode: ScanMode,
    pub recovery_scan_session_id: Option<String>,
    pub recovery_scan_source_path: Option<PathBuf>,
    pub recovery_scan_progress: Option<RecoveryScanProgress>,
    pub recovery_scan_summary: Option<RecoveryScanSummary>,
    pub recovery_candidates: Vec<RecoveryCandidate>,
    recovery_candidate_index: HashMap<u64, usize>,
    pub recovery_virtual_tree: Vec<VirtualTreeNode>,
    pub recovery_candidate_selected: usize,
    pub recovery_selected_candidate_ids: BTreeSet<u64>,
    pub recovery_view_tree_mode: bool,
    pub recovery_preview: Option<PreviewPayload>,
    pub recovery_dest_check: Option<(PathBuf, PathBuf, DestinationCheck)>,
    pub recovery_export_dest: PathBuf,
    pub recovery_pending_export: bool,
    pub recovery_last_export: Option<RecoveryExportSummary>,
    pub recovery_sessions: Vec<RecoverySessionSummary>,
    pub recovery_session_selected: usize,
    pub recovery_image_progress: Option<DiskImageProgress>,
    pub recovery_image_summary: Option<DiskImageSummary>,
    pub recovery_source_hex: Option<(PathBuf, u64, Vec<u8>)>,
    pub recovery_table_state: TableState,
    pub recovery_list_state: ListState,

    busy_ops: HashSet<BusyOp>,
    cleaner_scanned: bool,
    dev_scanned: bool,
    logs_loaded: bool,
    sentinel_toggle_pending: bool,
    auto_start_toggle_pending: bool,
    update_manual_recheck: bool,
    next_toast_id: u64,
    pub selection_dirty: bool,
    pub selection_clamp_runs: u64,
}

impl AppState {
    /// Initializes [`AppState`] from detected platform profile, config, paths, and optional initial tab.
    pub fn new(
        profile: PlatformProfile,
        config: BroomieConfig,
        paths: StandardPaths,
        initial_tab: Option<TabId>,
    ) -> Self {
        let recovery_restore_dest = paths.home.join("broomie-recovered");
        let recovery_export_dest = std::env::temp_dir().join("broomie-recovery-export");
        Self {
            active_tab: initial_tab.unwrap_or(TabId::Dashboard),
            theme_kind: config.theme,
            language: config.lang,
            icon_set: config.icon_set,
            focus_pane: FocusPane::Master,
            inspector_scroll: 0,
            inspector_max_scroll: None,
            config_dirty: false,
            last_layout_tier: LayoutTier::Compact,
            last_terminal_width: 80,
            process_sort: ProcessSort::Cpu,
            dashboard_action_selected: 0,
            dashboard_action_areas: Vec::new(),
            config,
            profile,
            paths,
            runtime_info: BackendRuntimeInfo {
                mode: BackendMode::Standalone,
                build_id: broomie_core::build_id().to_string(),
            },
            search_active: false,
            search_input: Input::default(),
            throbber_state: ThrobberState::default(),
            is_busy: false,
            busy_label: None,
            status_banner: None,
            confirm_modal: None,
            elevation_modal: None,
            command_palette: None,
            show_help: false,
            help_scroll: 0,
            help_max_scroll: None,
            resources: None,
            hardware_health: None,
            process_network: Vec::new(),
            cpu_history: Vec::new(),
            net_rx_history: Vec::new(),
            net_tx_history: Vec::new(),
            monitor_selected: 0,
            monitor_table_state: TableState::default(),
            agents: None,
            agent_selected: 0,
            agent_tree_state: TreeState::default(),
            seen_agent_paths: HashSet::new(),
            last_reap_report: None,
            scan_summary: None,
            smart_care_report: None,
            last_smart_care_result: None,
            selected_item_ids: HashSet::new(),
            cleaner_selected: 0,
            cleaner_row_map: Vec::new(),
            dev_selected: 0,
            dev_row_map: Vec::new(),
            last_clean_summary: None,
            disk_tree: None,
            hidden_space_insights: Vec::new(),
            disk_breadcrumb: Vec::new(),
            disk_breadcrumb_areas: Vec::new(),
            disk_selected: 0,
            disk_subview: DiskSubView::Tree,
            disk_bar_mode: false,
            large_files: Vec::new(),
            large_threshold_idx: 0,
            selected_large_paths: HashSet::new(),
            duplicates: None,
            hygiene: None,
            broken_files: None,
            expanded_dupe_groups: HashSet::new(),
            selected_dupe_paths: HashSet::new(),
            selected_hygiene_paths: HashSet::new(),
            hygiene_selected: 0,
            media_duplicates: None,
            media_dupe_mode: false,
            media_selected: BTreeSet::new(),
            media_cursor: 0,
            collapsed_media_groups: HashSet::new(),
            junk_report: None,
            audit_logs: Vec::new(),
            radar_timer: None,
            radar_subview: RadarSubView::Writers,
            radar_selected: 0,
            installed_apps: Vec::new(),
            app_remnants: Vec::new(),
            orphaned_app_data: Vec::new(),
            outdated_report: None,
            sentinel_status: None,
            sentinel_events: Vec::new(),
            auto_start_status: None,
            last_uninstall_refs: None,
            startup_entries: Vec::new(),
            optimizations: None,
            tools_subview: ToolsSubView::Apps,
            tools_selected: 0,
            settings_selected: 0,
            diagnostic_logs: Vec::new(),
            log_filter: LogFilter::default(),
            logs_selected: 0,
            unread_error_count: 0,
            update_check: None,
            last_update_apply: None,
            update_notified: false,
            update_cooldown_notice: false,
            toasts: Vec::new(),
            toast_areas: Vec::new(),
            tab_bar_areas: Vec::new(),
            subview_bar_areas: Vec::new(),
            list_body_area: Rect::default(),
            content_area: Rect::default(),
            cleaner_list_state: ListState::default(),
            dev_table_state: TableState::default(),
            dev_list_state: ListState::default(),
            disk_tree_table_state: TableState::default(),
            disk_bar_list_state: ListState::default(),
            disk_large_table_state: TableState::default(),
            disk_dupes_list_state: ListState::default(),
            disk_media_dupes_list_state: ListState::default(),
            hygiene_list_state: ListState::default(),
            hygiene_body_area: Rect::default(),
            hygiene_row_map: Vec::new(),
            radar_writers_table_state: TableState::default(),
            radar_growth_table_state: TableState::default(),
            radar_audit_table_state: TableState::default(),
            tools_apps_table_state: TableState::default(),
            tools_startup_table_state: TableState::default(),
            tools_optimize_list_state: ListState::default(),
            tools_settings_list_state: ListState::default(),
            logs_table_state: TableState::default(),
            palette_list_state: ListState::default(),
            recovery_subview: RecoverySubView::TrashUndo,
            recovery_undo_sessions: Vec::new(),
            recovery_trash_items: Vec::new(),
            recovery_trash_selected: 0,
            recovery_selected_trash_ids: HashSet::new(),
            recovery_snapshots: Vec::new(),
            recovery_snapshot_selected: 0,
            recovery_snapshot_browsing: None,
            recovery_snapshot_rel_path: PathBuf::new(),
            recovery_snapshot_entries: Vec::new(),
            recovery_snapshot_entry_selected: 0,
            recovery_selected_snapshot_paths: BTreeSet::new(),
            recovery_restore_dest,
            recovery_drives: Vec::new(),
            recovery_drive_selected: 0,
            recovery_inspection: None,
            recovery_scan_mode: ScanMode::UnusedOnly,
            recovery_scan_session_id: None,
            recovery_scan_source_path: None,
            recovery_scan_progress: None,
            recovery_scan_summary: None,
            recovery_candidates: Vec::new(),
            recovery_candidate_index: HashMap::new(),
            recovery_virtual_tree: Vec::new(),
            recovery_candidate_selected: 0,
            recovery_selected_candidate_ids: BTreeSet::new(),
            recovery_view_tree_mode: false,
            recovery_preview: None,
            recovery_dest_check: None,
            recovery_export_dest,
            recovery_pending_export: false,
            recovery_last_export: None,
            recovery_sessions: Vec::new(),
            recovery_session_selected: 0,
            recovery_image_progress: None,
            recovery_image_summary: None,
            recovery_source_hex: None,
            recovery_table_state: TableState::default(),
            recovery_list_state: ListState::default(),
            busy_ops: HashSet::new(),
            cleaner_scanned: false,
            dev_scanned: false,
            logs_loaded: false,
            sentinel_toggle_pending: false,
            auto_start_toggle_pending: false,
            update_manual_recheck: false,
            next_toast_id: 1,
            selection_dirty: false,
            selection_clamp_runs: 0,
        }
    }

    /// Overrides the active backend runtime metadata (e.g. when attached to a daemon).
    pub fn with_runtime_info(mut self, runtime_info: BackendRuntimeInfo) -> Self {
        self.runtime_info = runtime_info;
        self
    }

    /// Returns `true` when the currently active tab/subview renders an interactive or scrollable
    /// inspector/detail pane that [`Action::ToggleFocusPane`] (`w`) can focus.
    pub fn active_view_has_inspector(&self) -> bool {
        match self.active_tab {
            TabId::Dashboard => false,
            TabId::Cleaner
            | TabId::DevCaches
            | TabId::Disk
            | TabId::Agents
            | TabId::JunkRadar
            | TabId::Logs
            | TabId::Update
            | TabId::Recovery => true,
            TabId::Monitor => self.last_layout_tier == LayoutTier::Compact,
            TabId::Tools => matches!(
                self.tools_subview,
                ToolsSubView::Apps | ToolsSubView::Optimize
            ),
        }
    }

    pub fn palette(&self) -> ThemePalette {
        ThemePalette::from_kind(self.theme_kind)
    }

    pub fn set_banner(&mut self, level: StatusLevel, message: impl Into<String>) {
        let msg = message.into();
        if matches!(
            level,
            StatusLevel::Error | StatusLevel::Warning | StatusLevel::Success
        ) {
            self.push_toast(level, "broomie", msg.clone());
        }
        self.status_banner = Some(StatusBanner {
            level,
            message: msg,
        });
    }

    fn set_banner_only(&mut self, level: StatusLevel, message: impl Into<String>) {
        self.status_banner = Some(StatusBanner {
            level,
            message: message.into(),
        });
    }

    /// Returns the active Large/Old file size threshold in MiB.
    pub fn large_threshold_mb(&self) -> u64 {
        LARGE_FILE_THRESHOLDS_MB[self.large_threshold_idx % LARGE_FILE_THRESHOLDS_MB.len()]
    }

    /// Returns the active Large/Old file size threshold in bytes.
    pub fn large_threshold_bytes(&self) -> u64 {
        self.large_threshold_mb() * 1024 * 1024
    }

    /// Pushes a floating toast notification, deduplicating identical active `(level, message)` toasts.
    pub fn push_toast(
        &mut self,
        level: StatusLevel,
        source: impl Into<String>,
        message: impl Into<String>,
    ) {
        let source = source.into();
        let message = message.into();
        let now = Instant::now();
        let expires_at = now + toast_ttl(level);

        if let Some(existing) = self
            .toasts
            .iter_mut()
            .find(|t| t.level == level && t.message == message)
        {
            existing.repeat_count = existing.repeat_count.saturating_add(1);
            existing.expires_at = expires_at;
            existing.source = source;
            return;
        }

        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.saturating_add(1);
        self.toasts.insert(
            0,
            ToastNotification {
                id,
                level,
                source,
                message,
                repeat_count: 1,
                expires_at,
            },
        );
        self.toasts.truncate(MAX_QUEUED_TOASTS);
    }

    /// Records a diagnostic entry newest-first (capped at 500), updating unread error badge and optional toast.
    pub fn push_diagnostic(&mut self, entry: DiagnosticEntry, emit_toast: bool) {
        let duplicate = if entry.id > 0 {
            self.diagnostic_logs.iter().any(|e| {
                e.id == entry.id
                    && e.level == entry.level
                    && e.source == entry.source
                    && e.message == entry.message
            })
        } else {
            self.diagnostic_logs.iter().take(24).any(|e| {
                e.level == entry.level && e.source == entry.source && e.message == entry.message
            })
        };
        if duplicate {
            return;
        }

        if entry.level == DiagnosticLevel::Error && self.active_tab != TabId::Logs {
            self.unread_error_count = self.unread_error_count.saturating_add(1);
        }

        if emit_toast {
            match entry.level {
                DiagnosticLevel::Error => {
                    self.push_toast(
                        StatusLevel::Error,
                        entry.source.clone(),
                        entry.message.clone(),
                    );
                }
                DiagnosticLevel::Warn => {
                    self.push_toast(
                        StatusLevel::Warning,
                        entry.source.clone(),
                        entry.message.clone(),
                    );
                }
                DiagnosticLevel::Info => {}
            }
        }

        self.diagnostic_logs.insert(0, entry);
        self.diagnostic_logs.truncate(MAX_DIAGNOSTIC_LOGS);
        if self.active_tab == TabId::Logs {
            let logs_len = self.filtered_diagnostic_logs().len();
            self.logs_selected = clamp_index(self.logs_selected, logs_len);
        } else {
            self.selection_dirty = true;
        }
    }

    fn merge_historical_diagnostics(&mut self, entries: Vec<DiagnosticEntry>) {
        for entry in entries {
            let duplicate = if entry.id > 0 {
                self.diagnostic_logs.iter().any(|e| {
                    e.id == entry.id
                        && e.level == entry.level
                        && e.source == entry.source
                        && e.message == entry.message
                })
            } else {
                self.diagnostic_logs.iter().any(|e| {
                    e.level == entry.level && e.source == entry.source && e.message == entry.message
                })
            };
            if !duplicate {
                self.diagnostic_logs.push(entry);
            }
        }
        self.diagnostic_logs
            .sort_by_key(|a| std::cmp::Reverse(a.timestamp));
        self.diagnostic_logs.truncate(MAX_DIAGNOSTIC_LOGS);
        if self.active_tab == TabId::Logs {
            let logs_len = self.filtered_diagnostic_logs().len();
            self.logs_selected = clamp_index(self.logs_selected, logs_len);
        } else {
            self.selection_dirty = true;
        }
    }

    /// Removes expired toasts and returns `true` if any toast expired.
    pub fn prune_expired_toasts(&mut self, now: Instant) -> bool {
        let before = self.toasts.len();
        self.toasts.retain(|t| t.expires_at > now);
        let changed = self.toasts.len() != before;
        if changed && self.toasts.is_empty() {
            self.toast_areas.clear();
        }
        changed
    }

    /// Dismisses all currently active toast notifications.
    pub fn dismiss_toasts(&mut self) {
        self.toasts.clear();
        self.toast_areas.clear();
    }

    /// Returns severity counts for diagnostic logs currently held in TUI state.
    pub fn diagnostic_counts(&self) -> DiagnosticCounts {
        let mut counts = DiagnosticCounts::default();
        for entry in &self.diagnostic_logs {
            match entry.level {
                DiagnosticLevel::Error => counts.errors += 1,
                DiagnosticLevel::Warn => counts.warnings += 1,
                DiagnosticLevel::Info => counts.infos += 1,
            }
        }
        counts
    }

    /// Returns diagnostic entries matching the active [`LogFilter`] and `/` search query (newest-first).
    pub fn filtered_diagnostic_logs(&self) -> Vec<&DiagnosticEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.diagnostic_logs
            .iter()
            .filter(|entry| match self.log_filter {
                LogFilter::All => true,
                LogFilter::Errors => entry.level == DiagnosticLevel::Error,
                LogFilter::Warnings => entry.level == DiagnosticLevel::Warn,
            })
            .filter(|entry| {
                needle.is_empty()
                    || entry.source.to_ascii_lowercase().contains(&needle)
                    || entry.message.to_ascii_lowercase().contains(&needle)
                    || entry.level.as_str().to_ascii_lowercase().contains(&needle)
                    || entry
                        .detail
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Records a core error into diagnostic logs, toast stack, and Mini-HUD status banner.
    pub fn record_core_error(&mut self, msg: String) {
        self.push_diagnostic(
            DiagnosticEntry {
                id: 0,
                timestamp: Utc::now(),
                level: DiagnosticLevel::Error,
                source: "core".to_string(),
                message: msg.clone(),
                detail: None,
            },
            true,
        );
        self.set_banner_only(StatusLevel::Error, msg);
    }

    pub fn cleaner_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut grouped = Vec::new();
        for cat in [
            CleanerCategory::System,
            CleanerCategory::Browser,
            CleanerCategory::App,
            CleanerCategory::Privacy,
        ] {
            for item in &summary.items {
                if item.category == cat
                    && (needle.is_empty()
                        || item.label.to_ascii_lowercase().contains(&needle)
                        || item
                            .path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle))
                {
                    grouped.push(item);
                }
            }
        }
        grouped
    }

    pub fn cleaner_total_count(&self) -> usize {
        let Some(summary) = &self.scan_summary else {
            return 0;
        };
        summary
            .items
            .iter()
            .filter(|item| {
                matches!(
                    item.category,
                    CleanerCategory::System
                        | CleanerCategory::Browser
                        | CleanerCategory::App
                        | CleanerCategory::Privacy
                )
            })
            .count()
    }

    pub fn dev_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let matches_needle = |item: &&CleanItem| {
            needle.is_empty()
                || item.label.to_ascii_lowercase().contains(&needle)
                || item
                    .path
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains(&needle)
        };
        let mut grouped = Vec::new();
        for item in summary.items.iter().filter(|i| {
            matches!(
                i.category,
                CleanerCategory::DevGlobal | CleanerCategory::AiAgent
            )
        }) {
            if matches_needle(&item) {
                grouped.push(item);
            }
        }
        for item in summary
            .items
            .iter()
            .filter(|i| i.category == CleanerCategory::DevProject)
        {
            if matches_needle(&item) {
                grouped.push(item);
            }
        }
        grouped
    }

    pub fn dev_total_count(&self) -> usize {
        let Some(summary) = &self.scan_summary else {
            return 0;
        };
        summary
            .items
            .iter()
            .filter(|item| {
                matches!(
                    item.category,
                    CleanerCategory::DevGlobal
                        | CleanerCategory::DevProject
                        | CleanerCategory::AiAgent
                )
            })
            .count()
    }

    /// Returns the tree identifier path (`Vec<pid>`) and whether the currently highlighted
    /// agent node has visible children under the active filter.
    pub fn selected_agent_tree_path(&self) -> Option<(Vec<u32>, bool)> {
        fn collect<'a>(
            nodes: &'a [AgentNode],
            prefix: &[u32],
            needle: &str,
            opened: &HashSet<Vec<u32>>,
            seen: &HashSet<Vec<u32>>,
            out: &mut Vec<(Vec<u32>, &'a AgentNode)>,
        ) {
            for node in nodes {
                if !agent_node_or_descendant_matches(node, needle) {
                    continue;
                }
                let mut path = prefix.to_vec();
                path.push(node.pid);
                out.push((path.clone(), node));
                let is_expanded =
                    !needle.is_empty() || opened.contains(&path) || !seen.contains(&path);
                if is_expanded {
                    collect(&node.children, &path, needle, opened, seen, out);
                }
            }
        }
        let snap = self.agents.as_ref()?;
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let opened = self.agent_tree_state.opened();
        let mut all = Vec::new();
        collect(
            &snap.roots,
            &[],
            &needle,
            opened,
            &self.seen_agent_paths,
            &mut all,
        );
        all.get(self.agent_selected.min(all.len().saturating_sub(1)))
            .map(|(path, node)| {
                let has_visible_children = node
                    .children
                    .iter()
                    .any(|child| agent_node_or_descendant_matches(child, &needle));
                (path.clone(), has_visible_children)
            })
    }

    pub fn flattened_agents(&self) -> Vec<(usize, &AgentNode)> {
        fn push_node<'a>(
            out: &mut Vec<(usize, &'a AgentNode)>,
            depth: usize,
            prefix: &[u32],
            node: &'a AgentNode,
            needle: &str,
            opened: &HashSet<Vec<u32>>,
            seen: &HashSet<Vec<u32>>,
        ) {
            if !agent_node_or_descendant_matches(node, needle) {
                return;
            }
            let mut path = prefix.to_vec();
            path.push(node.pid);
            out.push((depth, node));
            let is_expanded = !needle.is_empty() || opened.contains(&path) || !seen.contains(&path);
            if is_expanded {
                for child in &node.children {
                    push_node(out, depth + 1, &path, child, needle, opened, seen);
                }
            }
        }
        let Some(snap) = &self.agents else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let opened = self.agent_tree_state.opened();
        let mut out = Vec::new();
        for root in &snap.roots {
            push_node(
                &mut out,
                0,
                &[],
                root,
                &needle,
                opened,
                &self.seen_agent_paths,
            );
        }
        out
    }

    pub fn agent_total_count(&self) -> usize {
        fn count_nodes(nodes: &[AgentNode]) -> usize {
            nodes.iter().map(|n| 1 + count_nodes(&n.children)).sum()
        }
        self.agents.as_ref().map_or(0, |s| count_nodes(&s.roots))
    }

    pub fn current_disk_node(&self) -> Option<&DiskTreeNode> {
        let mut cur = self.disk_tree.as_ref()?;
        for seg in &self.disk_breadcrumb {
            if let Some(child) = cur.children.iter().find(|c| &c.name == seg) {
                cur = child;
            } else {
                break;
            }
        }
        Some(cur)
    }

    pub fn filtered_palette_commands(&self) -> Vec<&PaletteCommand> {
        let Some(palette) = &self.command_palette else {
            return Vec::new();
        };
        let needle = palette.input.value().trim().to_ascii_lowercase();
        palette
            .commands
            .iter()
            .filter(|cmd| {
                needle.is_empty()
                    || cmd.label.to_ascii_lowercase().contains(&needle)
                    || cmd.id.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_disk_children(&self) -> Vec<&DiskTreeNode> {
        let Some(node) = self.current_disk_node() else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut children: Vec<_> = node
            .children
            .iter()
            .filter(|c| needle.is_empty() || c.name.to_ascii_lowercase().contains(&needle))
            .collect();
        children.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        children
    }

    pub fn disk_tree_total_count(&self) -> usize {
        self.current_disk_node()
            .map_or(0, |node| node.children.len())
    }

    pub fn disk_tree_selectable_len(&self) -> usize {
        if self.current_disk_node().is_none() {
            return 0;
        }
        if self.disk_bar_mode {
            return self.disk_nested_bar_rows(12).len();
        }
        let children_len = self.filtered_disk_children().len();
        if self.disk_breadcrumb.is_empty() {
            children_len
        } else {
            children_len + 1
        }
    }

    /// Computes `dust`-style nested proportional bar rows for the active disk tree node.
    pub fn disk_nested_bar_rows(&self, bar_width: usize) -> Vec<NestedBarRow> {
        let Some(node) = self.current_disk_node() else {
            return Vec::new();
        };
        let rows = build_nested_bar_rows(node, 4, 48, bar_width);
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        if needle.is_empty() {
            rows
        } else {
            rows.into_iter()
                .filter(|r| {
                    r.depth == 0
                        || r.name.to_ascii_lowercase().contains(&needle)
                        || r.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                })
                .collect()
        }
    }

    pub fn filtered_large_files(&self) -> Vec<&LargeFileEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.large_files
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect()
    }

    pub fn filtered_duplicate_groups(&self) -> Vec<&DuplicateGroup> {
        let Some(report) = &self.duplicates else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .groups
            .iter()
            .filter(|g| {
                needle.is_empty()
                    || g.hash_hex.to_ascii_lowercase().contains(&needle)
                    || g.paths
                        .iter()
                        .any(|p| p.to_string_lossy().to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    pub fn duplicates_total_count(&self) -> usize {
        self.duplicates.as_ref().map_or(0, |r| r.groups.len())
    }

    /// Returns the flattened list of duplicate group headers and expanded file copy rows.
    pub fn flattened_dupe_rows(&self) -> Vec<DupeListRow> {
        let mut rows = Vec::new();
        for g in self.filtered_duplicate_groups() {
            let expanded = self.expanded_dupe_groups.contains(&g.hash_hex);
            let first_path = g.paths.first().cloned().unwrap_or_default();
            rows.push(DupeListRow::GroupHeader {
                hash_hex: g.hash_hex.clone(),
                file_size: g.file_size,
                copy_count: g.paths.len(),
                wasted_bytes: g.wasted_bytes,
                first_path,
                expanded,
            });
            if expanded {
                for (idx, path) in g.paths.iter().enumerate() {
                    rows.push(DupeListRow::FileCopy {
                        hash_hex: g.hash_hex.clone(),
                        path: path.clone(),
                        file_size: g.file_size,
                        copy_index: idx,
                        total_copies: g.paths.len(),
                    });
                }
            }
        }
        rows
    }

    /// Returns perceptual media duplicate groups matching the active search query.
    pub fn filtered_media_duplicate_groups(&self) -> Vec<&MediaDuplicateGroup> {
        let Some(report) = &self.media_duplicates else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .groups
            .iter()
            .filter(|g| {
                needle.is_empty()
                    || g.group_key.to_ascii_lowercase().contains(&needle)
                    || g.items.iter().any(|i| {
                        i.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                    })
            })
            .collect()
    }

    pub fn media_duplicates_total_count(&self) -> usize {
        self.media_duplicates.as_ref().map_or(0, |r| r.groups.len())
    }

    /// Returns the flattened list of perceptual media duplicate group headers and item rows.
    pub fn flattened_media_dupe_rows(&self) -> Vec<MediaDupeListRow> {
        let mut rows = Vec::new();
        for g in self.filtered_media_duplicate_groups() {
            let expanded = !self.collapsed_media_groups.contains(&g.group_key);
            rows.push(MediaDupeListRow::GroupHeader {
                group_key: g.group_key.clone(),
                kind: g.kind,
                max_hamming_distance: g.max_hamming_distance,
                item_count: g.items.len(),
                wasted_bytes: g.wasted_bytes,
                expanded,
            });
            if expanded {
                for item in &g.items {
                    rows.push(MediaDupeListRow::MediaFile {
                        group_key: g.group_key.clone(),
                        item: item.clone(),
                    });
                }
            }
        }
        rows
    }

    /// Returns all hygiene entries `(is_broken_symlink, &PathBuf)` matching the active search query.
    pub fn hygiene_entries(&self) -> Vec<(bool, &PathBuf)> {
        let Some(hyg) = &self.hygiene else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut out = Vec::new();
        for p in &hyg.empty_dirs {
            if needle.is_empty() || p.to_string_lossy().to_ascii_lowercase().contains(&needle) {
                out.push((false, p));
            }
        }
        for p in &hyg.broken_symlinks {
            if needle.is_empty() || p.to_string_lossy().to_ascii_lowercase().contains(&needle) {
                out.push((true, p));
            }
        }
        out
    }

    /// Returns structurally broken files matching the active search query.
    pub fn filtered_broken_files(&self) -> Vec<&BrokenFileEntry> {
        let Some(report) = &self.broken_files else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .broken_files
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.format.to_ascii_lowercase().contains(&needle)
                    || e.reason.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Returns mismatched-extension files matching the active search query.
    pub fn filtered_bad_extensions(&self) -> Vec<&BadExtensionEntry> {
        let Some(report) = &self.broken_files else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .bad_extensions
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.current_extension.to_ascii_lowercase().contains(&needle)
                    || e.detected_extension.to_ascii_lowercase().contains(&needle)
                    || e.detected_mime.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Total number of rows rendered in the Disk Hygiene pane (empty dirs, broken symlinks,
    /// structurally broken files, and mismatched extensions).
    pub fn hygiene_display_len(&self) -> usize {
        self.hygiene_entries().len()
            + self.filtered_broken_files().len()
            + self.filtered_bad_extensions().len()
    }

    pub fn filtered_writers(&self) -> Vec<&ProcessWriteSummary> {
        let Some(report) = &self.junk_report else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .top_writers
            .iter()
            .filter(|w| {
                needle.is_empty()
                    || w.app_group.to_ascii_lowercase().contains(&needle)
                    || w.process_name.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_growth(&self) -> Vec<&DirGrowthRecord> {
        let Some(report) = &self.junk_report else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .dir_growth
            .iter()
            .filter(|g| {
                needle.is_empty()
                    || g.category.to_ascii_lowercase().contains(&needle)
                    || g.dir_path.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_audit_logs(&self) -> Vec<&AuditRecord> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.audit_logs
            .iter()
            .filter(|log| {
                needle.is_empty()
                    || log.cleaner_id.to_ascii_lowercase().contains(&needle)
                    || log.outcome.to_ascii_lowercase().contains(&needle)
                    || log.path.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn filtered_installed_apps(&self) -> Vec<&InstalledApp> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.installed_apps
            .iter()
            .filter(|a| {
                needle.is_empty()
                    || a.name.to_ascii_lowercase().contains(&needle)
                    || a.identifier.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Returns the currently selected [`InstalledApp`] under the active search filter.
    pub fn selected_installed_app(&self) -> Option<&InstalledApp> {
        let apps = self.filtered_installed_apps();
        apps.get(clamp_index(self.tools_selected, apps.len()))
            .copied()
    }

    /// Partitions `app_remnants` into `(matched_for_app, other_remnants)` for `app`.
    pub fn correlate_app_remnants<'a>(
        &'a self,
        app: Option<&InstalledApp>,
    ) -> (Vec<&'a AppRemnant>, Vec<&'a AppRemnant>) {
        let Some(app) = app else {
            return (Vec::new(), self.app_remnants.iter().collect());
        };
        let mut matched = Vec::new();
        let mut others = Vec::new();
        for r in &self.app_remnants {
            if app_matches_remnant(app, r) {
                matched.push(r);
            } else {
                others.push(r);
            }
        }
        (matched, others)
    }

    pub fn filtered_startup_entries(&self) -> Vec<&StartupEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.startup_entries
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.name.to_ascii_lowercase().contains(&needle)
                    || e.id.to_ascii_lowercase().contains(&needle)
                    || e.command.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Computes the composite 0–100 [`SystemHealthScore`] whenever resource telemetry is available.
    pub fn system_health_score(&self) -> Option<SystemHealthScore> {
        let res = self.resources.as_ref()?;
        let anomalies = self
            .agents
            .as_ref()
            .map(|a| a.zombie_count + a.orphan_count + a.runaway_count)
            .unwrap_or(0);
        Some(compute_health_score_with_hardware(
            res,
            anomalies,
            self.hardware_health.as_ref(),
        ))
    }

    /// Returns optimization recommendations filtered by the active inline search query.
    pub fn filtered_optimizations(&self) -> Vec<&OptimizationRecommendation> {
        let Some(report) = &self.optimizations else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .recommendations
            .iter()
            .filter(|rec| {
                needle.is_empty()
                    || rec.title.to_ascii_lowercase().contains(&needle)
                    || rec.id.to_ascii_lowercase().contains(&needle)
                    || rec
                        .summary
                        .root_cause
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || rec
                        .summary
                        .why_it_matters
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || format_optimization_category_label(rec.category, self.language)
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect()
    }

    /// Returns the total optimization recommendations count before search filtering.
    pub fn optimizations_total_count(&self) -> usize {
        self.optimizations
            .as_ref()
            .map_or(0, |r| r.recommendations.len())
    }

    /// Returns the currently highlighted [`OptimizationRecommendation`] under the active filter.
    pub fn selected_optimization(&self) -> Option<&OptimizationRecommendation> {
        let recs = self.filtered_optimizations();
        recs.get(clamp_index(self.tools_selected, recs.len()))
            .copied()
    }

    pub fn filtered_top_processes(&self) -> Vec<&TopProcessEntry> {
        let Some(res) = &self.resources else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut procs: Vec<&TopProcessEntry> = res
            .top_processes
            .iter()
            .filter(|p| {
                needle.is_empty()
                    || p.name.to_ascii_lowercase().contains(&needle)
                    || p.pid.to_string().contains(&needle)
            })
            .collect();
        match self.process_sort {
            ProcessSort::Cpu => procs.sort_by(|a, b| {
                b.cpu_percent
                    .total_cmp(&a.cpu_percent)
                    .then_with(|| a.pid.cmp(&b.pid))
            }),
            ProcessSort::Memory => procs.sort_by(|a, b| {
                b.mem_bytes
                    .cmp(&a.mem_bytes)
                    .then_with(|| a.pid.cmp(&b.pid))
            }),
            ProcessSort::Pid => procs.sort_by_key(|p| p.pid),
        }
        procs
    }

    pub fn top_processes_total_count(&self) -> usize {
        self.resources.as_ref().map_or(0, |r| r.top_processes.len())
    }

    fn start_busy(&mut self, op: BusyOp, label: Option<String>) {
        self.busy_ops.insert(op);
        self.is_busy = true;
        if let Some(lbl) = label {
            self.busy_label = Some(lbl);
        } else if self.busy_label.is_none() {
            self.busy_label = Some(tr(self.language, "status.scanning").to_string());
        }
    }

    fn finish_busy(&mut self, op: BusyOp) {
        self.busy_ops.remove(&op);
        if self.busy_ops.is_empty() {
            self.is_busy = false;
            self.busy_label = None;
        }
    }

    fn clear_busy(&mut self) {
        self.busy_ops.clear();
        self.is_busy = false;
        self.busy_label = None;
    }

    /// Clears all TUI recovery candidates and their `O(1)` lookup index.
    pub fn clear_recovery_candidates(&mut self) {
        self.recovery_candidates.clear();
        self.recovery_candidate_index.clear();
    }

    /// Replaces TUI recovery candidates and rebuilds the `O(1)` index in `O(N)`.
    pub fn set_recovery_candidates(&mut self, candidates: Vec<RecoveryCandidate>) {
        self.recovery_candidates = candidates;
        self.recovery_candidate_index.clear();
        self.recovery_candidate_index
            .reserve(self.recovery_candidates.len());
        for (idx, candidate) in self.recovery_candidates.iter().enumerate() {
            self.recovery_candidate_index.insert(candidate.id, idx);
        }
    }

    /// Inserts or updates a single recovery candidate in `O(1)` amortized time.
    pub fn upsert_recovery_candidate(&mut self, candidate: RecoveryCandidate) {
        if let Some(&idx) = self.recovery_candidate_index.get(&candidate.id)
            && let Some(slot) = self.recovery_candidates.get_mut(idx)
        {
            *slot = candidate;
            return;
        }
        let idx = self.recovery_candidates.len();
        self.recovery_candidate_index.insert(candidate.id, idx);
        self.recovery_candidates.push(candidate);
    }

    /// Marks selection state dirty so [`Self::clamp_selections`] refreshes indices before rendering.
    pub fn mark_selection_dirty(&mut self) {
        self.selection_dirty = true;
    }

    fn mark_dirty_and_clamp_selections(&mut self) {
        self.selection_dirty = true;
        self.clamp_selections();
    }

    pub fn clamp_selections(&mut self) {
        if !self.selection_dirty {
            return;
        }
        self.selection_dirty = false;
        self.selection_clamp_runs = self.selection_clamp_runs.saturating_add(1);
        let cleaner_len = self.cleaner_items().len();
        self.cleaner_selected = clamp_index(self.cleaner_selected, cleaner_len);
        let dev_len = self.dev_items().len();
        self.dev_selected = clamp_index(self.dev_selected, dev_len);
        let monitor_len = self.filtered_top_processes().len();
        self.monitor_selected = clamp_index(self.monitor_selected, monitor_len);
        let agents_len = self.flattened_agents().len();
        self.agent_selected = clamp_index(self.agent_selected, agents_len);
        let disk_len = match self.disk_subview {
            DiskSubView::Tree => self.disk_tree_selectable_len(),
            DiskSubView::LargeOld => self.filtered_large_files().len(),
            DiskSubView::Duplicates => {
                if self.media_dupe_mode {
                    self.flattened_media_dupe_rows().len()
                } else {
                    self.flattened_dupe_rows().len()
                }
            }
        };
        if self.disk_subview == DiskSubView::Duplicates && self.media_dupe_mode {
            self.media_cursor = clamp_index(self.media_cursor, disk_len);
        } else {
            self.disk_selected = clamp_index(self.disk_selected, disk_len);
        }
        let hygiene_len = self.hygiene_display_len();
        self.hygiene_selected = clamp_index(self.hygiene_selected, hygiene_len);
        let radar_len = match self.radar_subview {
            RadarSubView::Writers => self.filtered_writers().len(),
            RadarSubView::Growth => self.filtered_growth().len(),
            RadarSubView::Audit => self.filtered_audit_logs().len(),
        };
        self.radar_selected = clamp_index(self.radar_selected, radar_len);
        let tools_len = match self.tools_subview {
            ToolsSubView::Apps => self.filtered_installed_apps().len(),
            ToolsSubView::Startup => self.filtered_startup_entries().len(),
            ToolsSubView::Optimize => self.filtered_optimizations().len(),
            ToolsSubView::Settings => SETTINGS_COUNT,
        };
        if self.tools_subview != ToolsSubView::Settings {
            self.tools_selected = clamp_index(self.tools_selected, tools_len);
        } else {
            self.settings_selected = clamp_index(self.settings_selected, SETTINGS_COUNT);
        }
        let logs_len = self.filtered_diagnostic_logs().len();
        self.logs_selected = clamp_index(self.logs_selected, logs_len);
        let trash_len = self.filtered_recovery_trash_items().len();
        self.recovery_trash_selected = clamp_index(self.recovery_trash_selected, trash_len);
        let snap_len = if self.recovery_snapshot_browsing.is_some() {
            let parent_row = usize::from(!self.recovery_snapshot_rel_path.as_os_str().is_empty());
            self.recovery_snapshot_entries.len() + parent_row
        } else {
            self.recovery_snapshots.len()
        };
        if self.recovery_snapshot_browsing.is_some() {
            self.recovery_snapshot_entry_selected =
                clamp_index(self.recovery_snapshot_entry_selected, snap_len);
        } else {
            self.recovery_snapshot_selected =
                clamp_index(self.recovery_snapshot_selected, snap_len);
        }
        self.recovery_drive_selected =
            clamp_index(self.recovery_drive_selected, self.recovery_drives.len());
        let cand_len = self.filtered_recovery_candidates().len();
        self.recovery_candidate_selected = clamp_index(self.recovery_candidate_selected, cand_len);
        self.recovery_session_selected =
            clamp_index(self.recovery_session_selected, self.recovery_sessions.len());
    }

    pub fn filtered_recovery_trash_items(&self) -> Vec<&TrashItem> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.recovery_trash_items
            .iter()
            .filter(|item| {
                needle.is_empty()
                    || item.name.to_ascii_lowercase().contains(&needle)
                    || item
                        .original_path
                        .as_ref()
                        .is_some_and(|p| p.to_string_lossy().to_ascii_lowercase().contains(&needle))
                    || item
                        .trash_path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect()
    }

    pub fn filtered_recovery_candidates(&self) -> Vec<&RecoveryCandidate> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.recovery_candidates
            .iter()
            .filter(|cand| {
                needle.is_empty()
                    || cand.kind.to_ascii_lowercase().contains(&needle)
                    || cand.extension.to_ascii_lowercase().contains(&needle)
                    || cand
                        .original_name
                        .as_ref()
                        .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
                    || cand
                        .virtual_path
                        .as_ref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Evaluates a [`DestinationCheck`] for Recovery candidate export:
    /// - `SameDrive` is hard-blocked (banner + error toast, no modal).
    /// - `Unknown` opens an explicit confirmation modal warning the user.
    /// - `Separate` opens the standard export confirmation modal.
    pub fn open_recovery_export_confirm(&mut self, check: DestinationCheck) {
        let Some(session_id) = self.recovery_scan_session_id.clone() else {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "recovery.scan.empty"),
            );
            return;
        };
        let candidate_ids: Vec<u64> = if !self.recovery_selected_candidate_ids.is_empty() {
            self.recovery_selected_candidate_ids
                .iter()
                .copied()
                .collect()
        } else {
            let filtered = self.filtered_recovery_candidates();
            filtered
                .get(clamp_index(
                    self.recovery_candidate_selected,
                    filtered.len(),
                ))
                .map(|c| vec![c.id])
                .unwrap_or_default()
        };
        if candidate_ids.is_empty() {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "status.nothing_selected"),
            );
            return;
        }
        let dest_dir = self.recovery_export_dest.clone();
        match check {
            DestinationCheck::SameDrive { reason } => {
                let msg = format!(
                    "{}\n{reason}",
                    tr(self.language, "recovery.warn.same_drive_blocked")
                );
                self.confirm_modal = None;
                self.set_banner(StatusLevel::Error, msg);
            }
            DestinationCheck::Unknown { reason } => {
                let title = tr(self.language, "recovery.warn.unknown_drive_title").to_string();
                let message = format!(
                    "{}\n\n{}\n-> {} ({} item(s))",
                    tr(self.language, "recovery.warn.unknown_drive_confirm"),
                    reason,
                    dest_dir.display(),
                    candidate_ids.len(),
                );
                self.confirm_modal = Some(ConfirmModal {
                    title,
                    message,
                    action: ConfirmAction::RecoveryExport {
                        session_id,
                        candidate_ids,
                        dest_dir,
                        allow_unknown_destination: true,
                    },
                });
            }
            DestinationCheck::Separate => {
                let title = tr(self.language, "recovery.confirm.export_title").to_string();
                let message = match self.language {
                    Language::En => format!(
                        "Export {} recovered file(s) to:\n{}",
                        candidate_ids.len(),
                        dest_dir.display()
                    ),
                    Language::Vi => format!(
                        "Xuất {} tệp đã khôi phục tới:\n{}",
                        candidate_ids.len(),
                        dest_dir.display()
                    ),
                };
                self.confirm_modal = Some(ConfirmModal {
                    title,
                    message,
                    action: ConfirmAction::RecoveryExport {
                        session_id,
                        candidate_ids,
                        dest_dir,
                        allow_unknown_destination: false,
                    },
                });
            }
        }
    }

    /// Triggers destination safety check (or opens export modal if already checked for the same source/dest).
    pub fn request_recovery_export(&mut self) -> Vec<TuiEffect> {
        let Some(source_path) = self.recovery_scan_source_path.clone().or_else(|| {
            let drives = &self.recovery_drives;
            drives
                .get(clamp_index(self.recovery_drive_selected, drives.len()))
                .map(|d| d.device_path.clone())
        }) else {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "recovery.scan.empty"),
            );
            return Vec::new();
        };

        let dest_dir = self.recovery_export_dest.clone();
        if let Some((cached_src, cached_dst, cached_check)) = &self.recovery_dest_check
            && *cached_src == source_path
            && *cached_dst == dest_dir
        {
            let check = cached_check.clone();
            self.open_recovery_export_confirm(check);
            return Vec::new();
        }

        self.recovery_pending_export = true;
        vec![TuiEffect::DispatchCore(
            CoreCommand::CheckRecoveryDestination {
                source_path,
                dest_dir,
            },
        )]
    }

    /// Removes cleaned item IDs from `scan_summary`, `smart_care_report`, and `selected_item_ids`, recomputing totals.
    pub fn prune_cleaned_item_ids(&mut self, cleaned_ids: &[String]) {
        if cleaned_ids.is_empty() {
            return;
        }
        let cleaned: HashSet<&str> = cleaned_ids.iter().map(String::as_str).collect();
        self.selected_item_ids
            .retain(|id| !cleaned.contains(id.as_str()));
        if let Some(summary) = &mut self.scan_summary {
            summary
                .items
                .retain(|item| !cleaned.contains(item.id.as_str()));
            let valid_ids: HashSet<&str> = summary.items.iter().map(|i| i.id.as_str()).collect();
            self.selected_item_ids
                .retain(|id| valid_ids.contains(id.as_str()));
            let (total_bytes, selected_bytes) =
                compute_dedup_scan_totals(&summary.items, &self.selected_item_ids);
            summary.total_bytes = total_bytes;
            summary.selected_bytes = selected_bytes;
        }
        if let Some(report) = &mut self.smart_care_report {
            report
                .safe_clean_items
                .retain(|item| !cleaned.contains(item.id.as_str()));
            let all_safe_ids: HashSet<String> = report
                .safe_clean_items
                .iter()
                .map(|i| i.id.clone())
                .collect();
            let (dedup_safe_bytes, _) =
                compute_dedup_scan_totals(&report.safe_clean_items, &all_safe_ids);
            report.safe_reclaimable_bytes = dedup_safe_bytes;
        }
        self.mark_dirty_and_clamp_selections();
    }

    /// Applies an asynchronous [`CoreEvent`] emitted by [`CoreBackend`].
    pub fn apply_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::PlatformDetected(profile) => {
                self.profile = profile;
            }
            CoreEvent::ScanProgress {
                module_id,
                scanned_files,
                ..
            } => {
                let msg = Some(format!("{module_id} ({scanned_files})"));
                if self.busy_ops.contains(&BusyOp::SmartCareScan) {
                    self.start_busy(BusyOp::SmartCareScan, msg);
                } else if self.busy_ops.contains(&BusyOp::ExternalVolumeScan) {
                    self.start_busy(BusyOp::ExternalVolumeScan, msg);
                } else {
                    self.start_busy(BusyOp::CleanerScan, msg);
                }
            }
            CoreEvent::ScanCompleted(mut summary) => {
                self.finish_busy(BusyOp::CleanerScan);
                let found_count = summary.items.len();
                let duration_ms = summary.duration_ms;

                let is_dev_cat = |cat: CleanerCategory| {
                    matches!(
                        cat,
                        CleanerCategory::DevGlobal
                            | CleanerCategory::DevProject
                            | CleanerCategory::AiAgent
                    )
                };

                let prev_items = self
                    .scan_summary
                    .take()
                    .map(|s| s.items)
                    .unwrap_or_default();

                let mut merged_items = Vec::new();
                let mut kept_ids = HashSet::new();
                match summary.profile {
                    ScanProfile::Dev => {
                        self.dev_scanned = true;
                        for item in prev_items {
                            if !is_dev_cat(item.category) {
                                kept_ids.insert(item.id.clone());
                                merged_items.push(item);
                            }
                        }
                    }
                    ScanProfile::Quick => {
                        self.cleaner_scanned = true;
                        for item in prev_items {
                            if is_dev_cat(item.category) {
                                kept_ids.insert(item.id.clone());
                                merged_items.push(item);
                            }
                        }
                    }
                    ScanProfile::Deep => {
                        self.cleaner_scanned = true;
                        self.dev_scanned = true;
                    }
                }

                // Retain selections only for preserved items from the other scope
                self.selected_item_ids.retain(|id| kept_ids.contains(id));

                let mut default_ids = Vec::new();
                for item in &summary.items {
                    if item.selected_by_default && item.requires_elevation.is_none() {
                        default_ids.push(item.id.clone());
                    }
                }
                merged_items.extend(summary.items);
                for id in default_ids {
                    self.select_item_id(&id);
                }

                let (total_bytes, selected_bytes) =
                    compute_dedup_scan_totals(&merged_items, &self.selected_item_ids);
                summary.items = merged_items;
                summary.total_bytes = total_bytes;
                summary.selected_bytes = selected_bytes;
                self.scan_summary = Some(summary);
                self.mark_dirty_and_clamp_selections();

                let msg = match self.language {
                    Language::En => {
                        format!("Scan complete: {found_count} items found ({duration_ms} ms)")
                    }
                    Language::Vi => {
                        format!("Quét hoàn tất: tìm thấy {found_count} mục ({duration_ms} ms)")
                    }
                };
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::CleanProgress {
                completed, total, ..
            } => {
                let msg = match self.language {
                    Language::En => format!("Clean {completed}/{total}"),
                    Language::Vi => format!("Đang dọn {completed}/{total}"),
                };
                if self.busy_ops.contains(&BusyOp::SmartCareApply) {
                    self.start_busy(BusyOp::SmartCareApply, Some(msg));
                } else if self.busy_ops.contains(&BusyOp::HygieneProfile) {
                    self.start_busy(BusyOp::HygieneProfile, Some(msg));
                } else {
                    self.start_busy(BusyOp::Clean, Some(msg));
                }
            }
            CoreEvent::CleanCompleted(summary) => {
                self.finish_busy(BusyOp::Clean);
                self.finish_busy(BusyOp::Uninstall);
                if let Some(mut modal) = self.elevation_modal.take() {
                    modal.password.zeroize();
                }
                if summary.mode != DeletionMode::DryRun {
                    let mut cleaned_ids = Vec::new();
                    let mut cleaned_paths = HashSet::new();
                    let mut trashed_or_deleted_paths = HashSet::new();
                    for outcome in &summary.outcomes {
                        if outcome.error.is_none()
                            && !matches!(outcome.outcome.as_str(), "Skipped" | "Failed" | "DryRun")
                        {
                            cleaned_ids.push(outcome.item_id.clone());
                            cleaned_paths.insert(outcome.path.clone());
                            if matches!(outcome.outcome.as_str(), "Trashed" | "Deleted") {
                                trashed_or_deleted_paths.insert(outcome.path.clone());
                            }
                        } else if outcome.outcome == "Failed" {
                            let err_msg = outcome
                                .error
                                .clone()
                                .unwrap_or_else(|| "Failed to clean item".to_string());
                            self.push_diagnostic(
                                DiagnosticEntry {
                                    id: 0,
                                    timestamp: Utc::now(),
                                    level: DiagnosticLevel::Error,
                                    source: outcome.item_id.clone(),
                                    message: err_msg,
                                    detail: Some(outcome.path.display().to_string()),
                                },
                                false,
                            );
                        }
                    }
                    self.prune_cleaned_item_ids(&cleaned_ids);
                    if !cleaned_paths.is_empty() {
                        self.app_remnants
                            .retain(|r| !cleaned_paths.contains(&r.path));
                    }
                    if !trashed_or_deleted_paths.is_empty() {
                        self.large_files
                            .retain(|f| !trashed_or_deleted_paths.contains(&f.path));
                        self.selected_large_paths
                            .retain(|p| !trashed_or_deleted_paths.contains(p));
                        if let Some(report) = &mut self.duplicates {
                            for g in &mut report.groups {
                                g.paths.retain(|p| !trashed_or_deleted_paths.contains(p));
                                g.wasted_bytes = g
                                    .file_size
                                    .saturating_mul(g.paths.len().saturating_sub(1) as u64);
                            }
                            report.groups.retain(|g| g.paths.len() >= 2);
                            report.total_wasted_bytes = report
                                .groups
                                .iter()
                                .fold(0u64, |acc, g| acc.saturating_add(g.wasted_bytes));
                            let valid_hashes: HashSet<&str> =
                                report.groups.iter().map(|g| g.hash_hex.as_str()).collect();
                            self.expanded_dupe_groups
                                .retain(|h| valid_hashes.contains(h.as_str()));
                        }
                        if let Some(hyg) = &mut self.hygiene {
                            hyg.empty_dirs
                                .retain(|p| !trashed_or_deleted_paths.contains(p));
                            hyg.broken_symlinks
                                .retain(|p| !trashed_or_deleted_paths.contains(p));
                        }
                        if let Some(report) = &mut self.media_duplicates {
                            for g in &mut report.groups {
                                g.items
                                    .retain(|item| !trashed_or_deleted_paths.contains(&item.path));
                                if !g.items.is_empty()
                                    && !g.items.iter().any(|i| i.is_recommended_keep)
                                {
                                    g.items[0].is_recommended_keep = true;
                                }
                                g.wasted_bytes =
                                    g.items.iter().skip(1).fold(0u64, |acc, item| {
                                        acc.saturating_add(item.size_bytes)
                                    });
                            }
                            report.groups.retain(|g| g.items.len() >= 2);
                            report.total_wasted_bytes = report
                                .groups
                                .iter()
                                .fold(0u64, |acc, g| acc.saturating_add(g.wasted_bytes));
                            let valid_keys: HashSet<&str> =
                                report.groups.iter().map(|g| g.group_key.as_str()).collect();
                            self.collapsed_media_groups
                                .retain(|k| valid_keys.contains(k.as_str()));
                        }
                        if let Some(broken) = &mut self.broken_files {
                            broken
                                .broken_files
                                .retain(|e| !trashed_or_deleted_paths.contains(&e.path));
                            broken
                                .bad_extensions
                                .retain(|e| !trashed_or_deleted_paths.contains(&e.path));
                        }
                        self.selected_dupe_paths
                            .retain(|p| !trashed_or_deleted_paths.contains(p));
                        self.media_selected
                            .retain(|p| !trashed_or_deleted_paths.contains(p));
                        self.selected_hygiene_paths
                            .retain(|p| !trashed_or_deleted_paths.contains(p));
                        self.mark_dirty_and_clamp_selections();
                    }
                }
                let msg = match self.language {
                    Language::En => format!(
                        "Cleaned {} items ({} skipped, {} failed)",
                        summary.succeeded_count, summary.skipped_count, summary.failed_count
                    ),
                    Language::Vi => format!(
                        "Đã dọn {} mục (bỏ qua {}, lỗi {})",
                        summary.succeeded_count, summary.skipped_count, summary.failed_count
                    ),
                };
                if summary.failed_count > 0 {
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "clean", msg);
                } else {
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "clean", msg);
                }
                self.last_clean_summary = Some(summary);
            }
            CoreEvent::ElevationAuthFailed(msg) => {
                self.finish_busy(BusyOp::Clean);
                self.finish_busy(BusyOp::ApplyOptimization);
                if let Some(modal) = &mut self.elevation_modal {
                    modal.submitting = false;
                    modal.password.zeroize();
                    modal.attempts = modal.attempts.saturating_add(1);
                    modal.error_message = Some(msg.clone());
                    modal.entering_password = modal.password_supported;
                }
                self.push_diagnostic(
                    DiagnosticEntry {
                        id: 0,
                        timestamp: Utc::now(),
                        level: DiagnosticLevel::Warn,
                        source: "elevation".to_string(),
                        message: msg.clone(),
                        detail: None,
                    },
                    true,
                );
                self.set_banner_only(StatusLevel::Warning, msg);
            }
            CoreEvent::ResourceTick(snap) => {
                push_bounded(
                    &mut self.cpu_history,
                    snap.cpu_total_percent.round() as u64,
                    48,
                );
                push_bounded(
                    &mut self.net_rx_history,
                    (snap.net_rx_bytes_per_sec / 1024.0).round() as u64,
                    48,
                );
                push_bounded(
                    &mut self.net_tx_history,
                    (snap.net_tx_bytes_per_sec / 1024.0).round() as u64,
                    48,
                );
                self.resources = Some(snap);
                if self.active_tab == TabId::Monitor {
                    let monitor_len = self.filtered_top_processes().len();
                    self.monitor_selected = clamp_index(self.monitor_selected, monitor_len);
                } else {
                    self.selection_dirty = true;
                }
            }
            CoreEvent::AgentTick(snap) => {
                self.finish_busy(BusyOp::AgentsScan);
                sync_agent_tree_open_state(
                    &mut self.agent_tree_state,
                    &mut self.seen_agent_paths,
                    &snap.roots,
                );
                self.agents = Some(snap);
                if self.active_tab == TabId::Agents {
                    let agents_len = self.flattened_agents().len();
                    self.agent_selected = clamp_index(self.agent_selected, agents_len);
                } else {
                    self.selection_dirty = true;
                }
            }
            CoreEvent::AgentsReaped(report) => {
                self.finish_busy(BusyOp::Reap);
                for (pid, err) in &report.failed {
                    self.push_diagnostic(
                        DiagnosticEntry {
                            id: 0,
                            timestamp: Utc::now(),
                            level: DiagnosticLevel::Error,
                            source: format!("agent:{pid}"),
                            message: err.clone(),
                            detail: None,
                        },
                        false,
                    );
                }
                let reaped_str = format_pids_label(&report.reaped_pids);
                let skipped_str = format_pids_label(&report.skipped_protected_pids);
                if !report.failed.is_empty() {
                    let msg = match self.language {
                        Language::En => format!(
                            "Reaped PIDs: {reaped_str} ({} failed, protected skipped: {skipped_str})",
                            report.failed.len(),
                        ),
                        Language::Vi => format!(
                            "Đã xử lý PID: {reaped_str} ({} lỗi, giữ an toàn: {skipped_str})",
                            report.failed.len(),
                        ),
                    };
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "agents", msg);
                } else {
                    let msg = match self.language {
                        Language::En => {
                            format!("Reaped PIDs: {reaped_str} (protected skipped: {skipped_str})")
                        }
                        Language::Vi => {
                            format!("Đã xử lý PID: {reaped_str} (giữ an toàn: {skipped_str})")
                        }
                    };
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "agents", msg);
                }
                self.last_reap_report = Some(report);
            }
            CoreEvent::DiskTreeReady(tree) => {
                self.finish_busy(BusyOp::DiskTree);
                self.disk_breadcrumb.clear();
                self.disk_selected = 0;
                self.disk_tree = Some(tree);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::HiddenSpaceInsightsReady(insights) => {
                self.hidden_space_insights = insights;
            }
            CoreEvent::LargeOldReady(entries) => {
                self.finish_busy(BusyOp::DiskLargeOld);
                let valid_paths: HashSet<&PathBuf> = entries.iter().map(|e| &e.path).collect();
                self.selected_large_paths
                    .retain(|p| valid_paths.contains(p));
                self.large_files = entries;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::DuplicatesReady {
                duplicates,
                hygiene,
            } => {
                self.finish_busy(BusyOp::DiskDuplicates);
                let valid_dupe_hashes: HashSet<&str> = duplicates
                    .groups
                    .iter()
                    .map(|g| g.hash_hex.as_str())
                    .collect();
                let valid_dupe_paths: HashSet<&PathBuf> = duplicates
                    .groups
                    .iter()
                    .flat_map(|g| g.paths.iter())
                    .collect();
                let valid_hyg_paths: HashSet<&PathBuf> = hygiene
                    .empty_dirs
                    .iter()
                    .chain(hygiene.broken_symlinks.iter())
                    .collect();
                self.expanded_dupe_groups
                    .retain(|h| valid_dupe_hashes.contains(h.as_str()));
                self.selected_dupe_paths
                    .retain(|p| valid_dupe_paths.contains(p));
                self.selected_hygiene_paths
                    .retain(|p| valid_hyg_paths.contains(p));
                self.duplicates = Some(duplicates);
                self.hygiene = Some(hygiene);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::JunkSnapshotSaved { count } => {
                self.finish_busy(BusyOp::Snapshot);
                let msg = match self.language {
                    Language::En => format!("Captured {count} directory snapshots."),
                    Language::Vi => format!("Đã chụp mốc {count} thư mục."),
                };
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::JunkReportReady(report) => {
                self.finish_busy(BusyOp::JunkReport);
                self.junk_report = Some(report);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::RadarTimerUpdated(status) => {
                self.finish_busy(BusyOp::RadarTimer);
                self.set_banner(StatusLevel::Info, status.detail.clone());
                self.radar_timer = Some(status);
            }
            CoreEvent::AuditLogsReady(logs) => {
                self.finish_busy(BusyOp::AuditLogs);
                self.audit_logs = logs;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::DiagnosticLogsReady(entries) => {
                self.finish_busy(BusyOp::DiagnosticLogs);
                self.logs_loaded = true;
                self.merge_historical_diagnostics(entries);
            }
            CoreEvent::StartupListReady(entries) => {
                self.finish_busy(BusyOp::ToolsStartup);
                self.startup_entries = entries;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::StartupUpdated { id, enabled } => {
                if let Some(entry) = self.startup_entries.iter_mut().find(|e| e.id == id) {
                    entry.enabled = enabled;
                }
                let msg = match self.language {
                    Language::En => format!("Startup entry {id} -> enabled={enabled}"),
                    Language::Vi => format!(
                        "Mục khởi động {id} -> {}",
                        if enabled { "Đã bật" } else { "Đã tắt" }
                    ),
                };
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::UninstallerReady { apps, remnants } => {
                self.finish_busy(BusyOp::ToolsApps);
                self.installed_apps = apps;
                self.app_remnants = remnants;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::UninstallConfigRefsReady {
                app_identifier,
                refs,
                official_warning,
            } => {
                self.last_uninstall_refs = Some((
                    app_identifier.clone(),
                    refs.clone(),
                    official_warning.clone(),
                ));
                if let Some(warn) = official_warning {
                    self.push_diagnostic(
                        DiagnosticEntry {
                            id: 0,
                            timestamp: Utc::now(),
                            level: DiagnosticLevel::Warn,
                            source: app_identifier,
                            message: warn.clone(),
                            detail: None,
                        },
                        false,
                    );
                    self.push_toast(StatusLevel::Warning, "uninstaller", warn.clone());
                    self.set_banner_only(StatusLevel::Warning, warn);
                } else if !refs.is_empty() {
                    let preview: Vec<String> = refs
                        .iter()
                        .take(2)
                        .map(|r| format!("{}:{}", r.file.display(), r.line))
                        .collect();
                    let extra = if refs.len() > 2 {
                        format!(" (+{})", refs.len() - 2)
                    } else {
                        String::new()
                    };
                    let msg = match self.language {
                        Language::En => format!(
                            "{} leftover shell/AI config reference(s) found for {}: {}{extra}",
                            refs.len(),
                            app_identifier,
                            preview.join(", ")
                        ),
                        Language::Vi => format!(
                            "Tìm thấy {} liên kết cấu hình shell/AI còn sót cho {}: {}{extra}",
                            refs.len(),
                            app_identifier,
                            preview.join(", ")
                        ),
                    };
                    self.push_toast(StatusLevel::Info, "uninstaller", msg);
                }
            }
            CoreEvent::OptimizationsReady(report) => {
                self.finish_busy(BusyOp::Optimizations);
                self.optimizations = Some(report);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::OptimizationApplied(res) => {
                self.finish_busy(BusyOp::ApplyOptimization);
                if let Some(mut modal) = self.elevation_modal.take() {
                    modal.password.zeroize();
                }
                match res.outcome {
                    OptimizationOutcome::Applied | OptimizationOutcome::Unchanged => {
                        let msg = format!("{}: {}", res.title, res.detail);
                        self.set_banner_only(StatusLevel::Success, msg.clone());
                        self.push_toast(StatusLevel::Success, "optimize", msg);
                    }
                    OptimizationOutcome::DryRun
                    | OptimizationOutcome::Skipped
                    | OptimizationOutcome::Attention => {
                        let msg = format!("{}: {}", res.title, res.detail);
                        self.set_banner_only(StatusLevel::Info, msg.clone());
                        self.push_toast(StatusLevel::Info, "optimize", msg);
                    }
                    OptimizationOutcome::Unavailable | OptimizationOutcome::Failed => {
                        let msg = format!("{}: {}", res.title, res.detail);
                        self.push_diagnostic(
                            DiagnosticEntry {
                                id: 0,
                                timestamp: Utc::now(),
                                level: DiagnosticLevel::Error,
                                source: res.id.clone(),
                                message: res.detail.clone(),
                                detail: Some(res.title.clone()),
                            },
                            false,
                        );
                        self.set_banner_only(StatusLevel::Error, msg.clone());
                        self.push_toast(StatusLevel::Error, "optimize", msg);
                    }
                }
            }
            CoreEvent::SmartCareReady(report) => {
                self.finish_busy(BusyOp::SmartCareScan);
                let safe_count = report.safe_clean_items.len();
                let safe_bytes = format_bytes(report.safe_reclaimable_bytes);
                let skipped = report.skipped_non_safe_count;
                let msg = match self.language {
                    Language::En => format!(
                        "Smart Care ready: {safe_count} Safe items ({safe_bytes}), {skipped} kept untouched"
                    ),
                    Language::Vi => format!(
                        "Smart Care sẵn sàng: {safe_count} mục an toàn ({safe_bytes}), giữ nguyên {skipped} mục"
                    ),
                };
                self.set_banner_only(StatusLevel::Info, msg.clone());
                self.push_toast(StatusLevel::Info, "smart_care", msg);
                self.smart_care_report = Some(report);
            }
            CoreEvent::SmartCareApplied(res) => {
                self.finish_busy(BusyOp::SmartCareApply);
                let pre_score = self
                    .smart_care_report
                    .as_ref()
                    .and_then(|r| r.pre_health.as_ref())
                    .map(|h| format!("{}/100", h.score))
                    .or_else(|| {
                        self.system_health_score()
                            .map(|h| format!("{}/100", h.score))
                    })
                    .unwrap_or_else(|| "—".to_string());
                let post_score = res
                    .post_health
                    .as_ref()
                    .map(|h| format!("{}/100", h.score))
                    .unwrap_or_else(|| pre_score.clone());

                if !res.dry_run {
                    let mut cleaned_ids = HashSet::new();
                    for outcome in &res.clean_summary.outcomes {
                        if outcome.error.is_none()
                            && !matches!(outcome.outcome.as_str(), "Skipped" | "Failed" | "DryRun")
                        {
                            cleaned_ids.insert(outcome.item_id.clone());
                        } else if outcome.outcome == "Failed" {
                            let err_msg = outcome
                                .error
                                .clone()
                                .unwrap_or_else(|| "Failed to clean item".to_string());
                            self.push_diagnostic(
                                DiagnosticEntry {
                                    id: 0,
                                    timestamp: Utc::now(),
                                    level: DiagnosticLevel::Error,
                                    source: outcome.item_id.clone(),
                                    message: err_msg,
                                    detail: Some(outcome.path.display().to_string()),
                                },
                                false,
                            );
                        }
                    }

                    if !cleaned_ids.is_empty() {
                        let id_vec: Vec<String> = cleaned_ids.into_iter().collect();
                        self.prune_cleaned_item_ids(&id_vec);
                    } else if res.clean_summary.outcomes.is_empty()
                        && res.clean_summary.failed_count == 0
                        && let Some(report) = &mut self.smart_care_report
                    {
                        report.safe_clean_items.clear();
                        report.safe_reclaimable_bytes = 0;
                    }
                }

                let freed_str = format_bytes(res.clean_summary.freed_bytes);
                let cleaned = res.clean_summary.succeeded_count;
                let failed = res.clean_summary.failed_count;
                let msg = match self.language {
                    Language::En => {
                        if failed > 0 {
                            format!(
                                "Smart Care cleaned {cleaned} items ({freed_str}, {failed} failed) | Health {pre_score} -> {post_score}"
                            )
                        } else {
                            format!(
                                "Smart Care cleaned {cleaned} items ({freed_str}) | Health {pre_score} -> {post_score}"
                            )
                        }
                    }
                    Language::Vi => {
                        if failed > 0 {
                            format!(
                                "Smart Care đã dọn {cleaned} mục ({freed_str}, {failed} lỗi) | Sức khỏe {pre_score} -> {post_score}"
                            )
                        } else {
                            format!(
                                "Smart Care đã dọn {cleaned} mục ({freed_str}) | Sức khỏe {pre_score} -> {post_score}"
                            )
                        }
                    }
                };
                if failed > 0 {
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "smart_care", msg);
                } else {
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "smart_care", msg);
                }
                self.last_smart_care_result = Some(res);
            }
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } => {
                self.finish_busy(BusyOp::HygieneProfile);
                let dry_run = summary.mode == DeletionMode::DryRun;
                if !dry_run {
                    let mut cleaned_ids = Vec::new();
                    for outcome in &summary.outcomes {
                        if outcome.error.is_none()
                            && !matches!(outcome.outcome.as_str(), "Skipped" | "Failed" | "DryRun")
                        {
                            cleaned_ids.push(outcome.item_id.clone());
                        } else if outcome.outcome == "Failed" {
                            let err_msg = outcome
                                .error
                                .clone()
                                .unwrap_or_else(|| "Failed to clean item".to_string());
                            self.push_diagnostic(
                                DiagnosticEntry {
                                    id: 0,
                                    timestamp: Utc::now(),
                                    level: DiagnosticLevel::Error,
                                    source: outcome.item_id.clone(),
                                    message: err_msg,
                                    detail: Some(outcome.path.display().to_string()),
                                },
                                false,
                            );
                        }
                    }
                    self.prune_cleaned_item_ids(&cleaned_ids);
                }

                let cleaned = summary.succeeded_count;
                let freed_str = format_bytes(summary.freed_bytes);
                let failed = summary.failed_count;
                let msg = match self.language {
                    Language::En => {
                        if failed > 0 {
                            format!(
                                "Hygiene '{profile_name}' finished: {cleaned} items ({freed_str}, {failed} failed)"
                            )
                        } else if dry_run {
                            format!(
                                "Hygiene '{profile_name}' dry-run: {cleaned} items ({freed_str})"
                            )
                        } else {
                            format!(
                                "Hygiene '{profile_name}' completed: {cleaned} items ({freed_str} freed)"
                            )
                        }
                    }
                    Language::Vi => {
                        if failed > 0 {
                            format!(
                                "Hồ sơ '{profile_name}' hoàn tất: {cleaned} mục ({freed_str}, {failed} lỗi)"
                            )
                        } else if dry_run {
                            format!("Hồ sơ '{profile_name}' chạy thử: {cleaned} mục ({freed_str})")
                        } else {
                            format!(
                                "Hồ sơ '{profile_name}' hoàn tất: {cleaned} mục (giải phóng {freed_str})"
                            )
                        }
                    }
                };
                if failed > 0 {
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "hygiene", msg);
                } else {
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "hygiene", msg);
                }
            }
            CoreEvent::OrphanedAppDataReady(entries) => {
                self.finish_busy(BusyOp::ToolsOrphans);
                self.orphaned_app_data = entries;
            }
            CoreEvent::OutdatedPackagesReady(report) => {
                self.finish_busy(BusyOp::ToolsOutdated);
                self.outdated_report = Some(report);
            }
            CoreEvent::HardwareHealthReady(snapshot) => {
                self.hardware_health = Some(snapshot);
            }
            CoreEvent::ProcessNetworkReady(summaries) => {
                self.process_network = summaries;
            }
            CoreEvent::MediaDuplicatesReady(report) => {
                self.finish_busy(BusyOp::DiskMediaDuplicates);
                let valid_keys: HashSet<&str> =
                    report.groups.iter().map(|g| g.group_key.as_str()).collect();
                let valid_selectable_paths: HashSet<&PathBuf> = report
                    .groups
                    .iter()
                    .flat_map(|g| g.items.iter())
                    .filter(|item| !item.is_recommended_keep)
                    .map(|item| &item.path)
                    .collect();
                self.collapsed_media_groups
                    .retain(|k| valid_keys.contains(k.as_str()));
                self.media_selected
                    .retain(|p| valid_selectable_paths.contains(p));
                self.media_duplicates = Some(report);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::BrokenFilesReady(report) => {
                self.finish_busy(BusyOp::DiskBrokenFiles);
                self.broken_files = Some(report);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::SentinelEventsReady(events) => {
                self.finish_busy(BusyOp::SentinelEvents);
                self.sentinel_events = events;
            }
            CoreEvent::SentinelStatusReady(status) => {
                self.finish_busy(BusyOp::SentinelStatus);
                self.finish_busy(BusyOp::SentinelService);
                let was_toggle = std::mem::take(&mut self.sentinel_toggle_pending);
                if was_toggle {
                    let state_lbl = if status.service_installed {
                        tr(self.language, "tools.sentinel_installed")
                    } else {
                        tr(self.language, "tools.sentinel_off")
                    };
                    let msg = format!(
                        "{}: {} — {}",
                        tr(self.language, "tools.sentinel_title"),
                        state_lbl,
                        tr(self.language, "tools.sentinel_readonly"),
                    );
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "sentinel", msg);
                }
                self.sentinel_status = Some(status);
            }
            CoreEvent::ConfigUpdated(cfg) => {
                self.theme_kind = cfg.theme;
                self.language = cfg.lang;
                self.icon_set = cfg.icon_set;
                self.config = cfg;
                self.config_dirty = false;
                self.set_banner(
                    StatusLevel::Success,
                    tr(self.language, "status.config_saved"),
                );
            }
            CoreEvent::AutoStartStatusReady(status) => {
                self.finish_busy(BusyOp::AutoStartStatus);
                self.finish_busy(BusyOp::AutoStartSet);
                self.config.start_with_system = status.enabled;
                let was_toggle = std::mem::take(&mut self.auto_start_toggle_pending);
                if was_toggle {
                    let state_lbl = if status.enabled {
                        tr(self.language, "tools.autostart_enabled")
                    } else {
                        tr(self.language, "tools.autostart_disabled")
                    };
                    let backend_lbl = format_autostart_backend_label(status.backend);
                    let mode_lbl = format_autostart_mode_label(status.mode, self.language);
                    let msg = format!(
                        "{}: {} ({} · {})",
                        tr(self.language, "tools.start_with_system"),
                        state_lbl,
                        backend_lbl,
                        mode_lbl,
                    );
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "autostart", msg);
                }
                self.auto_start_status = Some(status);
            }
            CoreEvent::UpdateCheckReady(result) => {
                self.finish_busy(BusyOp::UpdateCheck);
                let manual_recheck = std::mem::take(&mut self.update_manual_recheck);
                self.update_cooldown_notice = manual_recheck && result.from_cache;
                if result.update_available && !self.update_notified {
                    self.update_notified = true;
                    let ver = result.latest_version.trim_start_matches(['v', 'V']);
                    let msg = format!(
                        "{}: v{ver} ({})",
                        tr(self.language, "update.banner_available"),
                        tr(self.language, "update.open_tab_hint"),
                    );
                    self.push_toast(StatusLevel::Info, "update", msg);
                }
                if self.update_cooldown_notice {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "update.cooldown_notice"),
                    );
                }
                self.update_check = Some(result);
            }
            CoreEvent::UpdateApplied(res) => {
                self.finish_busy(BusyOp::UpdateApply);
                let msg = format!(
                    "{} (v{} → v{})",
                    tr(self.language, "update.applied_restart"),
                    res.previous_version.trim_start_matches(['v', 'V']),
                    res.new_version.trim_start_matches(['v', 'V']),
                );
                self.set_banner(StatusLevel::Success, msg);
                if let Some(check) = &mut self.update_check {
                    check.current_version = res.new_version.clone();
                    check.update_available = false;
                }
                self.last_update_apply = Some(res);
            }
            CoreEvent::SentinelEventAcknowledged { .. }
            | CoreEvent::HygieneTimerUpdated { .. }
            | CoreEvent::ExternalVolumeScanned { .. }
            | CoreEvent::TouchIdStatusReady(_)
            | CoreEvent::TouchIdUpdated { .. }
            | CoreEvent::SlimCandidatesReady(_)
            | CoreEvent::SlimApplied(_) => {}
            CoreEvent::TrashUndoReady { sessions, items } => {
                self.finish_busy(BusyOp::RecoveryTrash);
                let valid_ids: HashSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
                self.recovery_selected_trash_ids
                    .retain(|id| valid_ids.contains(id.as_str()));
                self.recovery_undo_sessions = sessions;
                self.recovery_trash_items = items;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::SnapshotsReady(snapshots) => {
                self.finish_busy(BusyOp::RecoverySnapshots);
                self.recovery_snapshots = snapshots;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::SnapshotEntriesReady {
                snapshot_id,
                rel_path,
                entries,
            } => {
                self.finish_busy(BusyOp::RecoverySnapshotBrowse);
                self.recovery_snapshot_browsing = Some(snapshot_id);
                self.recovery_snapshot_rel_path = rel_path;
                self.recovery_snapshot_entries = entries;
                self.recovery_snapshot_entry_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::RecoveryDrivesReady(drives) => {
                self.finish_busy(BusyOp::RecoveryDrives);
                self.recovery_drives = drives;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::DriveInspectionReady(inspection) => {
                self.finish_busy(BusyOp::RecoverySourceInspect);
                self.recovery_inspection = Some(inspection);
            }
            CoreEvent::RecoverySourceHexReady {
                source_path,
                offset,
                bytes,
            } => {
                self.recovery_source_hex = Some((source_path, offset, bytes));
            }
            CoreEvent::RecoveryDestinationChecked {
                source_path,
                dest_dir,
                check,
            } => {
                self.recovery_dest_check = Some((source_path, dest_dir, check.clone()));
                if std::mem::take(&mut self.recovery_pending_export) {
                    self.open_recovery_export_confirm(check);
                }
            }
            CoreEvent::RecoveryScanProgress {
                session_id,
                progress,
            } => {
                self.recovery_scan_session_id = Some(session_id);
                let label = format!(
                    "{} ({} / {})",
                    tr(self.language, "recovery.status.scanning"),
                    progress.candidates_found,
                    progress.phase
                );
                self.start_busy(BusyOp::RecoveryScan, Some(label));
                self.recovery_scan_progress = Some(progress);
            }
            CoreEvent::RecoveryCandidateFound {
                session_id,
                candidate,
            } => {
                self.recovery_scan_session_id = Some(session_id);
                self.upsert_recovery_candidate(candidate);
            }
            CoreEvent::RecoveryScanCompleted {
                session_id,
                mut summary,
                virtual_tree,
            } => {
                self.finish_busy(BusyOp::RecoveryScan);
                self.recovery_scan_session_id = Some(session_id);
                self.recovery_scan_source_path = Some(summary.source_path.clone());
                if !summary.candidates.is_empty() {
                    self.set_recovery_candidates(std::mem::take(&mut summary.candidates));
                }
                self.recovery_virtual_tree = virtual_tree;
                self.recovery_scan_summary = Some(summary);
                self.recovery_scan_progress = None;
                self.recovery_selected_candidate_ids.clear();
                self.mark_dirty_and_clamp_selections();
                let count = self.recovery_candidates.len();
                let msg = match self.language {
                    Language::En => format!("Recovery scan finished: {count} candidate(s) found."),
                    Language::Vi => format!("Quét khôi phục hoàn tất: tìm thấy {count} mục."),
                };
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::DiskImageProgress(progress) => {
                self.start_busy(
                    BusyOp::RecoveryImage,
                    Some(tr(self.language, "recovery.status.imaging").to_string()),
                );
                self.recovery_image_progress = Some(progress);
            }
            CoreEvent::DiskImageCompleted(summary) => {
                self.finish_busy(BusyOp::RecoveryImage);
                let bad = summary.bad_ranges.len();
                self.recovery_image_progress = None;
                self.recovery_image_summary = Some(summary);
                let msg = match self.language {
                    Language::En => format!("Disk image complete ({bad} bad sector range(s))."),
                    Language::Vi => format!("Tạo ảnh đĩa hoàn tất ({bad} vùng sector lỗi)."),
                };
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::RecoveryPreviewReady {
                session_id: _,
                candidate_id: _,
                preview,
            } => {
                self.recovery_preview = Some(preview);
            }
            CoreEvent::RecoveryExportCompleted(summary) => {
                self.finish_busy(BusyOp::RecoveryExport);
                let succeeded = summary.succeeded;
                let failed = summary.failed;
                let dry = summary.dry_run;
                self.recovery_last_export = Some(summary);
                let msg = match self.language {
                    Language::En => format!(
                        "{} {succeeded} item(s) ({failed} failed).",
                        if dry { "Dry-run verified" } else { "Recovered" }
                    ),
                    Language::Vi => format!(
                        "{} {succeeded} mục ({failed} lỗi).",
                        if dry {
                            "Chạy thử hợp lệ"
                        } else {
                            "Đã khôi phục"
                        }
                    ),
                };
                let level = if failed > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                self.set_banner(level, msg);
            }
            CoreEvent::RecoverySessionsReady(sessions) => {
                self.finish_busy(BusyOp::RecoverySessions);
                self.recovery_sessions = sessions;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::RecoverySessionLoaded {
                session,
                candidates,
                virtual_tree,
            } => {
                self.finish_busy(BusyOp::RecoverySessionLoad);
                self.recovery_scan_session_id = Some(session.id.clone());
                self.recovery_scan_source_path = Some(PathBuf::from(&session.source_path));
                self.set_recovery_candidates(candidates);
                self.recovery_virtual_tree = virtual_tree;
                self.recovery_selected_candidate_ids.clear();
                self.recovery_candidate_selected = 0;
                self.recovery_preview = None;
                self.recovery_subview = RecoverySubView::DeepScan;
                self.mark_dirty_and_clamp_selections();
                let msg = match self.language {
                    Language::En => format!(
                        "Loaded session {} ({} candidate(s)).",
                        session.id,
                        self.recovery_candidates.len()
                    ),
                    Language::Vi => format!(
                        "Đã nạp phiên {} ({} mục).",
                        session.id,
                        self.recovery_candidates.len()
                    ),
                };
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::RecoverySessionDeleted {
                session_id,
                deleted,
            } => {
                self.finish_busy(BusyOp::RecoverySessionDelete);
                if deleted {
                    self.recovery_sessions.retain(|s| s.id != session_id);
                    self.mark_dirty_and_clamp_selections();
                }
            }
            CoreEvent::Error(msg) => {
                self.clear_busy();
                self.sentinel_toggle_pending = false;
                self.auto_start_toggle_pending = false;
                self.recovery_pending_export = false;
                self.recovery_scan_progress = None;
                self.recovery_image_progress = None;
                self.handle_elevation_submit_error(&msg);
                self.record_core_error(msg);
            }
        }
    }

    /// Processes a semantic [`Action`] and returns side-effects to execute.
    pub fn apply_action(&mut self, action: Action) -> Vec<TuiEffect> {
        let mut effects = Vec::new();
        match action {
            Action::Noop => {}
            Action::Quit => effects.push(TuiEffect::Quit),
            Action::ToggleHelp => {
                self.show_help = !self.show_help;
                self.help_scroll = 0;
                self.help_max_scroll = None;
            }
            Action::OpenCommandPalette => {
                self.command_palette = Some(CommandPaletteState::for_language(self.language));
            }
            Action::OpenSearch => {
                self.search_active = true;
            }
            Action::NextTab => {
                self.active_tab = self.active_tab.next();
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.clamp_selections();
                effects.extend(self.effects_for_tab_entry());
            }
            Action::PrevTab => {
                self.active_tab = self.active_tab.prev();
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.clamp_selections();
                effects.extend(self.effects_for_tab_entry());
            }
            Action::SelectTab(tab) => {
                self.active_tab = tab;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.clamp_selections();
                effects.extend(self.effects_for_tab_entry());
            }
            Action::CycleTheme => {
                self.theme_kind = next_theme(self.theme_kind);
                self.config.theme = self.theme_kind;
                self.config_dirty = true;
                let msg = match self.language {
                    Language::En => format!("Theme: {}", theme_name(self.theme_kind)),
                    Language::Vi => format!("Giao diện: {}", theme_name(self.theme_kind)),
                };
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleLanguage => {
                self.language = next_language(self.language);
                self.config.lang = self.language;
                self.config_dirty = true;
                let msg = match self.language {
                    Language::En => format!("Language: {}", language_name(self.language)),
                    Language::Vi => format!("Ngôn ngữ: {}", language_name(self.language)),
                };
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleIconSet => {
                self.icon_set = next_icon_set(self.icon_set);
                self.config.icon_set = self.icon_set;
                self.config_dirty = true;
                let msg = match self.language {
                    Language::En => format!("Icons: {}", icon_set_name(self.icon_set)),
                    Language::Vi => format!("Biểu tượng: {}", icon_set_name(self.icon_set)),
                };
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::ToggleFocusPane => {
                if !self.active_view_has_inspector() {
                    self.focus_pane = FocusPane::Master;
                    self.inspector_scroll = 0;
                    self.inspector_max_scroll = None;
                    return effects;
                }
                self.focus_pane = match self.focus_pane {
                    FocusPane::Master => FocusPane::Inspector,
                    FocusPane::Inspector => FocusPane::Master,
                };
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                if self.focus_pane == FocusPane::Inspector
                    && self.active_tab == TabId::Disk
                    && self.disk_subview == DiskSubView::Duplicates
                    && self.broken_files.is_none()
                {
                    self.start_busy(BusyOp::DiskBrokenFiles, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                        root: self.paths.home.clone(),
                        check_bad_extensions: true,
                    }));
                }
            }
            Action::SortProcesses => {
                self.process_sort = match self.process_sort {
                    ProcessSort::Cpu => ProcessSort::Memory,
                    ProcessSort::Memory => ProcessSort::Pid,
                    ProcessSort::Pid => ProcessSort::Cpu,
                };
                self.monitor_selected = 0;
            }
            Action::SaveConfig => {
                self.config.theme = self.theme_kind;
                self.config.lang = self.language;
                self.config.icon_set = self.icon_set;
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(
                    self.config.clone(),
                )));
            }
            Action::Cancel => {
                if self.show_help {
                    self.show_help = false;
                } else if self.command_palette.is_some() {
                    self.command_palette = None;
                } else if self.elevation_modal.is_some() {
                    if self.elevation_modal.as_ref().is_some_and(|m| !m.submitting)
                        && let Some(mut modal) = self.elevation_modal.take()
                    {
                        modal.password.zeroize();
                    }
                } else if self.confirm_modal.is_some() {
                    self.confirm_modal = None;
                } else if self.search_active {
                    self.search_active = false;
                    self.search_input.reset();
                    self.mark_dirty_and_clamp_selections();
                } else if !self.search_input.value().is_empty() {
                    self.search_input.reset();
                    self.mark_dirty_and_clamp_selections();
                } else if self.focus_pane == FocusPane::Inspector {
                    self.focus_pane = FocusPane::Master;
                    self.inspector_scroll = 0;
                    self.inspector_max_scroll = None;
                }
            }
            Action::InputEvent(key) => {
                self.handle_text_input(key);
            }
            Action::Confirm => {
                if self.search_active {
                    self.search_active = false;
                } else if let Some(palette) = self.command_palette.take() {
                    let needle = palette.input.value().trim().to_ascii_lowercase();
                    let matches: Vec<_> = palette
                        .commands
                        .into_iter()
                        .filter(|c| {
                            needle.is_empty()
                                || c.label.to_ascii_lowercase().contains(&needle)
                                || c.id.to_ascii_lowercase().contains(&needle)
                        })
                        .collect();
                    if let Some(cmd) =
                        matches.get(palette.selected.min(matches.len().saturating_sub(1)))
                    {
                        effects.extend(self.apply_action(cmd.action.clone()));
                    }
                } else if let Some(modal) = self.confirm_modal.take() {
                    match modal.action {
                        ConfirmAction::CleanSelected => {
                            let items = self.selected_items_for_active_clean_tab();
                            if !items.is_empty() {
                                let needs_elevation = self.profile.privilege
                                    == PrivilegeLevel::User
                                    && items.iter().any(|i| i.requires_elevation.is_some());
                                if needs_elevation {
                                    let password_supported =
                                        self.can_password_elevate_items(&items);
                                    self.elevation_modal = Some(ElevationModal::for_batch(
                                        items,
                                        DeletionMode::Trash,
                                        password_supported,
                                    ));
                                } else {
                                    let label = tr(self.language, "status.cleaning").to_string();
                                    self.start_busy(BusyOp::Clean, Some(label));
                                    effects.push(TuiEffect::DispatchCore(
                                        CoreCommand::CleanItems {
                                            items,
                                            mode: DeletionMode::Trash,
                                            allow_active: false,
                                        },
                                    ));
                                }
                            }
                        }
                        ConfirmAction::CleanLargeFiles => {
                            let items = self.selected_large_file_clean_items();
                            if !items.is_empty() {
                                let label = tr(self.language, "status.cleaning").to_string();
                                self.start_busy(BusyOp::Clean, Some(label));
                                effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                    items,
                                    mode: DeletionMode::Trash,
                                    allow_active: false,
                                }));
                            }
                        }
                        ConfirmAction::CleanDuplicatesAndHygiene => {
                            let items = self.selected_dupes_and_hygiene_clean_items();
                            if !items.is_empty() {
                                let label = tr(self.language, "status.cleaning").to_string();
                                self.start_busy(BusyOp::Clean, Some(label));
                                effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                    items,
                                    mode: DeletionMode::Trash,
                                    allow_active: false,
                                }));
                            }
                        }
                        ConfirmAction::ReapAgent(reap_action) => {
                            let label = tr(self.language, "status.reaping").to_string();
                            self.start_busy(BusyOp::Reap, Some(label));
                            self.start_busy(BusyOp::AgentsScan, None);
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ReapAgents {
                                action: reap_action,
                                dry_run: false,
                            }));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAgents));
                        }
                        ConfirmAction::UninstallApp {
                            identifier,
                            remnants_only,
                        } => {
                            let label = tr(self.language, "status.uninstalling").to_string();
                            self.start_busy(BusyOp::Uninstall, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::UninstallApp {
                                app_identifier: identifier,
                                remnants_only,
                                mode: DeletionMode::Trash,
                                keep_data: false,
                            }));
                        }
                        ConfirmAction::ApplyOptimization(rec) => {
                            let rec = *rec;
                            if let OptimizationAction::Command {
                                requires_elevation, ..
                            } = &rec.action
                            {
                                if let Some(plan) = requires_elevation.clone()
                                    && self.profile.privilege == PrivilegeLevel::User
                                {
                                    let password_supported =
                                        self.profile.supports_password_elevation()
                                            && plan.sudo_stdin_command().is_some();
                                    self.elevation_modal = Some(ElevationModal::for_optimization(
                                        rec,
                                        plan,
                                        password_supported,
                                    ));
                                } else {
                                    let label = tr(self.language, "status.optimizing").to_string();
                                    self.start_busy(BusyOp::ApplyOptimization, Some(label));
                                    effects.push(TuiEffect::DispatchCore(
                                        CoreCommand::ApplyOptimization {
                                            recommendation: rec,
                                            dry_run: false,
                                            credential: ElevationCredential::NativePrompt,
                                        },
                                    ));
                                }
                            }
                        }
                        ConfirmAction::ApplySmartCareSafe => {
                            if let Some(items) = self
                                .smart_care_report
                                .as_ref()
                                .map(|r| r.safe_clean_items.clone())
                                .filter(|items| !items.is_empty())
                            {
                                let label = tr(self.language, "status.cleaning").to_string();
                                self.start_busy(BusyOp::SmartCareApply, Some(label));
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::ApplySmartCareSafe {
                                        items,
                                        dry_run: false,
                                    },
                                ));
                            }
                        }
                        ConfirmAction::ApplyUpdate => {
                            let label = tr(self.language, "update.applying").to_string();
                            self.start_busy(BusyOp::UpdateApply, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ApplyUpdate {
                                repo: DEFAULT_UPDATE_REPO.to_string(),
                                target_package: UpdatePackage::Cli,
                            }));
                        }
                        ConfirmAction::RecoveryUndoSession {
                            session_id: _,
                            item_ids,
                        } => {
                            let label = tr(self.language, "recovery.status.restored").to_string();
                            self.start_busy(BusyOp::RecoveryExport, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::RestoreTrashItems {
                                item_ids,
                                dest_dir: None,
                                conflict_policy: ConflictPolicy::Rename,
                                dry_run: false,
                            }));
                        }
                        ConfirmAction::RecoveryRestoreTrash { item_ids, dest_dir } => {
                            let label = tr(self.language, "recovery.status.exporting").to_string();
                            self.start_busy(BusyOp::RecoveryExport, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::RestoreTrashItems {
                                item_ids,
                                dest_dir,
                                conflict_policy: ConflictPolicy::Rename,
                                dry_run: false,
                            }));
                        }
                        ConfirmAction::RecoveryRestoreSnapshot {
                            snapshot_id,
                            rel_paths,
                            dest_dir,
                        } => {
                            let label = tr(self.language, "recovery.status.exporting").to_string();
                            self.start_busy(BusyOp::RecoveryExport, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::RestoreSnapshotItems {
                                    snapshot_id,
                                    rel_paths,
                                    dest_dir,
                                    conflict_policy: ConflictPolicy::Rename,
                                    dry_run: false,
                                },
                            ));
                        }
                        ConfirmAction::RecoveryExport {
                            session_id,
                            candidate_ids,
                            dest_dir,
                            allow_unknown_destination,
                        } => {
                            let label = tr(self.language, "recovery.status.exporting").to_string();
                            self.start_busy(BusyOp::RecoveryExport, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::ExportRecoveryCandidates {
                                    session_id,
                                    candidate_ids,
                                    dest_dir,
                                    conflict_policy: ConflictPolicy::Rename,
                                    allow_unknown_destination,
                                    dry_run: false,
                                },
                            ));
                        }
                        ConfirmAction::RecoveryDeleteSession { session_id } => {
                            self.start_busy(BusyOp::RecoverySessionDelete, None);
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::DeleteRecoverySession { session_id },
                            ));
                        }
                        ConfirmAction::RecoveryCreateImage {
                            source_path,
                            dest_img_path,
                        } => {
                            self.start_busy(
                                BusyOp::RecoveryImage,
                                Some(tr(self.language, "recovery.status.imaging").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CreateDiskImage {
                                source_path,
                                dest_img_path,
                                resume_map_path: None,
                                allow_unknown_destination: false,
                            }));
                        }
                    }
                }
            }
            Action::MoveUp => self.move_selection(-1),
            Action::MoveDown => self.move_selection(1),
            Action::MoveLeft => effects.extend(self.switch_subview(-1)),
            Action::MoveRight => effects.extend(self.switch_subview(1)),
            Action::EnterItem => {
                effects.extend(self.enter_current_item());
            }
            Action::GoBack => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    self.disk_breadcrumb.pop();
                    self.disk_selected = 0;
                } else if self.active_tab == TabId::Recovery
                    && self.recovery_subview == RecoverySubView::Snapshots
                    && let Some(snap_id) = self.recovery_snapshot_browsing.clone()
                {
                    if let Some(parent) = self
                        .recovery_snapshot_rel_path
                        .parent()
                        .map(PathBuf::from)
                        .filter(|_| !self.recovery_snapshot_rel_path.as_os_str().is_empty())
                    {
                        self.start_busy(BusyOp::RecoverySnapshotBrowse, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::BrowseSnapshotDir {
                            snapshot_id: snap_id,
                            rel_path: parent,
                        }));
                    } else {
                        self.recovery_snapshot_browsing = None;
                        self.recovery_snapshot_entries.clear();
                        self.recovery_snapshot_rel_path = PathBuf::new();
                    }
                }
            }
            Action::ToggleSelect => {
                effects.extend(self.toggle_current_selection());
            }
            Action::SelectSafe => {
                if self.active_tab == TabId::Tools && self.tools_subview == ToolsSubView::Optimize {
                    self.request_apply_selected_optimization();
                } else {
                    self.select_safe_items();
                }
            }
            Action::TriggerScan => {
                effects.extend(self.trigger_tab_scan());
            }
            Action::TriggerClean => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::LargeOld {
                    let items = self.selected_large_file_clean_items();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "status.nothing_selected"),
                        );
                    } else {
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let size_str = crate::components::widgets::format_bytes(total_bytes);
                        let message = match self.language {
                            Language::En => format!(
                                "Move {} selected large file(s) ({size_str}) to Trash?",
                                items.len()
                            ),
                            Language::Vi => format!(
                                "Chuyển {} tệp lớn đã chọn ({size_str}) vào Thùng rác?",
                                items.len()
                            ),
                        };
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message,
                            action: ConfirmAction::CleanLargeFiles,
                        });
                    }
                } else if self.active_tab == TabId::Disk
                    && self.disk_subview == DiskSubView::Duplicates
                {
                    let items = self.selected_dupes_and_hygiene_clean_items();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "status.nothing_selected"),
                        );
                    } else {
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let size_str = crate::components::widgets::format_bytes(total_bytes);
                        let message = match self.language {
                            Language::En => format!(
                                "Move {} selected duplicate/hygiene item(s) ({size_str}) to Trash?",
                                items.len()
                            ),
                            Language::Vi => format!(
                                "Chuyển {} mục trùng lặp/vệ sinh đã chọn ({size_str}) vào Thùng rác?",
                                items.len()
                            ),
                        };
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message,
                            action: ConfirmAction::CleanDuplicatesAndHygiene,
                        });
                    }
                } else if self.active_tab == TabId::Recovery {
                    match self.recovery_subview {
                        RecoverySubView::TrashUndo => {
                            let item_ids: Vec<String> = if !self
                                .recovery_selected_trash_ids
                                .is_empty()
                            {
                                self.recovery_selected_trash_ids.iter().cloned().collect()
                            } else {
                                let filtered = self.filtered_recovery_trash_items();
                                filtered
                                    .get(clamp_index(self.recovery_trash_selected, filtered.len()))
                                    .map(|i| vec![i.id.clone()])
                                    .unwrap_or_default()
                            };
                            if item_ids.is_empty() {
                                self.set_banner(
                                    StatusLevel::Warning,
                                    tr(self.language, "status.nothing_selected"),
                                );
                            } else {
                                self.confirm_modal = Some(ConfirmModal {
                                    title: tr(self.language, "recovery.confirm.restore_title")
                                        .to_string(),
                                    message: match self.language {
                                        Language::En => format!(
                                            "Restore {} selected Trash item(s)?",
                                            item_ids.len()
                                        ),
                                        Language::Vi => format!(
                                            "Khôi phục {} mục Thùng rác đã chọn?",
                                            item_ids.len()
                                        ),
                                    },
                                    action: ConfirmAction::RecoveryRestoreTrash {
                                        item_ids,
                                        dest_dir: None,
                                    },
                                });
                            }
                        }
                        RecoverySubView::Snapshots => {
                            if let Some(snapshot_id) = self.recovery_snapshot_browsing.clone() {
                                let rel_paths: Vec<PathBuf> =
                                    if !self.recovery_selected_snapshot_paths.is_empty() {
                                        self.recovery_selected_snapshot_paths
                                            .iter()
                                            .cloned()
                                            .collect()
                                    } else {
                                        let has_parent =
                                            !self.recovery_snapshot_rel_path.as_os_str().is_empty();
                                        let idx = clamp_index(
                                            self.recovery_snapshot_entry_selected,
                                            self.recovery_snapshot_entries.len()
                                                + usize::from(has_parent),
                                        );
                                        if has_parent && idx == 0 {
                                            Vec::new()
                                        } else {
                                            let entry_idx = if has_parent { idx - 1 } else { idx };
                                            self.recovery_snapshot_entries
                                                .get(entry_idx)
                                                .map(|e| vec![e.rel_path.clone()])
                                                .unwrap_or_default()
                                        }
                                    };
                                if rel_paths.is_empty() {
                                    self.set_banner(
                                        StatusLevel::Warning,
                                        tr(self.language, "status.nothing_selected"),
                                    );
                                } else {
                                    let dest_dir = self.recovery_restore_dest.clone();
                                    self.confirm_modal = Some(ConfirmModal {
                                        title: tr(self.language, "recovery.confirm.restore_title")
                                            .to_string(),
                                        message: match self.language {
                                            Language::En => format!(
                                                "Restore {} snapshot item(s) to:\n{}",
                                                rel_paths.len(),
                                                dest_dir.display()
                                            ),
                                            Language::Vi => format!(
                                                "Khôi phục {} mục bản chụp tới:\n{}",
                                                rel_paths.len(),
                                                dest_dir.display()
                                            ),
                                        },
                                        action: ConfirmAction::RecoveryRestoreSnapshot {
                                            snapshot_id,
                                            rel_paths,
                                            dest_dir,
                                        },
                                    });
                                }
                            } else {
                                self.set_banner(
                                    StatusLevel::Info,
                                    tr(self.language, "recovery.snapshots.browse"),
                                );
                            }
                        }
                        RecoverySubView::DeepScan => {
                            effects.extend(self.request_recovery_export());
                        }
                        RecoverySubView::SessionsImaging => {}
                    }
                } else if !matches!(
                    self.active_tab,
                    TabId::Dashboard | TabId::Cleaner | TabId::DevCaches
                ) {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "status.clean_tab_only"),
                    );
                } else {
                    let items = self.selected_items_for_active_clean_tab();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "status.nothing_selected"),
                        );
                    } else {
                        let elevated_count = if self.profile.privilege == PrivilegeLevel::User {
                            items
                                .iter()
                                .filter(|i| i.requires_elevation.is_some())
                                .count()
                        } else {
                            0
                        };
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let size_str = crate::components::widgets::format_bytes(total_bytes);
                        let message = match self.language {
                            Language::En => {
                                if elevated_count > 0 {
                                    format!(
                                        "Move {} selected item(s) ({size_str}) to Trash?\n({elevated_count} item(s) require admin elevation)",
                                        items.len()
                                    )
                                } else {
                                    format!(
                                        "Move {} selected item(s) ({size_str}) to Trash?",
                                        items.len()
                                    )
                                }
                            }
                            Language::Vi => {
                                if elevated_count > 0 {
                                    format!(
                                        "Chuyển {} mục đã chọn ({size_str}) vào Thùng rác?\n({elevated_count} mục cần quyền quản trị)",
                                        items.len()
                                    )
                                } else {
                                    format!(
                                        "Chuyển {} mục đã chọn ({size_str}) vào Thùng rác?",
                                        items.len()
                                    )
                                }
                            }
                        };
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message,
                            action: ConfirmAction::CleanSelected,
                        });
                    }
                }
            }
            Action::OpenElevationModal => {
                if let Some(item) = self.focused_clean_item().cloned() {
                    if let Some(plan) = item.requires_elevation.clone() {
                        let password_supported = self.profile.supports_password_elevation()
                            && plan.sudo_stdin_command().is_some();
                        self.elevation_modal =
                            Some(ElevationModal::for_single(item, plan, password_supported));
                    } else {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "status.no_elevation_needed"),
                        );
                    }
                }
            }
            Action::ToggleElevationMode => {
                if let Some(modal) = &mut self.elevation_modal
                    && modal.password_supported
                    && !modal.submitting
                {
                    modal.entering_password = !modal.entering_password;
                }
            }
            Action::SubmitElevationPassword => {
                if let Some(modal) = &mut self.elevation_modal
                    && modal.password_supported
                    && modal.entering_password
                    && !modal.submitting
                {
                    let raw = std::mem::take(&mut *modal.password);
                    let pwd = ElevationPassword::new(raw);
                    modal.password.zeroize();
                    modal.submitting = true;
                    modal.error_message = None;
                    match modal.target.clone() {
                        ElevationTarget::CleanBatch => {
                            let items = modal.items.clone();
                            let mode = modal.mode;
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::CleanItemsElevated {
                                    items,
                                    mode,
                                    allow_active: false,
                                    credential: ElevationCredential::Password(pwd),
                                },
                            ));
                        }
                        ElevationTarget::Optimize(recommendation) => {
                            let label = tr(self.language, "status.optimizing").to_string();
                            self.start_busy(BusyOp::ApplyOptimization, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ApplyOptimization {
                                recommendation: *recommendation,
                                dry_run: false,
                                credential: ElevationCredential::Password(pwd),
                            }));
                        }
                    }
                }
            }
            Action::ExecuteElevation => {
                if let Some(modal) = &mut self.elevation_modal
                    && !modal.submitting
                {
                    match modal.target.clone() {
                        ElevationTarget::Optimize(recommendation) => {
                            let requires_tty = modal.plan.requires_tty;
                            modal.password.zeroize();
                            modal.submitting = true;
                            modal.error_message = None;
                            let label = tr(self.language, "status.optimizing").to_string();
                            self.start_busy(BusyOp::ApplyOptimization, Some(label));
                            let cmd = CoreCommand::ApplyOptimization {
                                recommendation: *recommendation,
                                dry_run: false,
                                credential: ElevationCredential::NativePrompt,
                            };
                            if requires_tty {
                                effects.push(TuiEffect::RunElevatedCore(cmd));
                            } else {
                                effects.push(TuiEffect::DispatchCore(cmd));
                            }
                        }
                        ElevationTarget::CleanBatch => {
                            let single_tty = modal.items.len() == 1
                                && modal.elevated_items.len() == 1
                                && modal.plan.requires_tty;
                            if single_tty {
                                if let Some(mut taken) = self.elevation_modal.take() {
                                    taken.password.zeroize();
                                    effects.push(TuiEffect::RunElevated {
                                        item: taken.item,
                                        plan: taken.plan,
                                    });
                                }
                            } else {
                                let requires_tty = modal.plan.requires_tty
                                    || modal.elevated_items.iter().any(|(_, p)| p.requires_tty);
                                modal.password.zeroize();
                                modal.submitting = true;
                                modal.error_message = None;
                                let items = modal.items.clone();
                                let mode = modal.mode;
                                let label = tr(self.language, "status.cleaning").to_string();
                                self.start_busy(BusyOp::Clean, Some(label));
                                let cmd = CoreCommand::CleanItemsElevated {
                                    items,
                                    mode,
                                    allow_active: false,
                                    credential: ElevationCredential::NativePrompt,
                                };
                                if requires_tty {
                                    effects.push(TuiEffect::RunElevatedCore(cmd));
                                } else {
                                    effects.push(TuiEffect::DispatchCore(cmd));
                                }
                            }
                        }
                    }
                }
            }
            Action::CopyElevationCmd => {
                if self.elevation_modal.is_none()
                    && self.active_tab == TabId::Tools
                    && self.tools_subview == ToolsSubView::Optimize
                {
                    effects.extend(self.copy_selected_optimization());
                } else {
                    let cmd = self
                        .elevation_modal
                        .as_ref()
                        .map(|m| {
                            if m.elevated_items.is_empty() {
                                m.plan.display_command()
                            } else {
                                m.elevated_items
                                    .iter()
                                    .map(|(_, p)| p.display_command())
                                    .collect::<Vec<_>>()
                                    .join(" && ")
                            }
                        })
                        .or_else(|| {
                            self.focused_clean_item()
                                .and_then(|i| i.requires_elevation.as_ref())
                                .map(ElevationPlan::display_command)
                        });
                    if let Some(cmd_str) = cmd {
                        effects.push(TuiEffect::CopyClipboard(cmd_str));
                    } else {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "status.no_elevation_cmd"),
                        );
                    }
                }
            }
            Action::CopyOptimizationCmd => {
                effects.extend(self.copy_selected_optimization());
            }
            Action::CopyReleaseUrl => {
                let url = self
                    .update_check
                    .as_ref()
                    .map(|c| c.release_url.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        format!("https://github.com/{DEFAULT_UPDATE_REPO}/releases")
                    });
                effects.push(TuiEffect::CopyClipboard(url));
            }
            Action::ApplyUpdate => {
                if self.active_tab == TabId::Update {
                    effects.extend(self.request_apply_update());
                }
            }
            Action::ReapSelected => {
                let flat = self.flattened_agents();
                if let Some((_, node)) = flat
                    .get(clamp_index(self.agent_selected, flat.len()))
                    .map(|(d, n)| (*d, (*n).clone()))
                {
                    let reap = ReapAction::GracefulKill { pid: node.pid };
                    let message = match self.language {
                        Language::En => format!(
                            "Send SIGTERM -> SIGKILL to agent `{}` (PID {})?",
                            node.name, node.pid
                        ),
                        Language::Vi => format!(
                            "Gửi SIGTERM -> SIGKILL tới agent `{}` (PID {})?",
                            node.name, node.pid
                        ),
                    };
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message,
                        action: ConfirmAction::ReapAgent(reap),
                    });
                }
            }
            Action::ForceTreeKill => {
                let flat = self.flattened_agents();
                if let Some((_, node)) = flat
                    .get(clamp_index(self.agent_selected, flat.len()))
                    .map(|(d, n)| (*d, (*n).clone()))
                {
                    let reap = ReapAction::ForceTreeKill { pid: node.pid };
                    let message = match self.language {
                        Language::En => format!(
                            "Force tree-kill process group rooted at `{}` (PID {})?",
                            node.name, node.pid
                        ),
                        Language::Vi => format!(
                            "Buộc diệt toàn bộ cây tiến trình gốc `{}` (PID {})?",
                            node.name, node.pid
                        ),
                    };
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message,
                        action: ConfirmAction::ReapAgent(reap),
                    });
                }
            }
            Action::ReapParent => {
                let flat = self.flattened_agents();
                if let Some((_, node)) = flat
                    .get(clamp_index(self.agent_selected, flat.len()))
                    .map(|(d, n)| (*d, (*n).clone()))
                {
                    if node.state == AgentState::TrueZombie
                        && let Some(parent_pid) = node.ppid
                    {
                        let reap = ReapAction::ReapZombieParent {
                            zombie_pid: node.pid,
                            parent_pid,
                            force_parent_kill: false,
                        };
                        let message = match self.language {
                            Language::En => format!(
                                "Send SIGCHLD / reap parent PID {parent_pid} for zombie PID {}?",
                                node.pid
                            ),
                            Language::Vi => format!(
                                "Gửi SIGCHLD / thu hồi tiến trình cha PID {parent_pid} cho zombie PID {}?",
                                node.pid
                            ),
                        };
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message,
                            action: ConfirmAction::ReapAgent(reap),
                        });
                    } else {
                        let msg = match self.language {
                            Language::En => {
                                "Selected process is not a TrueZombie with known parent PID."
                            }
                            Language::Vi => {
                                "Tiến trình đang chọn không phải TrueZombie có PID cha xác định."
                            }
                        };
                        self.set_banner(StatusLevel::Warning, msg);
                    }
                }
            }
            Action::ReapAllOrphans => {
                let message = match self.language {
                    Language::En => {
                        "Reap all orphaned coding agent helpers and runaways?".to_string()
                    }
                    Language::Vi => {
                        "Dọn tất cả tiến trình phụ Agent mồ côi và quá tải?".to_string()
                    }
                };
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "modal.confirm_title").to_string(),
                    message,
                    action: ConfirmAction::ReapAgent(ReapAction::ReapAllOrphans { force: false }),
                });
            }
            Action::TakeSnapshot => {
                self.start_busy(BusyOp::Snapshot, None);
                self.start_busy(BusyOp::JunkReport, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::TakeJunkSnapshot));
                effects.push(TuiEffect::DispatchCore(CoreCommand::GenerateJunkReport {
                    since_hours: 168,
                }));
            }
            Action::InstallRadarTimer => {
                self.start_busy(BusyOp::RadarTimer, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::InstallRadarTimer {
                    interval_minutes: self.config.radar_interval_minutes.max(1),
                }));
            }
            Action::UninstallRadarTimer => {
                self.start_busy(BusyOp::RadarTimer, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::UninstallRadarTimer));
            }
            Action::ToggleSentinelService => {
                let installed = self
                    .sentinel_status
                    .as_ref()
                    .is_some_and(|s| s.service_installed);
                self.sentinel_toggle_pending = true;
                let label = tr(self.language, "status.sentinel_updating").to_string();
                self.start_busy(BusyOp::SentinelService, Some(label));
                if installed {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::UninstallSentinelService,
                    ));
                } else {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InstallSentinelService));
                }
            }
            Action::ToggleAutoStart => {
                return self.toggle_auto_start();
            }
            Action::CycleLogFilter => {
                self.log_filter = match self.log_filter {
                    LogFilter::All => LogFilter::Errors,
                    LogFilter::Errors => LogFilter::Warnings,
                    LogFilter::Warnings => LogFilter::All,
                };
                self.logs_selected = 0;
            }
            Action::CopyBugReport => {
                let filtered = self.filtered_diagnostic_logs();
                if let Some(entry) = filtered
                    .get(clamp_index(self.logs_selected, filtered.len()))
                    .copied()
                {
                    let report = format_bug_report(entry, &self.profile);
                    effects.push(TuiEffect::CopyClipboard(report));
                    let msg = tr(self.language, "status.bug_report_copied").to_string();
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "logs", msg);
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "status.no_log_selected"),
                    );
                }
            }
            Action::ClearDiagnosticLogs => {
                self.diagnostic_logs.clear();
                self.unread_error_count = 0;
                self.logs_selected = 0;
            }
            Action::DismissToasts => {
                self.dismiss_toasts();
            }
            Action::CycleLargeThreshold => {
                self.large_threshold_idx =
                    (self.large_threshold_idx + 1) % LARGE_FILE_THRESHOLDS_MB.len();
                self.disk_selected = 0;
                let scan_label = tr(self.language, "status.scanning").to_string();
                self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                effects.push(TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                    root: self.paths.home.clone(),
                    filter: LargeOldFilter {
                        min_size_bytes: self.large_threshold_bytes(),
                        min_age_days: None,
                        top: 50,
                    },
                }));
            }
            Action::ToggleDiskBarMode => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    self.disk_bar_mode = !self.disk_bar_mode;
                    self.disk_selected = 0;
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::ToggleMediaDupeMode => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Duplicates {
                    self.media_dupe_mode = !self.media_dupe_mode;
                    self.media_cursor = 0;
                    if self.media_dupe_mode && self.media_duplicates.is_none() {
                        let scan_label = tr(self.language, "status.scanning").to_string();
                        self.start_busy(BusyOp::DiskMediaDuplicates, Some(scan_label));
                        effects.push(TuiEffect::DispatchCore(CoreCommand::FindMediaDuplicates {
                            root: self.paths.home.clone(),
                            max_hamming_distance: 6,
                            include_video: false,
                        }));
                    }
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::RecoveryUndo => {
                if let Some(session) = self.recovery_undo_sessions.first() {
                    let item_ids: Vec<String> =
                        session.matched_items.iter().map(|i| i.id.clone()).collect();
                    if item_ids.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "recovery.undo.empty"),
                        );
                    } else {
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "recovery.confirm.restore_title").to_string(),
                            message: match self.language {
                                Language::En => format!(
                                    "1-Click Undo clean session `{}` ({} item(s), {})?",
                                    session.session_id,
                                    item_ids.len(),
                                    format_bytes(session.total_bytes),
                                ),
                                Language::Vi => format!(
                                    "Hoàn tác phiên dọn `{}` ({} mục, {})?",
                                    session.session_id,
                                    item_ids.len(),
                                    format_bytes(session.total_bytes),
                                ),
                            },
                            action: ConfirmAction::RecoveryUndoSession {
                                session_id: session.session_id.clone(),
                                item_ids,
                            },
                        });
                    }
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "recovery.undo.empty"));
                }
            }
            Action::RecoveryToggleScanMode => {
                self.recovery_scan_mode = match self.recovery_scan_mode {
                    ScanMode::UnusedOnly => ScanMode::FullRaw,
                    ScanMode::FullRaw => ScanMode::UnusedOnly,
                };
            }
            Action::RecoveryToggleTreeView => {
                self.recovery_view_tree_mode = !self.recovery_view_tree_mode;
            }
            Action::RecoveryPreview => {
                if let Some(session_id) = self.recovery_scan_session_id.clone() {
                    let filtered = self.filtered_recovery_candidates();
                    if let Some(cand) = filtered.get(clamp_index(
                        self.recovery_candidate_selected,
                        filtered.len(),
                    )) {
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::PreviewRecoveryCandidate {
                                session_id,
                                candidate_id: cand.id,
                            },
                        ));
                    }
                }
            }
            Action::RecoveryCreateImage => {
                if let Some(drive) = self
                    .recovery_drives
                    .get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    ))
                    .cloned()
                {
                    let stem = sanitize_drive_image_stem(&drive.id);
                    let dest_img_path = self.recovery_export_dest.join(format!("{stem}.img"));
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "recovery.imaging.create").to_string(),
                        message: match self.language {
                            Language::En => format!(
                                "Create disk image of `{}` at `{}`?",
                                drive.device_path.display(),
                                dest_img_path.display()
                            ),
                            Language::Vi => format!(
                                "Tạo ảnh đĩa của `{}` tại `{}`?",
                                drive.device_path.display(),
                                dest_img_path.display()
                            ),
                        },
                        action: ConfirmAction::RecoveryCreateImage {
                            source_path: drive.device_path,
                            dest_img_path,
                        },
                    });
                } else {
                    self.start_busy(BusyOp::RecoveryDrives, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives));
                }
            }
            Action::RecoveryDeleteSession => {
                if let Some(session) = self.recovery_sessions.get(clamp_index(
                    self.recovery_session_selected,
                    self.recovery_sessions.len(),
                )) {
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "recovery.sessions.delete").to_string(),
                        message: match self.language {
                            Language::En => {
                                format!("Delete saved recovery session `{}`?", session.id)
                            }
                            Language::Vi => {
                                format!("Xóa phiên khôi phục đã lưu `{}`?", session.id)
                            }
                        },
                        action: ConfirmAction::RecoveryDeleteSession {
                            session_id: session.id.clone(),
                        },
                    });
                }
            }
            Action::MouseClick(col, row) => {
                if self.show_help
                    || self.command_palette.is_some()
                    || self.elevation_modal.is_some()
                    || self.confirm_modal.is_some()
                {
                    return effects;
                }
                if let Some((toast_id, _)) = self
                    .toast_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                    .map(|(id, r)| (*id, *r))
                {
                    self.toasts.retain(|t| t.id != toast_id);
                    self.toast_areas.retain(|(id, _)| *id != toast_id);
                    return effects;
                }
                if let Some((tab, _)) = self
                    .tab_bar_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                {
                    let target = *tab;
                    self.active_tab = target;
                    self.focus_pane = FocusPane::Master;
                    self.inspector_scroll = 0;
                    self.inspector_max_scroll = None;
                    effects.extend(self.effects_for_tab_entry());
                } else if let Some((sub_idx, _)) = self
                    .subview_bar_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                    .map(|(i, r)| (*i, *r))
                {
                    effects.extend(self.select_subview_index(sub_idx));
                } else if self.active_tab == TabId::Dashboard
                    && let Some((action_idx, _)) = self
                        .dashboard_action_areas
                        .iter()
                        .find(|(_, rect)| rect_contains(*rect, col, row))
                {
                    self.dashboard_action_selected = *action_idx;
                    effects.extend(self.enter_current_item());
                } else if self.active_tab == TabId::Disk
                    && self.disk_subview == DiskSubView::Tree
                    && let Some((seg_idx, _)) = self
                        .disk_breadcrumb_areas
                        .iter()
                        .find(|(_, rect)| rect_contains(*rect, col, row))
                {
                    self.disk_breadcrumb.truncate(*seg_idx);
                    self.disk_selected = 0;
                } else if self.active_tab == TabId::Disk
                    && self.disk_subview == DiskSubView::Duplicates
                    && rect_contains(self.hygiene_body_area, col, row)
                {
                    self.focus_pane = FocusPane::Inspector;
                    let rel = row.saturating_sub(self.hygiene_body_area.y) as usize;
                    let item_offset = self.hygiene_list_state.offset();
                    let base_visual_row = self
                        .hygiene_row_map
                        .iter()
                        .position(|&idx| idx >= item_offset)
                        .unwrap_or(self.hygiene_row_map.len());
                    if let Some(&item_idx) = self
                        .hygiene_row_map
                        .get(base_visual_row.saturating_add(rel))
                    {
                        let len = self.hygiene_display_len();
                        if len > 0 {
                            self.hygiene_selected = item_idx.min(len - 1);
                        }
                    }
                } else if rect_contains(self.list_body_area, col, row) {
                    if self.active_tab == TabId::Agents {
                        if let Some(path) = self
                            .agent_tree_state
                            .rendered_at(Position::new(col, row))
                            .map(|p| p.to_vec())
                            && let Some(&pid) = path.last()
                            && let Some(idx) = self
                                .flattened_agents()
                                .iter()
                                .position(|(_, n)| n.pid == pid)
                        {
                            self.agent_selected = idx;
                        }
                    } else if self.active_tab == TabId::Cleaner {
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let visual_row = self.cleaner_list_state.offset().saturating_add(rel);
                        if let Some(Some(item_idx)) = self.cleaner_row_map.get(visual_row).copied()
                        {
                            self.focus_pane = FocusPane::Master;
                            self.set_selection_index(item_idx);
                        }
                    } else if self.active_tab == TabId::DevCaches {
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let visual_row = self.dev_list_state.offset().saturating_add(rel);
                        if let Some(Some(item_idx)) = self.dev_row_map.get(visual_row).copied() {
                            self.focus_pane = FocusPane::Master;
                            self.set_selection_index(item_idx);
                        }
                    } else {
                        if self.active_tab == TabId::Disk
                            && self.disk_subview == DiskSubView::Duplicates
                        {
                            self.focus_pane = FocusPane::Master;
                        }
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let offset = self.active_list_scroll_offset();
                        self.set_selection_index(offset.saturating_add(rel));
                    }
                }
            }
            Action::MouseScroll(delta) => {
                if self.elevation_modal.is_some() || self.confirm_modal.is_some() {
                    return effects;
                }
                self.move_selection(delta as isize);
            }
        }
        effects
    }

    fn handle_text_input(&mut self, key: KeyEvent) {
        if let Some(modal) = &mut self.elevation_modal {
            if modal.entering_password && !modal.submitting {
                match key.code {
                    KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        modal.password.zeroize();
                    }
                    KeyCode::Backspace => {
                        modal.password.pop();
                    }
                    KeyCode::Char(c)
                        if !key
                            .modifiers
                            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                            && !c.is_control() =>
                    {
                        modal.password.push(c);
                    }
                    _ => {}
                }
            }
            return;
        }
        let evt = CrosstermEvent::Key(key);
        if let Some(req) = to_input_request(&evt) {
            if let Some(palette) = &mut self.command_palette {
                palette.input.handle(req);
                palette.selected = 0;
            } else if self.search_active {
                self.search_input.handle(req);
                self.cleaner_selected = 0;
                self.dev_selected = 0;
                self.monitor_selected = 0;
                self.agent_selected = 0;
                self.disk_selected = 0;
                self.media_cursor = 0;
                self.hygiene_selected = 0;
                self.radar_selected = 0;
                self.tools_selected = 0;
                self.logs_selected = 0;
                self.recovery_trash_selected = 0;
                self.recovery_candidate_selected = 0;
                self.mark_selection_dirty();
            }
        }
    }

    fn effects_for_recovery_subview(&mut self) -> Vec<TuiEffect> {
        let label = tr(self.language, "status.scanning").to_string();
        match self.recovery_subview {
            RecoverySubView::TrashUndo => {
                if self.recovery_trash_items.is_empty() && self.recovery_undo_sessions.is_empty() {
                    self.start_busy(BusyOp::RecoveryTrash, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::Snapshots => {
                if self.recovery_snapshots.is_empty() {
                    self.start_busy(BusyOp::RecoverySnapshots, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListSnapshots)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::DeepScan => {
                if self.recovery_drives.is_empty() {
                    self.start_busy(BusyOp::RecoveryDrives, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::SessionsImaging => {
                self.start_busy(BusyOp::RecoverySessions, Some(label));
                let mut eff = vec![TuiEffect::DispatchCore(CoreCommand::ListRecoverySessions {
                    limit: 50,
                })];
                if self.recovery_drives.is_empty() {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives));
                }
                eff
            }
        }
    }

    fn effects_for_tab_entry(&mut self) -> Vec<TuiEffect> {
        match self.active_tab {
            TabId::Dashboard => {
                let mut eff = vec![TuiEffect::DispatchCore(CoreCommand::SampleResources)];
                if self.optimizations.is_none() {
                    self.start_busy(BusyOp::Optimizations, None);
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ScanOptimizations));
                }
                eff
            }
            TabId::Monitor => {
                vec![
                    TuiEffect::DispatchCore(CoreCommand::SampleResources),
                    TuiEffect::DispatchCore(CoreCommand::SampleHardwareHealth),
                    TuiEffect::DispatchCore(CoreCommand::SampleProcessNetwork { top: 10 }),
                ]
            }
            TabId::Cleaner => {
                if !self.cleaner_scanned {
                    self.trigger_tab_scan()
                } else {
                    Vec::new()
                }
            }
            TabId::DevCaches => {
                if !self.dev_scanned {
                    self.trigger_tab_scan()
                } else {
                    Vec::new()
                }
            }
            TabId::Disk => {
                let needs_scan = match self.disk_subview {
                    DiskSubView::Tree => self.disk_tree.is_none(),
                    DiskSubView::LargeOld => self.large_files.is_empty(),
                    DiskSubView::Duplicates => {
                        if self.media_dupe_mode {
                            self.media_duplicates.is_none()
                        } else {
                            self.duplicates.is_none()
                        }
                    }
                };
                if needs_scan {
                    self.trigger_tab_scan()
                } else {
                    let mut effects = Vec::new();
                    if self.disk_subview == DiskSubView::Duplicates && self.broken_files.is_none() {
                        self.start_busy(BusyOp::DiskBrokenFiles, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                            root: self.paths.home.clone(),
                            check_bad_extensions: true,
                        }));
                    }
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ListHiddenSpaceInsights,
                    ));
                    effects
                }
            }
            TabId::Agents => {
                self.start_busy(BusyOp::AgentsScan, None);
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAgents)]
            }
            TabId::JunkRadar => {
                self.start_busy(BusyOp::JunkReport, None);
                self.start_busy(BusyOp::AuditLogs, None);
                vec![
                    TuiEffect::DispatchCore(CoreCommand::GenerateJunkReport { since_hours: 168 }),
                    TuiEffect::DispatchCore(CoreCommand::ListAuditLogs { limit: 50 }),
                ]
            }
            TabId::Tools => {
                self.start_busy(BusyOp::ToolsApps, None);
                self.start_busy(BusyOp::ToolsOrphans, None);
                self.start_busy(BusyOp::ToolsOutdated, None);
                self.start_busy(BusyOp::ToolsStartup, None);
                self.start_busy(BusyOp::SentinelStatus, None);
                self.start_busy(BusyOp::SentinelEvents, None);
                self.start_busy(BusyOp::AutoStartStatus, None);
                self.start_busy(BusyOp::Optimizations, None);
                vec![
                    TuiEffect::DispatchCore(CoreCommand::FindAppRemnants { app_filter: None }),
                    TuiEffect::DispatchCore(CoreCommand::ScanOrphanedAppData),
                    TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages),
                    TuiEffect::DispatchCore(CoreCommand::ListStartup),
                    TuiEffect::DispatchCore(CoreCommand::SentinelStatus),
                    TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 }),
                    TuiEffect::DispatchCore(CoreCommand::GetAutoStartStatus),
                    TuiEffect::DispatchCore(CoreCommand::ScanOptimizations),
                ]
            }
            TabId::Logs => {
                self.unread_error_count = 0;
                if !self.logs_loaded {
                    self.start_busy(BusyOp::DiagnosticLogs, None);
                    vec![TuiEffect::DispatchCore(CoreCommand::ListDiagnosticLogs {
                        limit: 200,
                    })]
                } else {
                    Vec::new()
                }
            }
            TabId::Update => {
                self.update_manual_recheck = false;
                let label = tr(self.language, "update.checking").to_string();
                self.start_busy(BusyOp::UpdateCheck, Some(label));
                vec![TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Cli,
                    force: false,
                })]
            }
            TabId::Recovery => self.effects_for_recovery_subview(),
        }
    }

    fn trigger_tab_scan(&mut self) -> Vec<TuiEffect> {
        let scan_label = tr(self.language, "status.scanning").to_string();
        match self.active_tab {
            TabId::Dashboard | TabId::Cleaner => {
                self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                    profile: ScanProfile::Deep,
                    filter: None,
                    idle_days_override: None,
                    include_recent_projects: true,
                    sweep_days: None,
                })]
            }
            TabId::DevCaches => {
                self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                    profile: ScanProfile::Dev,
                    filter: Some(ScanFilter {
                        categories: Some(vec![
                            CleanerCategory::DevGlobal,
                            CleanerCategory::DevProject,
                            CleanerCategory::AiAgent,
                        ]),
                        only_ids: None,
                        include_elevation_locked: true,
                    }),
                    idle_days_override: None,
                    include_recent_projects: true,
                    sweep_days: None,
                })]
            }
            TabId::Disk => {
                let root = self.paths.home.clone();
                let mut effects = match self.disk_subview {
                    DiskSubView::Tree => {
                        self.start_busy(BusyOp::DiskTree, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::ScanDisk {
                            root,
                            max_depth: Some(4),
                        })]
                    }
                    DiskSubView::LargeOld => {
                        self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                            root,
                            filter: LargeOldFilter {
                                min_size_bytes: self.large_threshold_bytes(),
                                min_age_days: None,
                                top: 50,
                            },
                        })]
                    }
                    DiskSubView::Duplicates => {
                        self.start_busy(BusyOp::DiskBrokenFiles, Some(scan_label.clone()));
                        if self.media_dupe_mode {
                            self.start_busy(BusyOp::DiskMediaDuplicates, Some(scan_label));
                            vec![
                                TuiEffect::DispatchCore(CoreCommand::FindMediaDuplicates {
                                    root: root.clone(),
                                    max_hamming_distance: 6,
                                    include_video: false,
                                }),
                                TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                                    root,
                                    check_bad_extensions: true,
                                }),
                            ]
                        } else {
                            self.start_busy(BusyOp::DiskDuplicates, Some(scan_label));
                            vec![
                                TuiEffect::DispatchCore(CoreCommand::FindDuplicates {
                                    root: root.clone(),
                                    min_size_bytes: 1024 * 1024,
                                    include_empty_broken: true,
                                }),
                                TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                                    root,
                                    check_bad_extensions: true,
                                }),
                            ]
                        }
                    }
                };
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::ListHiddenSpaceInsights,
                ));
                effects
            }
            TabId::Monitor => vec![
                TuiEffect::DispatchCore(CoreCommand::SampleResources),
                TuiEffect::DispatchCore(CoreCommand::SampleHardwareHealth),
                TuiEffect::DispatchCore(CoreCommand::SampleProcessNetwork { top: 10 }),
            ],
            TabId::Agents => {
                self.start_busy(BusyOp::AgentsScan, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAgents)]
            }
            TabId::JunkRadar => {
                self.start_busy(BusyOp::JunkReport, Some(scan_label.clone()));
                self.start_busy(BusyOp::AuditLogs, Some(scan_label));
                vec![
                    TuiEffect::DispatchCore(CoreCommand::GenerateJunkReport { since_hours: 168 }),
                    TuiEffect::DispatchCore(CoreCommand::ListAuditLogs { limit: 50 }),
                ]
            }
            TabId::Tools => {
                if self.tools_subview == ToolsSubView::Optimize {
                    self.start_busy(BusyOp::Optimizations, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanOptimizations)]
                } else {
                    self.start_busy(BusyOp::ToolsApps, Some(scan_label.clone()));
                    self.start_busy(BusyOp::ToolsOrphans, Some(scan_label.clone()));
                    self.start_busy(BusyOp::ToolsOutdated, Some(scan_label.clone()));
                    self.start_busy(BusyOp::ToolsStartup, Some(scan_label.clone()));
                    self.start_busy(BusyOp::SentinelStatus, Some(scan_label.clone()));
                    self.start_busy(BusyOp::SentinelEvents, Some(scan_label.clone()));
                    self.start_busy(BusyOp::AutoStartStatus, Some(scan_label.clone()));
                    self.start_busy(BusyOp::Optimizations, Some(scan_label));
                    vec![
                        TuiEffect::DispatchCore(CoreCommand::FindAppRemnants { app_filter: None }),
                        TuiEffect::DispatchCore(CoreCommand::ScanOrphanedAppData),
                        TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages),
                        TuiEffect::DispatchCore(CoreCommand::ListStartup),
                        TuiEffect::DispatchCore(CoreCommand::SentinelStatus),
                        TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 }),
                        TuiEffect::DispatchCore(CoreCommand::GetAutoStartStatus),
                        TuiEffect::DispatchCore(CoreCommand::ScanOptimizations),
                    ]
                }
            }
            TabId::Logs => {
                self.unread_error_count = 0;
                self.start_busy(BusyOp::DiagnosticLogs, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ListDiagnosticLogs {
                    limit: 200,
                })]
            }
            TabId::Update => {
                self.update_manual_recheck = true;
                let label = tr(self.language, "update.checking").to_string();
                self.start_busy(BusyOp::UpdateCheck, Some(label));
                vec![TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Cli,
                    force: false,
                })]
            }
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => {
                    self.start_busy(BusyOp::RecoveryTrash, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)]
                }
                RecoverySubView::Snapshots => {
                    self.start_busy(BusyOp::RecoverySnapshots, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListSnapshots)]
                }
                RecoverySubView::DeepScan => {
                    if let Some(drive) = self.recovery_drives.get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    )) {
                        let source_path = drive.device_path.clone();
                        self.recovery_scan_source_path = Some(source_path.clone());
                        self.clear_recovery_candidates();
                        self.recovery_virtual_tree.clear();
                        self.recovery_preview = None;
                        self.start_busy(
                            BusyOp::RecoveryScan,
                            Some(tr(self.language, "recovery.status.scanning").to_string()),
                        );
                        vec![TuiEffect::DispatchCore(CoreCommand::StartRecoveryScan {
                            source_path,
                            mode: self.recovery_scan_mode,
                            categories: Vec::new(),
                            resume_session_id: None,
                        })]
                    } else {
                        self.start_busy(BusyOp::RecoveryDrives, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)]
                    }
                }
                RecoverySubView::SessionsImaging => {
                    self.start_busy(BusyOp::RecoverySessions, Some(scan_label));
                    vec![
                        TuiEffect::DispatchCore(CoreCommand::ListRecoverySessions { limit: 50 }),
                        TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives),
                    ]
                }
            },
        }
    }

    fn move_selection(&mut self, delta: isize) {
        if self.show_help {
            if delta < 0 {
                self.help_scroll = self.help_scroll.saturating_sub(delta.unsigned_abs() as u16);
            } else {
                let next = self.help_scroll.saturating_add(delta as u16);
                self.help_scroll = match self.help_max_scroll {
                    Some(max) => next.min(max),
                    None => next,
                };
            }
            return;
        }
        if self.command_palette.is_some() {
            let len = self.filtered_palette_commands().len();
            if let Some(p) = &mut self.command_palette {
                p.selected = shift_index(p.selected, delta, len);
            }
            return;
        }
        if self.focus_pane == FocusPane::Inspector {
            if !self.active_view_has_inspector() {
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
            } else if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Duplicates
            {
                let len = self.hygiene_display_len();
                self.hygiene_selected = shift_index(self.hygiene_selected, delta, len);
                return;
            } else {
                if delta < 0 {
                    self.inspector_scroll = self
                        .inspector_scroll
                        .saturating_sub(delta.unsigned_abs() as u16);
                } else {
                    let next = self.inspector_scroll.saturating_add(delta as u16);
                    self.inspector_scroll = match self.inspector_max_scroll {
                        Some(max) => next.min(max),
                        None => next,
                    };
                }
                return;
            }
        }
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;

        match self.active_tab {
            TabId::Dashboard => {
                self.dashboard_action_selected = shift_index(
                    self.dashboard_action_selected,
                    delta,
                    DASHBOARD_ACTIONS_COUNT,
                );
            }
            TabId::Cleaner => {
                let len = self.cleaner_items().len();
                self.cleaner_selected = shift_index(self.cleaner_selected, delta, len);
            }
            TabId::DevCaches => {
                let len = self.dev_items().len();
                self.dev_selected = shift_index(self.dev_selected, delta, len);
            }
            TabId::Disk => {
                if self.disk_subview == DiskSubView::Duplicates && self.media_dupe_mode {
                    let len = self.flattened_media_dupe_rows().len();
                    self.media_cursor = shift_index(self.media_cursor, delta, len);
                } else {
                    let len = match self.disk_subview {
                        DiskSubView::Tree => self.disk_tree_selectable_len(),
                        DiskSubView::LargeOld => self.filtered_large_files().len(),
                        DiskSubView::Duplicates => self.flattened_dupe_rows().len(),
                    };
                    self.disk_selected = shift_index(self.disk_selected, delta, len);
                }
            }
            TabId::Agents => {
                let len = self.flattened_agents().len();
                self.agent_selected = shift_index(self.agent_selected, delta, len);
            }
            TabId::JunkRadar => {
                let len = match self.radar_subview {
                    RadarSubView::Writers => self.filtered_writers().len(),
                    RadarSubView::Growth => self.filtered_growth().len(),
                    RadarSubView::Audit => self.filtered_audit_logs().len(),
                };
                self.radar_selected = shift_index(self.radar_selected, delta, len);
            }
            TabId::Tools => match self.tools_subview {
                ToolsSubView::Apps => {
                    let len = self.filtered_installed_apps().len();
                    self.tools_selected = shift_index(self.tools_selected, delta, len);
                }
                ToolsSubView::Startup => {
                    let len = self.filtered_startup_entries().len();
                    self.tools_selected = shift_index(self.tools_selected, delta, len);
                }
                ToolsSubView::Optimize => {
                    let len = self.filtered_optimizations().len();
                    self.tools_selected = shift_index(self.tools_selected, delta, len);
                }
                ToolsSubView::Settings => {
                    self.settings_selected =
                        shift_index(self.settings_selected, delta, SETTINGS_COUNT);
                }
            },
            TabId::Logs => {
                let len = self.filtered_diagnostic_logs().len();
                self.logs_selected = shift_index(self.logs_selected, delta, len);
            }
            TabId::Monitor => {
                let len = self.filtered_top_processes().len();
                self.monitor_selected = shift_index(self.monitor_selected, delta, len);
            }
            TabId::Update => {
                if delta < 0 {
                    self.inspector_scroll = self
                        .inspector_scroll
                        .saturating_sub(delta.unsigned_abs() as u16);
                } else {
                    let next = self.inspector_scroll.saturating_add(delta as u16);
                    self.inspector_scroll = match self.inspector_max_scroll {
                        Some(max) => next.min(max),
                        None => next,
                    };
                }
            }
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => {
                    let len = self.filtered_recovery_trash_items().len();
                    self.recovery_trash_selected =
                        shift_index(self.recovery_trash_selected, delta, len);
                }
                RecoverySubView::Snapshots => {
                    if self.recovery_snapshot_browsing.is_some() {
                        let has_parent = !self.recovery_snapshot_rel_path.as_os_str().is_empty();
                        let len = self.recovery_snapshot_entries.len() + usize::from(has_parent);
                        self.recovery_snapshot_entry_selected =
                            shift_index(self.recovery_snapshot_entry_selected, delta, len);
                    } else {
                        let len = self.recovery_snapshots.len();
                        self.recovery_snapshot_selected =
                            shift_index(self.recovery_snapshot_selected, delta, len);
                    }
                }
                RecoverySubView::DeepScan => {
                    let cand_len = self.filtered_recovery_candidates().len();
                    if cand_len > 0 {
                        self.recovery_candidate_selected =
                            shift_index(self.recovery_candidate_selected, delta, cand_len);
                    } else {
                        let drv_len = self.recovery_drives.len();
                        self.recovery_drive_selected =
                            shift_index(self.recovery_drive_selected, delta, drv_len);
                    }
                }
                RecoverySubView::SessionsImaging => {
                    let len = self.recovery_sessions.len();
                    self.recovery_session_selected =
                        shift_index(self.recovery_session_selected, delta, len);
                }
            },
        }
    }

    fn active_list_scroll_offset(&self) -> usize {
        match self.active_tab {
            TabId::Cleaner => self.cleaner_list_state.offset(),
            TabId::DevCaches => self.dev_list_state.offset(),
            TabId::Disk => match self.disk_subview {
                DiskSubView::Tree => {
                    if self.disk_bar_mode {
                        self.disk_bar_list_state.offset()
                    } else {
                        self.disk_tree_table_state.offset()
                    }
                }
                DiskSubView::LargeOld => self.disk_large_table_state.offset(),
                DiskSubView::Duplicates => {
                    if self.focus_pane == FocusPane::Inspector {
                        self.hygiene_list_state.offset()
                    } else if self.media_dupe_mode {
                        self.disk_media_dupes_list_state.offset()
                    } else {
                        self.disk_dupes_list_state.offset()
                    }
                }
            },
            TabId::Monitor => self.monitor_table_state.offset(),
            TabId::Agents => self.agent_tree_state.get_offset(),
            TabId::JunkRadar => match self.radar_subview {
                RadarSubView::Writers => self.radar_writers_table_state.offset(),
                RadarSubView::Growth => self.radar_growth_table_state.offset(),
                RadarSubView::Audit => self.radar_audit_table_state.offset(),
            },
            TabId::Tools => match self.tools_subview {
                ToolsSubView::Apps => self.tools_apps_table_state.offset(),
                ToolsSubView::Startup => self.tools_startup_table_state.offset(),
                ToolsSubView::Optimize => self.tools_optimize_list_state.offset(),
                ToolsSubView::Settings => self.tools_settings_list_state.offset(),
            },
            TabId::Logs => self.logs_table_state.offset(),
            TabId::Dashboard | TabId::Update => 0,
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::DeepScan if !self.recovery_candidates.is_empty() => {
                    self.recovery_table_state.offset()
                }
                _ => self.recovery_list_state.offset(),
            },
        }
    }

    fn select_subview_index(&mut self, idx: usize) -> Vec<TuiEffect> {
        self.focus_pane = FocusPane::Master;
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
        let mut effects = Vec::new();
        match self.active_tab {
            TabId::Disk => {
                let order = [
                    DiskSubView::Tree,
                    DiskSubView::LargeOld,
                    DiskSubView::Duplicates,
                ];
                if let Some(&sub) = order.get(idx) {
                    self.disk_subview = sub;
                    self.disk_selected = 0;
                    self.media_cursor = 0;
                    if sub == DiskSubView::Duplicates && self.broken_files.is_none() {
                        self.start_busy(BusyOp::DiskBrokenFiles, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                            root: self.paths.home.clone(),
                            check_bad_extensions: true,
                        }));
                    }
                }
            }
            TabId::JunkRadar => {
                let order = [
                    RadarSubView::Writers,
                    RadarSubView::Growth,
                    RadarSubView::Audit,
                ];
                if let Some(&sub) = order.get(idx) {
                    self.radar_subview = sub;
                    self.radar_selected = 0;
                }
            }
            TabId::Tools => {
                let order = [
                    ToolsSubView::Apps,
                    ToolsSubView::Startup,
                    ToolsSubView::Optimize,
                    ToolsSubView::Settings,
                ];
                if let Some(&sub) = order.get(idx) {
                    self.tools_subview = sub;
                    self.tools_selected = 0;
                }
            }
            TabId::Logs => {
                let order = [LogFilter::All, LogFilter::Errors, LogFilter::Warnings];
                if let Some(&filter) = order.get(idx) {
                    self.log_filter = filter;
                    self.logs_selected = 0;
                }
            }
            TabId::Recovery => {
                let order = [
                    RecoverySubView::TrashUndo,
                    RecoverySubView::Snapshots,
                    RecoverySubView::DeepScan,
                    RecoverySubView::SessionsImaging,
                ];
                if let Some(&sub) = order.get(idx) {
                    self.recovery_subview = sub;
                    effects.extend(self.effects_for_recovery_subview());
                }
            }
            _ => {}
        }
        effects
    }

    fn set_selection_index(&mut self, index: usize) {
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
        match self.active_tab {
            TabId::Cleaner => {
                let len = self.cleaner_items().len();
                if len > 0 {
                    self.cleaner_selected = index.min(len - 1);
                }
            }
            TabId::DevCaches => {
                let len = self.dev_items().len();
                if len > 0 {
                    self.dev_selected = index.min(len - 1);
                }
            }
            TabId::Disk => {
                if self.disk_subview == DiskSubView::Duplicates && self.media_dupe_mode {
                    let len = self.flattened_media_dupe_rows().len();
                    if len > 0 {
                        self.media_cursor = index.min(len - 1);
                    }
                } else {
                    let len = match self.disk_subview {
                        DiskSubView::Tree => self.disk_tree_selectable_len(),
                        DiskSubView::LargeOld => self.filtered_large_files().len(),
                        DiskSubView::Duplicates => self.flattened_dupe_rows().len(),
                    };
                    if len > 0 {
                        self.disk_selected = index.min(len - 1);
                    }
                }
            }
            TabId::Agents => {
                let len = self.flattened_agents().len();
                if len > 0 {
                    self.agent_selected = index.min(len - 1);
                }
            }
            TabId::JunkRadar => {
                let len = match self.radar_subview {
                    RadarSubView::Writers => self.filtered_writers().len(),
                    RadarSubView::Growth => self.filtered_growth().len(),
                    RadarSubView::Audit => self.filtered_audit_logs().len(),
                };
                if len > 0 {
                    self.radar_selected = index.min(len - 1);
                }
            }
            TabId::Tools => match self.tools_subview {
                ToolsSubView::Apps => {
                    let len = self.filtered_installed_apps().len();
                    if len > 0 {
                        self.tools_selected = index.min(len - 1);
                    }
                }
                ToolsSubView::Startup => {
                    let len = self.filtered_startup_entries().len();
                    if len > 0 {
                        self.tools_selected = index.min(len - 1);
                    }
                }
                ToolsSubView::Optimize => {
                    let len = self.filtered_optimizations().len();
                    if len > 0 {
                        self.tools_selected = index.min(len - 1);
                    }
                }
                ToolsSubView::Settings => {
                    self.settings_selected = index.min(SETTINGS_COUNT - 1);
                }
            },
            TabId::Monitor => {
                let len = self.filtered_top_processes().len();
                if len > 0 {
                    self.monitor_selected = index.min(len - 1);
                }
            }
            TabId::Logs => {
                let len = self.filtered_diagnostic_logs().len();
                if len > 0 {
                    self.logs_selected = index.min(len - 1);
                }
            }
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => {
                    let len = self.filtered_recovery_trash_items().len();
                    if len > 0 {
                        self.recovery_trash_selected = index.min(len - 1);
                    }
                }
                RecoverySubView::Snapshots => {
                    if self.recovery_snapshot_browsing.is_some() {
                        let has_parent = !self.recovery_snapshot_rel_path.as_os_str().is_empty();
                        let len = self.recovery_snapshot_entries.len() + usize::from(has_parent);
                        if len > 0 {
                            self.recovery_snapshot_entry_selected = index.min(len - 1);
                        }
                    } else {
                        let len = self.recovery_snapshots.len();
                        if len > 0 {
                            self.recovery_snapshot_selected = index.min(len - 1);
                        }
                    }
                }
                RecoverySubView::DeepScan => {
                    let cand_len = self.filtered_recovery_candidates().len();
                    if cand_len > 0 {
                        self.recovery_candidate_selected = index.min(cand_len - 1);
                    } else {
                        let drv_len = self.recovery_drives.len();
                        if drv_len > 0 {
                            self.recovery_drive_selected = index.min(drv_len - 1);
                        }
                    }
                }
                RecoverySubView::SessionsImaging => {
                    let len = self.recovery_sessions.len();
                    if len > 0 {
                        self.recovery_session_selected = index.min(len - 1);
                    }
                }
            },
            _ => {}
        }
    }

    fn switch_subview(&mut self, dir: isize) -> Vec<TuiEffect> {
        self.focus_pane = FocusPane::Master;
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
        let mut effects = Vec::new();
        match self.active_tab {
            TabId::Disk => {
                let order = [
                    DiskSubView::Tree,
                    DiskSubView::LargeOld,
                    DiskSubView::Duplicates,
                ];
                let idx = order
                    .iter()
                    .position(|&v| v == self.disk_subview)
                    .unwrap_or(0);
                self.disk_subview = order[shift_wrap(idx, dir, order.len())];
                self.disk_selected = 0;
                self.media_cursor = 0;
                if self.disk_subview == DiskSubView::Duplicates && self.broken_files.is_none() {
                    self.start_busy(BusyOp::DiskBrokenFiles, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                        root: self.paths.home.clone(),
                        check_bad_extensions: true,
                    }));
                }
            }
            TabId::JunkRadar => {
                let order = [
                    RadarSubView::Writers,
                    RadarSubView::Growth,
                    RadarSubView::Audit,
                ];
                let idx = order
                    .iter()
                    .position(|&v| v == self.radar_subview)
                    .unwrap_or(0);
                self.radar_subview = order[shift_wrap(idx, dir, order.len())];
                self.radar_selected = 0;
            }
            TabId::Tools => {
                let order = [
                    ToolsSubView::Apps,
                    ToolsSubView::Startup,
                    ToolsSubView::Optimize,
                    ToolsSubView::Settings,
                ];
                let idx = order
                    .iter()
                    .position(|&v| v == self.tools_subview)
                    .unwrap_or(0);
                self.tools_subview = order[shift_wrap(idx, dir, order.len())];
                self.tools_selected = 0;
            }
            TabId::Agents => {
                if let Some((path, has_children)) = self.selected_agent_tree_path()
                    && has_children
                {
                    if dir < 0 {
                        self.agent_tree_state.close(&path);
                    } else {
                        self.agent_tree_state.open(path);
                    }
                    self.mark_dirty_and_clamp_selections();
                }
            }
            TabId::Logs => {
                let order = [LogFilter::All, LogFilter::Errors, LogFilter::Warnings];
                let idx = order
                    .iter()
                    .position(|&f| f == self.log_filter)
                    .unwrap_or(0);
                self.log_filter = order[shift_wrap(idx, dir, order.len())];
                self.logs_selected = 0;
                self.mark_selection_dirty();
            }
            TabId::Recovery => {
                let order = [
                    RecoverySubView::TrashUndo,
                    RecoverySubView::Snapshots,
                    RecoverySubView::DeepScan,
                    RecoverySubView::SessionsImaging,
                ];
                let idx = order
                    .iter()
                    .position(|&v| v == self.recovery_subview)
                    .unwrap_or(0);
                self.recovery_subview = order[shift_wrap(idx, dir, order.len())];
                effects.extend(self.effects_for_recovery_subview());
            }
            _ => {}
        }
        effects
    }

    fn enter_current_item(&mut self) -> Vec<TuiEffect> {
        match self.active_tab {
            TabId::Dashboard => {
                let scan_label = tr(self.language, "status.scanning").to_string();
                match self.dashboard_action_selected {
                    0 => {
                        if let Some(report) = &self.smart_care_report
                            && !report.safe_clean_items.is_empty()
                        {
                            let safe_count = report.safe_clean_items.len();
                            let size_str = format_bytes(report.safe_reclaimable_bytes);
                            let skipped = report.skipped_non_safe_count;
                            let message = match self.language {
                                Language::En => format!(
                                    "Safely move {safe_count} Safe non-elevated item(s) ({size_str}) to Trash?\n{skipped} non-safe or elevated item(s) will remain untouched."
                                ),
                                Language::Vi => format!(
                                    "Chuyển an toàn {safe_count} mục An toàn không cần quyền quản trị ({size_str}) vào Thùng rác?\n{skipped} mục không an toàn hoặc cần quyền cao sẽ được giữ nguyên."
                                ),
                            };
                            self.confirm_modal = Some(ConfirmModal {
                                title: tr(self.language, "modal.confirm_smart_care_title")
                                    .to_string(),
                                message,
                                action: ConfirmAction::ApplySmartCareSafe,
                            });
                            Vec::new()
                        } else {
                            self.start_busy(BusyOp::SmartCareScan, Some(scan_label));
                            vec![TuiEffect::DispatchCore(CoreCommand::RunSmartCareScan)]
                        }
                    }
                    1 => {
                        self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                            profile: ScanProfile::Quick,
                            filter: None,
                            idle_days_override: None,
                            include_recent_projects: true,
                            sweep_days: None,
                        })]
                    }
                    2 => {
                        self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                            profile: ScanProfile::Dev,
                            filter: None,
                            idle_days_override: None,
                            include_recent_projects: true,
                            sweep_days: None,
                        })]
                    }
                    3 => {
                        self.active_tab = TabId::Disk;
                        self.focus_pane = FocusPane::Master;
                        self.inspector_scroll = 0;
                        self.inspector_max_scroll = None;
                        self.trigger_tab_scan()
                    }
                    4 => {
                        self.active_tab = TabId::Agents;
                        self.focus_pane = FocusPane::Master;
                        self.inspector_scroll = 0;
                        self.inspector_max_scroll = None;
                        self.trigger_tab_scan()
                    }
                    _ => Vec::new(),
                }
            }
            TabId::Disk if self.disk_subview == DiskSubView::Tree => {
                if self.disk_bar_mode {
                    let rows = self.disk_nested_bar_rows(12);
                    let idx = clamp_index(self.disk_selected, rows.len());
                    if let Some(row) = rows.get(idx) {
                        if row.depth == 0 {
                            if !self.disk_breadcrumb.is_empty() {
                                self.disk_breadcrumb.pop();
                                self.disk_selected = 0;
                            }
                        } else if row.is_dir {
                            let target_path = row.path.clone();
                            let mut trail = Vec::new();
                            if let Some(cur) = self.current_disk_node()
                                && find_relative_breadcrumb(cur, &target_path, &mut trail)
                            {
                                self.disk_breadcrumb.extend(trail);
                                self.disk_selected = 0;
                            }
                        }
                    }
                } else {
                    let has_parent = !self.disk_breadcrumb.is_empty();
                    let children = self.filtered_disk_children();
                    let total_len = if has_parent {
                        children.len() + 1
                    } else {
                        children.len()
                    };
                    let idx = clamp_index(self.disk_selected, total_len);
                    if has_parent && idx == 0 {
                        self.disk_breadcrumb.pop();
                        self.disk_selected = 0;
                    } else {
                        let child_idx = if has_parent { idx - 1 } else { idx };
                        if let Some(child) = children.get(child_idx)
                            && child.is_dir
                        {
                            let name = child.name.clone();
                            self.disk_breadcrumb.push(name);
                            self.disk_selected = 0;
                        }
                    }
                }
                Vec::new()
            }
            TabId::Disk
                if self.disk_subview == DiskSubView::Duplicates
                    && self.focus_pane == FocusPane::Master =>
            {
                if self.media_dupe_mode {
                    let rows = self.flattened_media_dupe_rows();
                    let idx = clamp_index(self.media_cursor, rows.len());
                    if let Some(MediaDupeListRow::GroupHeader { group_key, .. }) = rows.get(idx) {
                        if !self.collapsed_media_groups.remove(group_key) {
                            self.collapsed_media_groups.insert(group_key.clone());
                        }
                        self.mark_dirty_and_clamp_selections();
                    }
                } else {
                    let rows = self.flattened_dupe_rows();
                    let idx = clamp_index(self.disk_selected, rows.len());
                    if let Some(DupeListRow::GroupHeader { hash_hex, .. }) = rows.get(idx) {
                        if !self.expanded_dupe_groups.remove(hash_hex) {
                            self.expanded_dupe_groups.insert(hash_hex.clone());
                        }
                        self.mark_dirty_and_clamp_selections();
                    }
                }
                Vec::new()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Settings => {
                self.activate_selected_setting()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Startup => {
                self.toggle_selected_startup()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Optimize => {
                self.request_apply_selected_optimization();
                Vec::new()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Apps => {
                if let Some(app) = self.selected_installed_app().cloned() {
                    let (matched, _) = self.correlate_app_remnants(Some(&app));
                    let total_bytes: u64 = matched
                        .iter()
                        .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
                    let official_note =
                        official_uninstaller_warning(&app.name, Some(app.identifier.as_str()))
                            .map(|w| match self.language {
                                Language::En => format!("\n\nWARNING: {w}"),
                                Language::Vi => format!("\n\nCẢNH BÁO: {w}"),
                            })
                            .unwrap_or_default();
                    let message = if matched.is_empty() {
                        match self.language {
                            Language::En => format!(
                                "Scan and remove leftover remnants for `{}` ({})?{official_note}",
                                app.name, app.identifier
                            ),
                            Language::Vi => format!(
                                "Quét và chuyển dữ liệu thừa của `{}` ({}) vào Thùng rác?{official_note}",
                                app.name, app.identifier
                            ),
                        }
                    } else {
                        let paths_preview: Vec<String> = matched
                            .iter()
                            .take(4)
                            .map(|r| {
                                format!("  • {} ({})", r.path.display(), format_bytes(r.size_bytes))
                            })
                            .collect();
                        let extra = if matched.len() > 4 {
                            format!("\n  ... +{} more", matched.len() - 4)
                        } else {
                            String::new()
                        };
                        match self.language {
                            Language::En => format!(
                                "Move {} remnant(s) ({}) for `{}` to Trash?\n{}{extra}{official_note}",
                                matched.len(),
                                format_bytes(total_bytes),
                                app.name,
                                paths_preview.join("\n")
                            ),
                            Language::Vi => format!(
                                "Chuyển {} mục dữ liệu thừa ({}) của `{}` vào Thùng rác?\n{}{extra}{official_note}",
                                matched.len(),
                                format_bytes(total_bytes),
                                app.name,
                                paths_preview.join("\n")
                            ),
                        }
                    };
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message,
                        action: ConfirmAction::UninstallApp {
                            identifier: app.identifier,
                            remnants_only: true,
                        },
                    });
                }
                Vec::new()
            }
            TabId::Update => self.request_apply_update(),
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => self.apply_action(Action::RecoveryUndo),
                RecoverySubView::Snapshots => {
                    if let Some(snapshot_id) = self.recovery_snapshot_browsing.clone() {
                        let has_parent = !self.recovery_snapshot_rel_path.as_os_str().is_empty();
                        let idx = clamp_index(
                            self.recovery_snapshot_entry_selected,
                            self.recovery_snapshot_entries.len() + usize::from(has_parent),
                        );
                        if has_parent && idx == 0 {
                            let parent = self
                                .recovery_snapshot_rel_path
                                .parent()
                                .map(PathBuf::from)
                                .unwrap_or_default();
                            self.start_busy(BusyOp::RecoverySnapshotBrowse, None);
                            vec![TuiEffect::DispatchCore(CoreCommand::BrowseSnapshotDir {
                                snapshot_id,
                                rel_path: parent,
                            })]
                        } else {
                            let entry_idx = if has_parent { idx - 1 } else { idx };
                            if let Some(entry) = self.recovery_snapshot_entries.get(entry_idx)
                                && entry.is_dir
                            {
                                let rel_path = entry.rel_path.clone();
                                self.start_busy(BusyOp::RecoverySnapshotBrowse, None);
                                vec![TuiEffect::DispatchCore(CoreCommand::BrowseSnapshotDir {
                                    snapshot_id,
                                    rel_path,
                                })]
                            } else {
                                Vec::new()
                            }
                        }
                    } else if let Some(snap) = self.recovery_snapshots.get(clamp_index(
                        self.recovery_snapshot_selected,
                        self.recovery_snapshots.len(),
                    )) {
                        let snapshot_id = snap.id.clone();
                        self.start_busy(BusyOp::RecoverySnapshotBrowse, None);
                        vec![TuiEffect::DispatchCore(CoreCommand::BrowseSnapshotDir {
                            snapshot_id,
                            rel_path: PathBuf::new(),
                        })]
                    } else {
                        Vec::new()
                    }
                }
                RecoverySubView::DeepScan => {
                    let cand_len = self.filtered_recovery_candidates().len();
                    if cand_len > 0 {
                        self.apply_action(Action::RecoveryPreview)
                    } else if let Some(drive) = self.recovery_drives.get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    )) {
                        let source_path = drive.device_path.clone();
                        self.start_busy(BusyOp::RecoverySourceInspect, None);
                        vec![TuiEffect::DispatchCore(
                            CoreCommand::InspectRecoverySource { source_path },
                        )]
                    } else {
                        Vec::new()
                    }
                }
                RecoverySubView::SessionsImaging => {
                    if let Some(session) = self.recovery_sessions.get(clamp_index(
                        self.recovery_session_selected,
                        self.recovery_sessions.len(),
                    )) {
                        let session_id = session.id.clone();
                        self.start_busy(BusyOp::RecoverySessionLoad, None);
                        vec![TuiEffect::DispatchCore(CoreCommand::LoadRecoverySession {
                            session_id,
                            category: None,
                            recoverability: None,
                            search: None,
                            limit: 200,
                            offset: 0,
                        })]
                    } else {
                        Vec::new()
                    }
                }
            },
            _ => Vec::new(),
        }
    }

    fn toggle_current_selection(&mut self) -> Vec<TuiEffect> {
        match self.active_tab {
            TabId::Cleaner => {
                let items: Vec<CleanItem> = self.cleaner_items().into_iter().cloned().collect();
                let idx = clamp_index(self.cleaner_selected, items.len());
                if let Some(item) = items.get(idx) {
                    self.toggle_item_id(&item.id);
                }
                Vec::new()
            }
            TabId::DevCaches => {
                let items: Vec<CleanItem> = self.dev_items().into_iter().cloned().collect();
                let idx = clamp_index(self.dev_selected, items.len());
                if let Some(item) = items.get(idx) {
                    self.toggle_item_id(&item.id);
                }
                Vec::new()
            }
            TabId::Disk if self.disk_subview == DiskSubView::LargeOld => {
                let paths: Vec<PathBuf> = self
                    .filtered_large_files()
                    .into_iter()
                    .map(|e| e.path.clone())
                    .collect();
                let idx = clamp_index(self.disk_selected, paths.len());
                if let Some(path) = paths.get(idx)
                    && !self.selected_large_paths.remove(path)
                {
                    self.selected_large_paths.insert(path.clone());
                }
                Vec::new()
            }
            TabId::Disk if self.disk_subview == DiskSubView::Duplicates => {
                if self.focus_pane == FocusPane::Inspector {
                    let entries: Vec<PathBuf> = self
                        .hygiene_entries()
                        .into_iter()
                        .map(|(_, p)| p.clone())
                        .collect();
                    let total_hyg = self.hygiene_display_len();
                    let idx = clamp_index(self.hygiene_selected, total_hyg);
                    if let Some(path) = entries.get(idx) {
                        if !self.selected_hygiene_paths.remove(path) {
                            self.selected_hygiene_paths.insert(path.clone());
                        }
                    } else if total_hyg > 0 {
                        let msg = tr(self.language, "disk.hygiene_readonly_preview").to_string();
                        self.set_banner_only(StatusLevel::Info, msg.clone());
                        self.push_toast(StatusLevel::Info, "hygiene", msg);
                    }
                } else if self.media_dupe_mode {
                    let rows = self.flattened_media_dupe_rows();
                    let idx = clamp_index(self.media_cursor, rows.len());
                    if let Some(MediaDupeListRow::MediaFile { group_key, item }) = rows.get(idx)
                        && !self.media_selected.remove(&item.path)
                    {
                        if item.is_recommended_keep {
                            self.set_banner(
                                StatusLevel::Warning,
                                tr(self.language, "disk.media_keep_protected"),
                            );
                        } else {
                            let unselected_in_group = self
                                .media_duplicates
                                .as_ref()
                                .and_then(|r| r.groups.iter().find(|g| g.group_key == *group_key))
                                .map(|g| {
                                    g.items
                                        .iter()
                                        .filter(|it| !self.media_selected.contains(&it.path))
                                        .count()
                                })
                                .unwrap_or(0);
                            if unselected_in_group <= 1 {
                                self.set_banner(
                                    StatusLevel::Warning,
                                    tr(self.language, "disk.dupe_keep_one_warn"),
                                );
                            } else {
                                self.media_selected.insert(item.path.clone());
                            }
                        }
                    }
                } else {
                    let rows = self.flattened_dupe_rows();
                    let idx = clamp_index(self.disk_selected, rows.len());
                    if let Some(DupeListRow::FileCopy { hash_hex, path, .. }) = rows.get(idx)
                        && !self.selected_dupe_paths.remove(path)
                    {
                        let unselected_in_group = self
                            .duplicates
                            .as_ref()
                            .and_then(|r| r.groups.iter().find(|g| g.hash_hex == *hash_hex))
                            .map(|g| {
                                g.paths
                                    .iter()
                                    .filter(|p| !self.selected_dupe_paths.contains(*p))
                                    .count()
                            })
                            .unwrap_or(0);
                        if unselected_in_group <= 1 {
                            self.set_banner(
                                StatusLevel::Warning,
                                tr(self.language, "disk.dupe_keep_one_warn"),
                            );
                        } else {
                            self.selected_dupe_paths.insert(path.clone());
                        }
                    }
                }
                Vec::new()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Startup => {
                self.toggle_selected_startup()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Optimize => {
                self.request_apply_selected_optimization();
                Vec::new()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Settings => {
                self.activate_selected_setting()
            }
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => {
                    let filtered = self.filtered_recovery_trash_items();
                    let idx = clamp_index(self.recovery_trash_selected, filtered.len());
                    if let Some(item) = filtered.get(idx) {
                        let id = item.id.clone();
                        if !self.recovery_selected_trash_ids.remove(&id) {
                            self.recovery_selected_trash_ids.insert(id);
                        }
                    }
                    Vec::new()
                }
                RecoverySubView::Snapshots => {
                    if self.recovery_snapshot_browsing.is_some() {
                        let has_parent = !self.recovery_snapshot_rel_path.as_os_str().is_empty();
                        let idx = clamp_index(
                            self.recovery_snapshot_entry_selected,
                            self.recovery_snapshot_entries.len() + usize::from(has_parent),
                        );
                        if !(has_parent && idx == 0) {
                            let entry_idx = if has_parent { idx - 1 } else { idx };
                            if let Some(entry) = self.recovery_snapshot_entries.get(entry_idx) {
                                let p = entry.rel_path.clone();
                                if !self.recovery_selected_snapshot_paths.remove(&p) {
                                    self.recovery_selected_snapshot_paths.insert(p);
                                }
                            }
                        }
                    }
                    Vec::new()
                }
                RecoverySubView::DeepScan => {
                    let filtered = self.filtered_recovery_candidates();
                    let idx = clamp_index(self.recovery_candidate_selected, filtered.len());
                    if let Some(cand) = filtered.get(idx) {
                        let id = cand.id;
                        if !self.recovery_selected_candidate_ids.remove(&id) {
                            self.recovery_selected_candidate_ids.insert(id);
                        }
                    }
                    Vec::new()
                }
                RecoverySubView::SessionsImaging => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    fn select_item_id(&mut self, id: &str) {
        for conflict in conflicting_prune_item_ids(id) {
            self.selected_item_ids.remove(*conflict);
        }
        self.selected_item_ids.insert(id.to_string());
    }

    fn toggle_item_id(&mut self, id: &str) {
        if !self.selected_item_ids.remove(id) {
            self.select_item_id(id);
        }
    }

    fn request_apply_update(&mut self) -> Vec<TuiEffect> {
        let Some(check) = &self.update_check else {
            self.update_manual_recheck = false;
            let label = tr(self.language, "update.checking").to_string();
            self.start_busy(BusyOp::UpdateCheck, Some(label));
            return vec![TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
                repo: DEFAULT_UPDATE_REPO.to_string(),
                target_package: UpdatePackage::Cli,
                force: false,
            })];
        };

        if !check.update_available {
            self.set_banner(StatusLevel::Info, tr(self.language, "update.up_to_date"));
            return Vec::new();
        }

        let cur = check.current_version.trim_start_matches(['v', 'V']);
        let lat = check.latest_version.trim_start_matches(['v', 'V']);
        let asset_line = check
            .asset_name
            .as_deref()
            .unwrap_or("(auto-detected release archive)");
        let sha_note = tr(self.language, "update.sha256_verified_note");
        let message = match self.language {
            Language::En => {
                format!("Upgrade broomie v{cur} → v{lat}?\n\nAsset: {asset_line}\n{sha_note}")
            }
            Language::Vi => {
                format!("Nâng cấp broomie v{cur} → v{lat}?\n\nGói tải: {asset_line}\n{sha_note}")
            }
        };
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "update.apply_confirm_title").to_string(),
            message,
            action: ConfirmAction::ApplyUpdate,
        });
        Vec::new()
    }

    fn toggle_selected_startup(&mut self) -> Vec<TuiEffect> {
        let entries = self.filtered_startup_entries();
        let idx = clamp_index(self.tools_selected, entries.len());
        if let Some(entry) = entries.get(idx).map(|e| (*e).clone()) {
            let next_enabled = !entry.enabled;
            return vec![TuiEffect::DispatchCore(CoreCommand::SetStartupEnabled {
                entry,
                enabled: next_enabled,
            })];
        }
        Vec::new()
    }

    fn format_optimization_command_preview(
        &self,
        program: &str,
        args: &[String],
        requires_elevation: Option<&ElevationPlan>,
    ) -> String {
        if let Some(plan) = requires_elevation
            && self.profile.privilege == PrivilegeLevel::User
        {
            return plan.display_command();
        }
        if args.is_empty() {
            program.to_string()
        } else {
            format!("{program} {}", args.join(" "))
        }
    }

    fn optimization_clipboard_text(&self, rec: &OptimizationRecommendation) -> String {
        match &rec.action {
            OptimizationAction::Command {
                program,
                args,
                requires_elevation,
            } => {
                self.format_optimization_command_preview(program, args, requires_elevation.as_ref())
            }
            OptimizationAction::Advisory {
                manual_steps,
                docs_hint,
            } => {
                let mut lines: Vec<String> = manual_steps
                    .iter()
                    .enumerate()
                    .map(|(i, s)| format!("{}. {s}", i + 1))
                    .collect();
                if let Some(hint) = docs_hint {
                    lines.push(format!("{}: {hint}", tr(self.language, "opt.docs_hint")));
                }
                lines.join("\n")
            }
        }
    }

    fn request_apply_selected_optimization(&mut self) {
        let Some(rec) = self.selected_optimization().cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "opt.no_selection"));
            return;
        };
        match &rec.action {
            OptimizationAction::Command {
                program,
                args,
                requires_elevation,
            } => {
                let cmd_preview = self.format_optimization_command_preview(
                    program,
                    args,
                    requires_elevation.as_ref(),
                );
                let message = format!(
                    "{}\n\n{}: {}\n{}: {}\n{}: {}",
                    rec.title,
                    tr(self.language, "opt.why_it_matters"),
                    rec.summary.why_it_matters,
                    tr(self.language, "opt.expected_outcome"),
                    rec.summary.expected_outcome,
                    tr(self.language, "opt.command"),
                    cmd_preview,
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "modal.confirm_opt_title").to_string(),
                    message,
                    action: ConfirmAction::ApplyOptimization(Box::new(rec)),
                });
            }
            OptimizationAction::Advisory { .. } => {
                let msg = tr(self.language, "opt.advisory_toast").to_string();
                self.set_banner_only(StatusLevel::Info, msg.clone());
                self.push_toast(StatusLevel::Info, "optimize", msg);
            }
        }
    }

    fn copy_selected_optimization(&mut self) -> Vec<TuiEffect> {
        let Some(rec) = self.selected_optimization().cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "opt.no_selection"));
            return Vec::new();
        };
        let text = self.optimization_clipboard_text(&rec);
        vec![TuiEffect::CopyClipboard(text)]
    }

    fn activate_selected_setting(&mut self) -> Vec<TuiEffect> {
        match self.settings_selected {
            0 => {
                self.theme_kind = next_theme(self.theme_kind);
                self.config.theme = self.theme_kind;
                self.config_dirty = true;
            }
            1 => {
                self.language = next_language(self.language);
                self.config.lang = self.language;
                self.config_dirty = true;
            }
            2 => {
                self.config.idle_days = match self.config.idle_days {
                    7 => 14,
                    14 => 30,
                    30 => 60,
                    _ => 7,
                };
                self.config_dirty = true;
            }
            3 => {
                self.icon_set = next_icon_set(self.icon_set);
                self.config.icon_set = self.icon_set;
                self.config_dirty = true;
            }
            4 => {
                self.config.default_profile = match self.config.default_profile {
                    ScanProfile::Quick => ScanProfile::Dev,
                    ScanProfile::Dev => ScanProfile::Deep,
                    ScanProfile::Deep => ScanProfile::Quick,
                };
                self.config_dirty = true;
            }
            5 => {
                let cpu = self.config.runaway_cpu_percent.round() as u32;
                self.config.runaway_cpu_percent = match cpu {
                    70 => 80.0,
                    80 => 90.0,
                    90 => 95.0,
                    _ => 70.0,
                };
                self.config_dirty = true;
            }
            6 => {
                self.config.runaway_rss_mb = match self.config.runaway_rss_mb {
                    1024 => 2048,
                    2048 => 4096,
                    4096 => 8192,
                    _ => 1024,
                };
                self.config_dirty = true;
            }
            7 => {
                self.config.radar_interval_minutes = match self.config.radar_interval_minutes {
                    15 => 30,
                    30 => 60,
                    60 => 120,
                    _ => 15,
                };
                self.config_dirty = true;
            }
            8 => return self.toggle_auto_start(),
            9 => {
                self.config.daemon_auto_start = !self.config.daemon_auto_start;
                self.config_dirty = true;
            }
            10 => {
                self.config.daemon_idle_timeout_secs = match self.config.daemon_idle_timeout_secs {
                    60 => 300,
                    300 => 900,
                    900 => 0,
                    _ => 60,
                };
                self.config_dirty = true;
            }
            11 | 12 => {
                self.set_banner(
                    StatusLevel::Info,
                    tr(self.language, "status.settings_readonly"),
                );
            }
            _ => {}
        }
        Vec::new()
    }

    fn toggle_auto_start(&mut self) -> Vec<TuiEffect> {
        let currently_enabled = self
            .auto_start_status
            .as_ref()
            .map_or(self.config.start_with_system, |s| s.enabled);
        let mode = if !currently_enabled {
            AutoStartMode::Daemon
        } else {
            self.auto_start_status
                .as_ref()
                .map_or(AutoStartMode::Daemon, |s| s.mode)
        };
        self.auto_start_toggle_pending = true;
        let label = tr(self.language, "status.autostart_updating").to_string();
        self.start_busy(BusyOp::AutoStartSet, Some(label));
        vec![TuiEffect::DispatchCore(CoreCommand::SetAutoStart {
            enabled: !currently_enabled,
            mode,
        })]
    }

    fn select_safe_items(&mut self) {
        let scoped: Vec<CleanItem> = match self.active_tab {
            TabId::DevCaches => self.dev_items().into_iter().cloned().collect(),
            TabId::Cleaner => self.cleaner_items().into_iter().cloned().collect(),
            _ => {
                let Some(summary) = &self.scan_summary else {
                    return;
                };
                summary.items.clone()
            }
        };
        let before = self.selected_item_ids.len();
        let mut to_select = Vec::new();
        for item in &scoped {
            if item.requires_elevation.is_some() || !item.active_pids.is_empty() {
                continue;
            }
            // Do not silently override an explicit Full Prune selection (docker/podman)
            let conflicts_with_selected = conflicting_prune_item_ids(&item.id)
                .iter()
                .any(|c| self.selected_item_ids.contains(*c));
            if conflicts_with_selected {
                continue;
            }
            let safe_dev = matches!(
                item.activity,
                Some(ProjectActivityStatus::Stale { .. }) | None
            );
            if (item.risk == RiskLevel::Safe
                || (item.category == CleanerCategory::DevProject && safe_dev))
                && !matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
            {
                to_select.push(item.id.clone());
            }
        }
        for id in to_select {
            // Re-check conflict in case a prior item in the same batch selected a conflicting ID
            let conflicts = conflicting_prune_item_ids(&id)
                .iter()
                .any(|c| self.selected_item_ids.contains(*c));
            if !conflicts {
                self.select_item_id(&id);
            }
        }
        let added = self.selected_item_ids.len().saturating_sub(before);
        let msg = match self.language {
            Language::En => format!("Selected {added} safe/stale items."),
            Language::Vi => format!("Đã chọn {added} mục an toàn/cũ."),
        };
        self.set_banner(StatusLevel::Success, msg);
    }

    fn focused_clean_item(&self) -> Option<&CleanItem> {
        match self.active_tab {
            TabId::Cleaner => {
                let items = self.cleaner_items();
                items
                    .get(clamp_index(self.cleaner_selected, items.len()))
                    .copied()
            }
            TabId::DevCaches => {
                let items = self.dev_items();
                items
                    .get(clamp_index(self.dev_selected, items.len()))
                    .copied()
            }
            _ => None,
        }
    }

    fn can_password_elevate_items(&self, items: &[CleanItem]) -> bool {
        self.profile.supports_password_elevation()
            && items
                .iter()
                .filter_map(|i| i.requires_elevation.as_ref())
                .all(|p| p.sudo_stdin_command().is_some())
    }

    fn handle_elevation_submit_error(&mut self, msg: &str) {
        if let Some(modal) = &mut self.elevation_modal
            && modal.submitting
        {
            modal.submitting = false;
            modal.password.zeroize();
            modal.error_message = Some(msg.to_string());
            modal.entering_password = modal.password_supported;
        }
    }

    fn selected_items_for_active_clean_tab(&self) -> Vec<CleanItem> {
        match self.active_tab {
            TabId::Dashboard => self
                .scan_summary
                .as_ref()
                .map(|s| {
                    s.items
                        .iter()
                        .filter(|i| self.selected_item_ids.contains(&i.id))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default(),
            TabId::DevCaches => self
                .dev_items()
                .into_iter()
                .filter(|i| self.selected_item_ids.contains(&i.id))
                .cloned()
                .collect(),
            TabId::Cleaner => self
                .cleaner_items()
                .into_iter()
                .filter(|i| self.selected_item_ids.contains(&i.id))
                .cloned()
                .collect(),
            _ => Vec::new(),
        }
    }

    fn selected_large_file_clean_items(&self) -> Vec<CleanItem> {
        self.large_files
            .iter()
            .filter(|e| self.selected_large_paths.contains(&e.path))
            .map(|e| {
                let file_name = e
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| e.path.display().to_string());
                CleanItem {
                    id: format!("disk.large:{}", e.path.display()),
                    cleaner_id: "disk.large".to_string(),
                    label: file_name,
                    path: e.path.clone(),
                    allowed_root: e.path.parent().map(std::path::Path::to_path_buf),
                    size_bytes: e.size_bytes,
                    file_count: 1,
                    category: CleanerCategory::System,
                    risk: RiskLevel::Moderate,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: Some(format!("Modified at {}", e.modified_at.to_rfc3339())),
                }
            })
            .collect()
    }

    fn selected_dupes_and_hygiene_clean_items(&self) -> Vec<CleanItem> {
        let mut items = Vec::new();
        if self.media_dupe_mode {
            if let Some(report) = &self.media_duplicates {
                for g in &report.groups {
                    for item in &g.items {
                        if !item.is_recommended_keep && self.media_selected.contains(&item.path) {
                            items.push(clean_item_from_duplicate_path(
                                &item.path,
                                item.size_bytes,
                                &g.group_key,
                            ));
                        }
                    }
                }
            }
        } else if let Some(report) = &self.duplicates {
            for g in &report.groups {
                for p in &g.paths {
                    if self.selected_dupe_paths.contains(p) {
                        items.push(clean_item_from_duplicate_path(p, g.file_size, &g.hash_hex));
                    }
                }
            }
        }
        if let Some(hyg) = &self.hygiene {
            for p in &hyg.empty_dirs {
                if self.selected_hygiene_paths.contains(p) {
                    items.push(clean_item_from_hygiene_path(p, false));
                }
            }
            for p in &hyg.broken_symlinks {
                if self.selected_hygiene_paths.contains(p) {
                    items.push(clean_item_from_hygiene_path(p, true));
                }
            }
        }
        items
    }

    /// Copies `cmd` using the provided clipboard writer, falling back to an in-TUI status banner
    /// with the copyable command on headless / display-less systems.
    pub fn copy_elevation_cmd_with<F>(&mut self, cmd: &str, copier: F)
    where
        F: FnOnce(&str) -> Result<(), TuiError>,
    {
        match copier(cmd) {
            Ok(()) => {
                self.set_banner(
                    StatusLevel::Success,
                    format!("{} ({cmd})", tr(self.language, "status.clipboard_ok")),
                );
            }
            Err(_) => {
                self.set_banner(
                    StatusLevel::Warning,
                    format!("{}{cmd}", tr(self.language, "status.clipboard_fallback")),
                );
            }
        }
    }
}

fn find_relative_breadcrumb(
    node: &DiskTreeNode,
    target_path: &std::path::Path,
    trail: &mut Vec<String>,
) -> bool {
    if node.path == target_path {
        return true;
    }
    for child in &node.children {
        if child.is_dir {
            trail.push(child.name.clone());
            if find_relative_breadcrumb(child, target_path, trail) {
                return true;
            }
            trail.pop();
        }
    }
    false
}

/// Returns `true` if `node` or any of its descendants matches the lowercased filter `needle`.
pub(crate) fn agent_node_or_descendant_matches(node: &AgentNode, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let self_matches = node.name.to_ascii_lowercase().contains(needle)
        || node.harness_id.to_ascii_lowercase().contains(needle);
    self_matches
        || node
            .children
            .iter()
            .any(|child| agent_node_or_descendant_matches(child, needle))
}

fn sync_agent_tree_open_state(
    tree_state: &mut TreeState<u32>,
    seen_paths: &mut HashSet<Vec<u32>>,
    roots: &[AgentNode],
) {
    fn collect_parent_paths(
        nodes: &[AgentNode],
        prefix: &[u32],
        live: &mut HashSet<Vec<u32>>,
        ordered: &mut Vec<Vec<u32>>,
    ) {
        for node in nodes {
            if !node.children.is_empty() {
                let mut path = prefix.to_vec();
                path.push(node.pid);
                if live.insert(path.clone()) {
                    ordered.push(path.clone());
                }
                collect_parent_paths(&node.children, &path, live, ordered);
            }
        }
    }

    let mut live_paths = HashSet::new();
    let mut ordered_paths = Vec::new();
    collect_parent_paths(roots, &[], &mut live_paths, &mut ordered_paths);
    seen_paths.retain(|p| live_paths.contains(p));
    for path in ordered_paths {
        if seen_paths.insert(path.clone()) {
            tree_state.open(path);
        }
    }
}

fn app_matches_remnant(app: &InstalledApp, remnant: &AppRemnant) -> bool {
    let r_name = remnant.app_name.trim().to_ascii_lowercase();
    if r_name.is_empty() {
        return false;
    }
    let app_name = app.name.trim().to_ascii_lowercase();
    let app_id = app.identifier.trim().to_ascii_lowercase();
    if r_name == app_name || r_name == app_id {
        return true;
    }
    if r_name.len() >= 3 && (app_name.contains(&r_name) || app_id.contains(&r_name)) {
        return true;
    }
    if app_name.len() >= 3 && r_name.contains(&app_name) {
        return true;
    }
    if app_id.len() >= 3 && r_name.contains(&app_id) {
        return true;
    }
    if let Some(last_seg) = app_id.rsplit('.').next()
        && last_seg.len() >= 3
        && (r_name == last_seg || r_name.contains(last_seg) || last_seg.contains(&r_name))
    {
        return true;
    }
    false
}

fn push_bounded(buf: &mut Vec<u64>, val: u64, cap: usize) {
    if buf.len() >= cap {
        buf.remove(0);
    }
    buf.push(val);
}

fn clamp_index(idx: usize, len: usize) -> usize {
    if len == 0 { 0 } else { idx.min(len - 1) }
}

fn rect_contains(rect: Rect, col: u16, row: u16) -> bool {
    col >= rect.x
        && col < rect.x.saturating_add(rect.width)
        && row >= rect.y
        && row < rect.y.saturating_add(rect.height)
}

fn compute_dedup_scan_totals(items: &[CleanItem], selected_ids: &HashSet<String>) -> (u64, u64) {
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
        .filter(|i| selected_ids.contains(&i.id) && !covered_ids.contains(i.id.as_str()))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    (total_bytes, selected_bytes)
}

fn shift_index(cur: usize, delta: isize, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    if delta < 0 {
        cur.saturating_sub(delta.unsigned_abs())
    } else {
        (cur.saturating_add(delta as usize)).min(len - 1)
    }
}

fn shift_wrap(cur: usize, delta: isize, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let m = len as isize;
    (((cur as isize + delta) % m) + m) as usize % len
}

fn check_display_available() -> Result<(), TuiError> {
    #[cfg(target_os = "linux")]
    {
        let has_display = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if !has_display {
            return Err(TuiError::Clipboard(
                "headless session (DISPLAY and WAYLAND_DISPLAY unset)".to_string(),
            ));
        }
    }
    Ok(())
}

/// Attempts to copy `text` into the OS clipboard, failing cleanly when headless (e.g. missing
/// `DISPLAY` and `WAYLAND_DISPLAY` on Linux).
pub fn copy_to_clipboard(text: &str) -> Result<(), TuiError> {
    check_display_available()?;

    let mut clipboard =
        arboard::Clipboard::new().map_err(|e| TuiError::Clipboard(e.to_string()))?;
    clipboard
        .set_text(text.to_string())
        .map_err(|e| TuiError::Clipboard(e.to_string()))?;
    Ok(())
}

struct ClipboardResult {
    cmd: String,
    result: Result<(), TuiError>,
}

/// Persistent off-UI-thread clipboard worker keeping the `arboard::Clipboard` instance alive
/// for the lifetime of the TUI so X11/Wayland clipboard ownership persists without blocking `select!`.
struct PersistentClipboard {
    tx: mpsc::UnboundedSender<String>,
}

impl PersistentClipboard {
    fn spawn(res_tx: mpsc::Sender<ClipboardResult>) -> Result<Self, TuiError> {
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        std::thread::Builder::new()
            .name("broomie-tui-clipboard".to_string())
            .spawn(move || {
                let mut cached_clipboard: Option<arboard::Clipboard> = None;
                while let Some(cmd) = rx.blocking_recv() {
                    let result = (|| -> Result<(), TuiError> {
                        check_display_available()?;
                        if cached_clipboard.is_none() {
                            cached_clipboard = Some(
                                arboard::Clipboard::new()
                                    .map_err(|e| TuiError::Clipboard(e.to_string()))?,
                            );
                        }
                        if let Some(cb) = cached_clipboard.as_mut()
                            && let Err(err) = cb.set_text(cmd.clone())
                        {
                            cached_clipboard = None;
                            return Err(TuiError::Clipboard(err.to_string()));
                        }
                        Ok(())
                    })();
                    if res_tx
                        .blocking_send(ClipboardResult { cmd, result })
                        .is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self { tx })
    }

    fn copy_async(&self, text: String) {
        if let Err(err) = self.tx.send(text) {
            tracing::debug!(%err, "clipboard worker channel closed");
        }
    }
}

/// Pure render entry point for `broomie-tui` — directly testable via `ratatui::backend::TestBackend`.
pub fn render_app(frame: &mut Frame<'_>, state: &mut AppState) {
    state.clamp_selections();
    let full = frame.area();
    let palette = state.palette();
    let tier = LayoutTier::from_width(full.width);
    state.last_layout_tier = tier;
    state.last_terminal_width = full.width;
    if state.focus_pane == FocusPane::Inspector && !state.active_view_has_inspector() {
        state.focus_pane = FocusPane::Master;
        state.inspector_scroll = 0;
    }
    state.inspector_max_scroll = None;
    if !state.show_help {
        state.help_max_scroll = None;
    }

    // Paint base background
    frame.render_widget(
        ratatui::widgets::Block::default().style(palette.base_style()),
        full,
    );

    state.tab_bar_areas.clear();
    state.list_body_area = Rect::default();
    state.hygiene_body_area = Rect::default();
    state.hygiene_row_map.clear();
    state.subview_bar_areas.clear();
    state.dashboard_action_areas.clear();
    state.disk_breadcrumb_areas.clear();

    if tier.is_rail() {
        let vertical = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(4), Constraint::Length(2)])
            .split(full);
        let main_cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(22), Constraint::Min(20)])
            .split(vertical[0]);

        mini_hud::render_left_rail(frame, main_cols[0], state);
        state.content_area = main_cols[1];
        render_active_tab(frame, main_cols[1], state);
        mini_hud::render_footer(frame, vertical[1], state);
    } else {
        let vertical = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Min(4),
                Constraint::Length(2),
            ])
            .split(full);

        mini_hud::render_top_header(frame, vertical[0], state);
        state.content_area = vertical[1];
        render_active_tab(frame, vertical[1], state);
        mini_hud::render_footer(frame, vertical[2], state);
    }

    modals::render_active_overlays(frame, full, state);

    let modal_open = state.show_help
        || state.command_palette.is_some()
        || state.elevation_modal.is_some()
        || state.confirm_modal.is_some();
    if !modal_open {
        toasts::render_toasts(frame, full, state);
    } else {
        state.toast_areas.clear();
    }
}

fn render_active_tab(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    match state.active_tab {
        TabId::Dashboard => views::dashboard::render(frame, area, state),
        TabId::Cleaner => views::cleaner::render(frame, area, state),
        TabId::DevCaches => views::dev_caches::render(frame, area, state),
        TabId::Disk => views::disk::render(frame, area, state),
        TabId::Monitor => views::monitor::render(frame, area, state),
        TabId::Agents => views::agents::render(frame, area, state),
        TabId::JunkRadar => views::junk_radar::render(frame, area, state),
        TabId::Tools => views::tools::render(frame, area, state),
        TabId::Logs => views::logs::render(frame, area, state),
        TabId::Update => views::update::render(frame, area, state),
        TabId::Recovery => views::recovery::render(frame, area, state),
    }
}

/// Terminal raw-mode / alternate-screen / mouse-capture operations abstracted for unit testing.
pub trait TerminalOps {
    fn enter(&mut self) -> Result<(), TuiError>;
    fn leave(&mut self) -> Result<(), TuiError>;
}

/// Real `crossterm` terminal operations for interactive TTY execution.
#[derive(Debug, Default)]
pub struct CrosstermTerminalOps;

impl TerminalOps for CrosstermTerminalOps {
    fn enter(&mut self) -> Result<(), TuiError> {
        enable_raw_mode()?;
        let mut stdout = std::io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen, EnableMouseCapture, Hide)
            .and_then(|()| stdout.flush())
        {
            if let Err(disable_err) = disable_raw_mode() {
                tracing::debug!(%disable_err, "failed to disable raw mode after enter failure");
            }
            return Err(err.into());
        }
        Ok(())
    }

    fn leave(&mut self) -> Result<(), TuiError> {
        restore_crossterm_terminal();
        Ok(())
    }
}

fn restore_crossterm_terminal() {
    if let Err(err) = disable_raw_mode() {
        tracing::debug!(%err, "failed to disable raw mode during terminal restore");
    }
    let mut stdout = std::io::stdout();
    if let Err(err) = execute!(stdout, Show, DisableMouseCapture, LeaveAlternateScreen) {
        tracing::debug!(%err, "failed to leave alternate screen during terminal restore");
    }
    if let Err(err) = stdout.flush() {
        tracing::debug!(%err, "failed to flush stdout during terminal restore");
    }
}

fn set_panic_guard_owner(thread_id: Option<std::thread::ThreadId>) {
    let mut owner = GUARD_OWNER_THREAD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *owner = thread_id;
}

fn claim_panic_restore_for_thread(panicking_thread: std::thread::ThreadId) -> bool {
    if !GUARD_PANIC_ACTIVE.load(Ordering::SeqCst) {
        return false;
    }
    let owner_matches = {
        let owner = GUARD_OWNER_THREAD
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *owner == Some(panicking_thread)
    };
    if !owner_matches {
        return false;
    }
    if GUARD_PANIC_ACTIVE.swap(false, Ordering::SeqCst) {
        set_panic_guard_owner(None);
        true
    } else {
        false
    }
}

fn ensure_panic_hook_installed() {
    PANIC_HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if claim_panic_restore_for_thread(std::thread::current().id()) {
                restore_crossterm_terminal();
            }
            prev(info);
        }));
    });
}

/// RAII guard ensuring raw mode, alternate screen, mouse capture, and cursor visibility
/// are cleanly restored on normal drop, error, panic, and elevation suspend/resume.
pub struct TerminalGuard<O: TerminalOps = CrosstermTerminalOps> {
    ops: O,
    active: bool,
    install_global_panic_flag: bool,
}

impl TerminalGuard<CrosstermTerminalOps> {
    /// Enters raw mode, alternate screen, and mouse capture on stdout, installing a panic-restore hook.
    pub fn enter() -> Result<Self, TuiError> {
        Self::enter_with(CrosstermTerminalOps, true)
    }
}

impl<O: TerminalOps> TerminalGuard<O> {
    /// Enters terminal mode using the supplied [`TerminalOps`] implementation.
    pub fn enter_with(mut ops: O, install_panic_hook: bool) -> Result<Self, TuiError> {
        if install_panic_hook {
            ensure_panic_hook_installed();
        }
        ops.enter()?;
        if install_panic_hook {
            set_panic_guard_owner(Some(std::thread::current().id()));
            GUARD_PANIC_ACTIVE.store(true, Ordering::SeqCst);
        }
        Ok(Self {
            ops,
            active: true,
            install_global_panic_flag: install_panic_hook,
        })
    }

    /// Returns `true` if raw/alternate-screen mode is currently active.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Returns a shared reference to the underlying [`TerminalOps`].
    pub fn ops(&self) -> &O {
        &self.ops
    }

    /// Leaves raw/alternate-screen mode temporarily (e.g. before running `sudo`).
    pub fn suspend(&mut self) -> Result<(), TuiError> {
        if self.active {
            self.ops.leave()?;
            self.active = false;
            if self.install_global_panic_flag {
                GUARD_PANIC_ACTIVE.store(false, Ordering::SeqCst);
                set_panic_guard_owner(None);
            }
        }
        Ok(())
    }

    /// Re-enters raw/alternate-screen mode after an external command finishes.
    pub fn resume(&mut self) -> Result<(), TuiError> {
        if !self.active {
            self.ops.enter()?;
            self.active = true;
            if self.install_global_panic_flag {
                set_panic_guard_owner(Some(std::thread::current().id()));
                GUARD_PANIC_ACTIVE.store(true, Ordering::SeqCst);
            }
        }
        Ok(())
    }

    /// Restores terminal state cleanly (idempotent).
    pub fn restore(&mut self) {
        if self.active {
            if let Err(err) = self.ops.leave() {
                tracing::debug!(%err, "terminal restore failed");
            }
            self.active = false;
            if self.install_global_panic_flag {
                GUARD_PANIC_ACTIVE.store(false, Ordering::SeqCst);
                set_panic_guard_owner(None);
            }
        }
    }
}

impl<O: TerminalOps> Drop for TerminalGuard<O> {
    fn drop(&mut self) {
        self.restore();
    }
}

struct ElevationRunResult {
    succeeded: bool,
    summary_msg: String,
}

async fn suspend_for_elevation_outcome_with_async_runner<O, F, Fut>(
    guard: &mut TerminalGuard<O>,
    backend: &Arc<dyn CoreBackend>,
    item: &CleanItem,
    plan: &ElevationPlan,
    runner: F,
) -> Result<ElevationRunResult, TuiError>
where
    O: TerminalOps,
    F: FnOnce(ElevationPlan) -> Fut,
    Fut: std::future::Future<Output = Result<bool, String>>,
{
    guard.suspend()?;
    let run_res = runner(plan.clone()).await;
    let resume_res = guard.resume();

    let (succeeded, outcome, err_opt, summary_msg) = match run_res {
        Ok(true) => (
            true,
            "Deleted".to_string(),
            None,
            format!("Elevated command succeeded: {}", plan.display_command()),
        ),
        Ok(false) => {
            let msg = format!(
                "Elevated command exited non-zero: {}",
                plan.display_command()
            );
            (false, "Failed".to_string(), Some(msg.clone()), msg)
        }
        Err(err) => {
            let msg = format!("Failed to launch elevated command: {err}");
            (false, "Failed".to_string(), Some(msg.clone()), msg)
        }
    };

    let (tx, _rx) = mpsc::channel(4);
    let cancel = CancellationToken::new();
    let audit_res = backend
        .execute(
            CoreCommand::RecordElevatedAudit {
                item: item.clone(),
                outcome,
                error: err_opt,
            },
            tx,
            cancel,
        )
        .await;

    resume_res?;
    audit_res?;
    Ok(ElevationRunResult {
        succeeded,
        summary_msg,
    })
}

async fn run_interactive_elevated_command(plan: ElevationPlan) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || {
        println!(
            "\n[broomie] Running elevated command: {}\n",
            plan.display_command()
        );
        std::process::Command::new(&plan.command)
            .args(&plan.args)
            .status()
            .map(|st| st.success())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("elevated command task failed: {e}"))?
}

/// Suspends the TUI cleanly, executes an elevated command via `runner`, records the outcome
/// with [`CoreCommand::RecordElevatedAudit`], and restores the TUI raw/alternate screen.
pub async fn suspend_for_elevation_with_runner<O, F>(
    guard: &mut TerminalGuard<O>,
    backend: &Arc<dyn CoreBackend>,
    item: &CleanItem,
    plan: &ElevationPlan,
    runner: F,
) -> Result<String, TuiError>
where
    O: TerminalOps,
    F: FnOnce(&ElevationPlan) -> Result<bool, String>,
{
    suspend_for_elevation_outcome_with_async_runner(guard, backend, item, plan, |p| async move {
        runner(&p)
    })
    .await
    .map(|r| r.summary_msg)
}

/// Suspends the TUI cleanly to run `plan` interactively (`sudo`, `pkexec`, `osascript`, etc.),
/// logs the audit entry, and resumes the TUI.
pub async fn suspend_for_elevation(
    guard: &mut TerminalGuard<CrosstermTerminalOps>,
    backend: &Arc<dyn CoreBackend>,
    item: &CleanItem,
    plan: &ElevationPlan,
) -> Result<String, TuiError> {
    suspend_for_elevation_outcome_with_async_runner(
        guard,
        backend,
        item,
        plan,
        run_interactive_elevated_command,
    )
    .await
    .map(|r| r.summary_msg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TaskKind {
    DetectPlatform,
    Resources,
    HardwareHealth,
    ProcessNetwork,
    CleanerScan,
    ExternalVolumeScan,
    SmartCareScan,
    Clean,
    SmartCareApply,
    HygieneProfile,
    ElevatedAudit,
    Reap,
    DiskTree,
    HiddenSpaceInsights,
    DiskLargeOld,
    DiskDuplicates,
    MediaDuplicates,
    BrokenFiles,
    AgentsScan,
    Snapshot,
    JunkReport,
    RadarTimer,
    RadarTimerStatus,
    HygieneTimerStatus,
    HygieneTimerSet,
    AuditLogs,
    DiagnosticLogs,
    ToolsApps,
    ToolsInstalledApps,
    ToolsOrphans,
    ToolsOutdated,
    ToolsStartup,
    SentinelStatus,
    SentinelEvents,
    SentinelAcknowledge,
    SentinelService,
    AutoStartStatus,
    AutoStartSet,
    TouchIdStatus,
    TouchIdSet,
    UniversalAppsScan,
    UniversalAppsSlim,
    Uninstall,
    StartupToggle,
    ScanOptimizations,
    ApplyOptimization,
    UpdateCheck,
    UpdateApply,
    SaveConfig,
    RecoveryTrash,
    RecoverySnapshots,
    RecoverySnapshotBrowse,
    RecoveryDrives,
    RecoverySourceInspect,
    RecoverySourceHex,
    RecoveryDestCheck,
    RecoveryPreview,
    RecoveryScan,
    RecoveryExport,
    RecoveryImage,
    RecoverySessions,
    RecoverySessionLoad,
    RecoverySessionDelete,
}

impl TaskKind {
    fn from_command(cmd: &CoreCommand) -> Self {
        match cmd {
            CoreCommand::DetectPlatform => Self::DetectPlatform,
            CoreCommand::FindAppRemnants { .. } => Self::ToolsApps,
            CoreCommand::ListInstalledApps => Self::ToolsInstalledApps,
            CoreCommand::ScanOrphanedAppData => Self::ToolsOrphans,
            CoreCommand::ScanOutdatedPackages => Self::ToolsOutdated,
            CoreCommand::SampleResources => Self::Resources,
            CoreCommand::SampleHardwareHealth => Self::HardwareHealth,
            CoreCommand::SampleProcessNetwork { .. } => Self::ProcessNetwork,
            CoreCommand::ScanCleaners { .. } => Self::CleanerScan,
            CoreCommand::ScanExternalVolume { .. } => Self::ExternalVolumeScan,
            CoreCommand::RunSmartCareScan => Self::SmartCareScan,
            CoreCommand::CleanItems { .. } | CoreCommand::CleanItemsElevated { .. } => Self::Clean,
            CoreCommand::ApplySmartCareSafe { .. } => Self::SmartCareApply,
            CoreCommand::RunHygieneProfile { .. } => Self::HygieneProfile,
            CoreCommand::RecordElevatedAudit { .. } => Self::ElevatedAudit,
            CoreCommand::ReapAgents { .. } => Self::Reap,
            CoreCommand::ScanDisk { .. } => Self::DiskTree,
            CoreCommand::ListHiddenSpaceInsights => Self::HiddenSpaceInsights,
            CoreCommand::FindLargeOld { .. } => Self::DiskLargeOld,
            CoreCommand::FindDuplicates { .. } => Self::DiskDuplicates,
            CoreCommand::FindMediaDuplicates { .. } => Self::MediaDuplicates,
            CoreCommand::ScanBrokenFiles { .. } => Self::BrokenFiles,
            CoreCommand::ListSentinelEvents { .. } => Self::SentinelEvents,
            CoreCommand::AcknowledgeSentinelEvent { .. } => Self::SentinelAcknowledge,
            CoreCommand::SentinelStatus => Self::SentinelStatus,
            CoreCommand::InstallSentinelService | CoreCommand::UninstallSentinelService => {
                Self::SentinelService
            }
            CoreCommand::ScanAgents => Self::AgentsScan,
            CoreCommand::TakeJunkSnapshot => Self::Snapshot,
            CoreCommand::GenerateJunkReport { .. } => Self::JunkReport,
            CoreCommand::InstallRadarTimer { .. } | CoreCommand::UninstallRadarTimer => {
                Self::RadarTimer
            }
            CoreCommand::RadarTimerStatus => Self::RadarTimerStatus,
            CoreCommand::HygieneTimerStatus { .. } => Self::HygieneTimerStatus,
            CoreCommand::InstallHygieneTimer { .. } | CoreCommand::UninstallHygieneTimer { .. } => {
                Self::HygieneTimerSet
            }
            CoreCommand::CheckUpdate { .. } => Self::UpdateCheck,
            CoreCommand::ApplyUpdate { .. } => Self::UpdateApply,
            CoreCommand::GetTouchIdStatus => Self::TouchIdStatus,
            CoreCommand::SetTouchId { .. } => Self::TouchIdSet,
            CoreCommand::ScanUniversalApps { .. } => Self::UniversalAppsScan,
            CoreCommand::SlimUniversalApps { .. } => Self::UniversalAppsSlim,
            CoreCommand::ListAuditLogs { .. } => Self::AuditLogs,
            CoreCommand::ListDiagnosticLogs { .. } => Self::DiagnosticLogs,
            CoreCommand::ListStartup => Self::ToolsStartup,
            CoreCommand::UninstallApp { .. } => Self::Uninstall,
            CoreCommand::SetStartupEnabled { .. } => Self::StartupToggle,
            CoreCommand::GetAutoStartStatus => Self::AutoStartStatus,
            CoreCommand::SetAutoStart { .. } => Self::AutoStartSet,
            CoreCommand::ScanOptimizations => Self::ScanOptimizations,
            CoreCommand::ApplyOptimization { .. } => Self::ApplyOptimization,
            CoreCommand::SaveConfig(_) => Self::SaveConfig,
            CoreCommand::ScanTrashAndAuditUndo => Self::RecoveryTrash,
            CoreCommand::RestoreTrashItems { .. }
            | CoreCommand::RestoreSnapshotItems { .. }
            | CoreCommand::ExportRecoveryCandidates { .. } => Self::RecoveryExport,
            CoreCommand::ListSnapshots => Self::RecoverySnapshots,
            CoreCommand::BrowseSnapshotDir { .. } => Self::RecoverySnapshotBrowse,
            CoreCommand::ListRecoveryDrives => Self::RecoveryDrives,
            CoreCommand::InspectRecoverySource { .. } => Self::RecoverySourceInspect,
            CoreCommand::ReadRecoverySourceHex { .. } => Self::RecoverySourceHex,
            CoreCommand::CheckRecoveryDestination { .. } => Self::RecoveryDestCheck,
            CoreCommand::PreviewRecoveryCandidate { .. } => Self::RecoveryPreview,
            CoreCommand::StartRecoveryScan { .. } => Self::RecoveryScan,
            CoreCommand::CreateDiskImage { .. } => Self::RecoveryImage,
            CoreCommand::ListRecoverySessions { .. } => Self::RecoverySessions,
            CoreCommand::LoadRecoverySession { .. } => Self::RecoverySessionLoad,
            CoreCommand::DeleteRecoverySession { .. } => Self::RecoverySessionDelete,
        }
    }

    fn is_cancellable_scan(self) -> bool {
        matches!(
            self,
            Self::HardwareHealth
                | Self::ProcessNetwork
                | Self::CleanerScan
                | Self::ExternalVolumeScan
                | Self::SmartCareScan
                | Self::DiskTree
                | Self::HiddenSpaceInsights
                | Self::DiskLargeOld
                | Self::DiskDuplicates
                | Self::MediaDuplicates
                | Self::BrokenFiles
                | Self::AgentsScan
                | Self::JunkReport
                | Self::RadarTimerStatus
                | Self::HygieneTimerStatus
                | Self::AuditLogs
                | Self::DiagnosticLogs
                | Self::ToolsApps
                | Self::ToolsInstalledApps
                | Self::ToolsOrphans
                | Self::ToolsOutdated
                | Self::ToolsStartup
                | Self::SentinelStatus
                | Self::SentinelEvents
                | Self::AutoStartStatus
                | Self::TouchIdStatus
                | Self::UniversalAppsScan
                | Self::ScanOptimizations
                | Self::UpdateCheck
                | Self::RecoveryTrash
                | Self::RecoverySnapshots
                | Self::RecoverySnapshotBrowse
                | Self::RecoveryDrives
                | Self::RecoverySourceInspect
                | Self::RecoverySourceHex
                | Self::RecoveryDestCheck
                | Self::RecoveryPreview
                | Self::RecoveryScan
                | Self::RecoverySessions
                | Self::RecoverySessionLoad
        )
    }

    fn busy_op(self) -> Option<BusyOp> {
        match self {
            Self::CleanerScan => Some(BusyOp::CleanerScan),
            Self::ExternalVolumeScan => Some(BusyOp::ExternalVolumeScan),
            Self::SmartCareScan => Some(BusyOp::SmartCareScan),
            Self::Clean => Some(BusyOp::Clean),
            Self::SmartCareApply => Some(BusyOp::SmartCareApply),
            Self::HygieneProfile => Some(BusyOp::HygieneProfile),
            Self::Reap => Some(BusyOp::Reap),
            Self::DiskTree => Some(BusyOp::DiskTree),
            Self::DiskLargeOld => Some(BusyOp::DiskLargeOld),
            Self::DiskDuplicates => Some(BusyOp::DiskDuplicates),
            Self::MediaDuplicates => Some(BusyOp::DiskMediaDuplicates),
            Self::BrokenFiles => Some(BusyOp::DiskBrokenFiles),
            Self::AgentsScan => Some(BusyOp::AgentsScan),
            Self::Snapshot => Some(BusyOp::Snapshot),
            Self::JunkReport => Some(BusyOp::JunkReport),
            Self::RadarTimer => Some(BusyOp::RadarTimer),
            Self::AuditLogs => Some(BusyOp::AuditLogs),
            Self::DiagnosticLogs => Some(BusyOp::DiagnosticLogs),
            Self::ToolsApps => Some(BusyOp::ToolsApps),
            Self::ToolsInstalledApps => Some(BusyOp::ToolsInstalledApps),
            Self::ToolsOrphans => Some(BusyOp::ToolsOrphans),
            Self::ToolsOutdated => Some(BusyOp::ToolsOutdated),
            Self::ToolsStartup => Some(BusyOp::ToolsStartup),
            Self::SentinelStatus => Some(BusyOp::SentinelStatus),
            Self::SentinelService => Some(BusyOp::SentinelService),
            Self::SentinelEvents => Some(BusyOp::SentinelEvents),
            Self::AutoStartStatus => Some(BusyOp::AutoStartStatus),
            Self::AutoStartSet => Some(BusyOp::AutoStartSet),
            Self::Uninstall => Some(BusyOp::Uninstall),
            Self::ScanOptimizations => Some(BusyOp::Optimizations),
            Self::ApplyOptimization => Some(BusyOp::ApplyOptimization),
            Self::UpdateCheck => Some(BusyOp::UpdateCheck),
            Self::UpdateApply => Some(BusyOp::UpdateApply),
            Self::RecoveryTrash => Some(BusyOp::RecoveryTrash),
            Self::RecoverySnapshots => Some(BusyOp::RecoverySnapshots),
            Self::RecoverySnapshotBrowse => Some(BusyOp::RecoverySnapshotBrowse),
            Self::RecoveryDrives => Some(BusyOp::RecoveryDrives),
            Self::RecoverySourceInspect => Some(BusyOp::RecoverySourceInspect),
            Self::RecoveryScan => Some(BusyOp::RecoveryScan),
            Self::RecoveryExport => Some(BusyOp::RecoveryExport),
            Self::RecoveryImage => Some(BusyOp::RecoveryImage),
            Self::RecoverySessions => Some(BusyOp::RecoverySessions),
            Self::RecoverySessionLoad => Some(BusyOp::RecoverySessionLoad),
            Self::RecoverySessionDelete => Some(BusyOp::RecoverySessionDelete),
            Self::DetectPlatform
            | Self::Resources
            | Self::HardwareHealth
            | Self::ProcessNetwork
            | Self::HiddenSpaceInsights
            | Self::ElevatedAudit
            | Self::RadarTimerStatus
            | Self::HygieneTimerStatus
            | Self::HygieneTimerSet
            | Self::SentinelAcknowledge
            | Self::TouchIdStatus
            | Self::TouchIdSet
            | Self::UniversalAppsScan
            | Self::UniversalAppsSlim
            | Self::StartupToggle
            | Self::SaveConfig
            | Self::RecoverySourceHex
            | Self::RecoveryDestCheck
            | Self::RecoveryPreview => None,
        }
    }
}

enum TaggedCoreMsg {
    Event {
        kind: TaskKind,
        generation: u64,
        event: Box<CoreEvent>,
    },
    Done {
        kind: TaskKind,
        generation: u64,
    },
}

struct TaskTracker {
    root_cancel: CancellationToken,
    slots: HashMap<TaskKind, (u64, CancellationToken)>,
    in_flight: HashSet<(TaskKind, u64)>,
    resource_in_flight: bool,
}

impl TaskTracker {
    fn new(root_cancel: CancellationToken) -> Self {
        Self {
            root_cancel,
            slots: HashMap::new(),
            in_flight: HashSet::new(),
            resource_in_flight: false,
        }
    }

    fn spawn(
        &mut self,
        backend: Arc<dyn CoreBackend>,
        cmd: CoreCommand,
        tagged_tx: mpsc::Sender<TaggedCoreMsg>,
    ) {
        let kind = TaskKind::from_command(&cmd);
        if kind == TaskKind::Resources && self.resource_in_flight {
            return;
        }
        if kind.is_cancellable_scan()
            && let Some((_, prev_cancel)) = self.slots.get(&kind)
        {
            prev_cancel.cancel();
        }
        let next_gen = self.slots.get(&kind).map_or(1, |(g, _)| g + 1);
        let child_cancel = self.root_cancel.child_token();
        self.slots.insert(kind, (next_gen, child_cancel.clone()));
        self.in_flight.insert((kind, next_gen));
        if kind == TaskKind::Resources {
            self.resource_in_flight = true;
        }

        let (local_tx, mut local_rx) = mpsc::channel::<CoreEvent>(64);
        let fwd_tx = tagged_tx.clone();
        let fwd_cancel = child_cancel.clone();
        let fwd_handle = tokio::spawn(async move {
            while let Some(evt) = local_rx.recv().await {
                if fwd_cancel.is_cancelled() && kind.is_cancellable_scan() {
                    break;
                }
                if fwd_tx
                    .send(TaggedCoreMsg::Event {
                        kind,
                        generation: next_gen,
                        event: Box::new(evt),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let exec_cancel = child_cancel.clone();
        let exec_tx = tagged_tx.clone();
        let exec_handle = tokio::spawn(async move {
            let res = backend.execute(cmd, local_tx, exec_cancel.clone()).await;
            if let Err(join_err) = fwd_handle.await {
                tracing::debug!(%join_err, "event forwarder task ended unexpectedly");
            }
            if let Err(err) = res
                && !(matches!(
                    err,
                    BroomieError::Cancelled | BroomieError::ElevationAuthFailed(_)
                ) || exec_cancel.is_cancelled())
                && let Err(send_err) = exec_tx
                    .send(TaggedCoreMsg::Event {
                        kind,
                        generation: next_gen,
                        event: Box::new(CoreEvent::Error(err.to_string())),
                    })
                    .await
            {
                tracing::debug!(%send_err, "tagged event channel closed");
            }
        });

        tokio::spawn(async move {
            if let Err(join_err) = exec_handle.await {
                tracing::error!(%join_err, ?kind, "core backend task terminated abnormally");
                if !child_cancel.is_cancelled()
                    && let Err(send_err) = tagged_tx
                        .send(TaggedCoreMsg::Event {
                            kind,
                            generation: next_gen,
                            event: Box::new(CoreEvent::Error(format!(
                                "Background task failed unexpectedly: {join_err}"
                            ))),
                        })
                        .await
                {
                    tracing::debug!(%send_err, "tagged event channel closed");
                }
            }
            if let Err(send_err) = tagged_tx
                .send(TaggedCoreMsg::Done {
                    kind,
                    generation: next_gen,
                })
                .await
            {
                tracing::debug!(%send_err, "tagged done channel closed");
            }
        });
    }

    fn is_current(&self, kind: TaskKind, generation: u64) -> bool {
        if !kind.is_cancellable_scan() {
            return true;
        }
        self.slots
            .get(&kind)
            .is_some_and(|(cur, _)| *cur == generation)
    }

    fn mark_done(&mut self, kind: TaskKind, generation: u64) {
        self.in_flight.remove(&(kind, generation));
        if kind == TaskKind::Resources
            && self
                .slots
                .get(&kind)
                .is_some_and(|(cur, _)| *cur == generation)
        {
            self.resource_in_flight = false;
        }
    }

    fn has_in_flight_busy_op(&self, op: BusyOp) -> bool {
        self.in_flight.iter().any(|(k, _)| k.busy_op() == Some(op))
    }

    fn active_busy_count(&self) -> usize {
        self.in_flight
            .iter()
            .filter(|(k, _)| k.busy_op().is_some())
            .count()
    }
}

struct InputReaderHandle {
    stop_flag: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl InputReaderHandle {
    fn spawn(input_tx: mpsc::Sender<CrosstermEvent>) -> Result<Self, TuiError> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let flag = stop_flag.clone();
        let handle = std::thread::Builder::new()
            .name("broomie-tui-input".to_string())
            .spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    match crossterm::event::poll(Duration::from_millis(50)) {
                        Ok(true) => match crossterm::event::read() {
                            Ok(evt) => {
                                let mut pending = Some(evt);
                                while let Some(ev) = pending.take() {
                                    if flag.load(Ordering::Relaxed) {
                                        return;
                                    }
                                    match input_tx.try_send(ev) {
                                        Ok(()) => break,
                                        Err(mpsc::error::TrySendError::Full(ev)) => {
                                            pending = Some(ev);
                                            std::thread::sleep(Duration::from_millis(10));
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => return,
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::debug!(%err, "crossterm event read error");
                                break;
                            }
                        },
                        Ok(false) => {}
                        Err(err) => {
                            tracing::debug!(%err, "crossterm poll error");
                            break;
                        }
                    }
                }
            })?;
        Ok(Self {
            stop_flag,
            handle: Some(handle),
        })
    }

    fn stop_and_join(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take()
            && let Err(err) = handle.join()
        {
            tracing::debug!(?err, "tui input reader thread panicked");
        }
    }

    async fn stop_and_join_async(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            match tokio::task::spawn_blocking(move || handle.join()).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => tracing::debug!(?err, "tui input reader thread panicked"),
                Err(join_err) => {
                    tracing::debug!(%join_err, "spawn_blocking join for input reader failed");
                }
            }
        }
    }
}

impl Drop for InputReaderHandle {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

#[cfg(unix)]
async fn wait_for_sigterm(sig: &mut tokio::signal::unix::Signal) {
    let _ = sig.recv().await;
}

#[cfg(not(unix))]
async fn wait_for_sigterm(_: &mut ()) {
    std::future::pending::<()>().await;
}

fn clear_task_pending_flags(state: &mut AppState, kind: TaskKind) {
    match kind {
        TaskKind::SentinelStatus | TaskKind::SentinelService => {
            state.sentinel_toggle_pending = false;
        }
        TaskKind::AutoStartStatus | TaskKind::AutoStartSet => {
            state.auto_start_toggle_pending = false;
        }
        TaskKind::RecoveryDestCheck => {
            state.recovery_pending_export = false;
        }
        TaskKind::RecoveryScan => {
            state.recovery_scan_progress = None;
        }
        TaskKind::RecoveryImage => {
            state.recovery_image_progress = None;
        }
        _ => {}
    }
}

fn apply_tagged_core_msg(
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
                    if let Some(op) = kind.busy_op() {
                        state.finish_busy(op);
                    }
                    clear_task_pending_flags(state, kind);
                    if matches!(kind, TaskKind::Clean | TaskKind::ApplyOptimization) {
                        state.handle_elevation_submit_error(&msg);
                    }
                    state.record_core_error(msg);
                }
                other => state.apply_event(other),
            }
            true
        }
        TaggedCoreMsg::Done { kind, generation } => {
            let was_busy = state.is_busy;
            let was_submitting = state.elevation_modal.as_ref().is_some_and(|m| m.submitting);
            tracker.mark_done(kind, generation);
            if tracker.is_current(kind, generation) {
                if let Some(op) = kind.busy_op()
                    && !tracker.has_in_flight_busy_op(op)
                {
                    state.finish_busy(op);
                }
                clear_task_pending_flags(state, kind);
                if matches!(kind, TaskKind::Clean | TaskKind::ApplyOptimization)
                    && let Some(modal) = &mut state.elevation_modal
                    && modal.submitting
                {
                    modal.submitting = false;
                }
            }
            if tracker.active_busy_count() == 0 && state.is_busy {
                state.clear_busy();
            }
            let is_submitting = state.elevation_modal.as_ref().is_some_and(|m| m.submitting);
            was_busy != state.is_busy || was_submitting != is_submitting
        }
    }
}

const FAST_UI_TICK: Duration = Duration::from_millis(150);
const IDLE_UI_TICK: Duration = Duration::from_millis(750);

/// Returns the UI tick interval for [`run_tui`]: fast (`150ms`) while busy or toast
/// animations are active, and relaxed (`750ms`) when completely idle.
pub fn tui_ui_tick_interval(state: &AppState) -> Duration {
    if state.is_busy || !state.toasts.is_empty() {
        FAST_UI_TICK
    } else {
        IDLE_UI_TICK
    }
}

/// Runs the interactive 9-tab Ratatui TUI until the user exits (`q` / `Ctrl+C`).
pub async fn run_tui(
    backend: Arc<dyn CoreBackend>,
    initial_tab: Option<TabId>,
) -> Result<(), TuiError> {
    let mut guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(std::io::stdout()))?;
    terminal.clear()?;

    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(not(unix))]
    let mut sigterm = ();

    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        initial_tab,
    )
    .with_runtime_info(backend.runtime_info());

    let (core_tx, mut core_rx) = mpsc::channel::<TaggedCoreMsg>(128);
    let (input_tx, mut input_rx) = mpsc::channel::<CrosstermEvent>(128);
    let (clip_tx, mut clip_rx) = mpsc::channel::<ClipboardResult>(16);
    let cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(cancel.clone());
    let clipboard_worker = PersistentClipboard::spawn(clip_tx)?;

    // Background crossterm event reader thread (stopped & joined whenever suspending for elevation)
    let mut input_reader = Some(InputReaderHandle::spawn(input_tx.clone())?);

    // Kick off initial telemetry & data fetch
    tracker.spawn(
        backend.clone(),
        CoreCommand::DetectPlatform,
        core_tx.clone(),
    );
    tracker.spawn(
        backend.clone(),
        CoreCommand::SampleResources,
        core_tx.clone(),
    );
    tracker.spawn(backend.clone(), CoreCommand::ScanAgents, core_tx.clone());
    if state.active_tab != TabId::Update {
        tracker.spawn(
            backend.clone(),
            CoreCommand::CheckUpdate {
                repo: DEFAULT_UPDATE_REPO.to_string(),
                target_package: UpdatePackage::Cli,
                force: false,
            },
            core_tx.clone(),
        );
    }
    for effect in state.effects_for_tab_entry() {
        if let TuiEffect::DispatchCore(cmd) = effect {
            tracker.spawn(backend.clone(), cmd, core_tx.clone());
        }
    }

    let mut resource_tick = tokio::time::interval(Duration::from_secs(2));
    resource_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut next_ui_tick = tokio::time::Instant::now() + tui_ui_tick_interval(&state);

    let mut last_diag_id = global_diagnostics().latest_id();
    let mut running = true;
    let mut needs_redraw = true;
    while running {
        if needs_redraw {
            state.runtime_info = backend.runtime_info();
            terminal.draw(|frame| render_app(frame, &mut state))?;
            needs_redraw = false;
        }
        let desired_tick = tokio::time::Instant::now() + tui_ui_tick_interval(&state);
        if next_ui_tick > desired_tick {
            next_ui_tick = desired_tick;
        }

        tokio::select! {
            _ = wait_for_sigterm(&mut sigterm) => {
                running = false;
            }
            core_opt = core_rx.recv() => {
                let Some(msg) = core_opt else {
                    break;
                };
                if apply_tagged_core_msg(msg, &mut tracker, &mut state) {
                    needs_redraw = true;
                }
            }
            term_opt = input_rx.recv() => {
                let Some(term_evt) = term_opt else {
                    break;
                };
                let action = match term_evt {
                    CrosstermEvent::Key(k) => map_key_event(k, &state),
                    CrosstermEvent::Mouse(m) => map_mouse_event(m),
                    CrosstermEvent::Resize(_, _) => {
                        needs_redraw = true;
                        Action::Noop
                    }
                    _ => Action::Noop,
                };
                if action != Action::Noop {
                    needs_redraw = true;
                }
                let effects = state.apply_action(action);
                for effect in effects {
                    match effect {
                        TuiEffect::Quit => {
                            running = false;
                            break;
                        }
                        TuiEffect::DispatchCore(cmd) => {
                            tracker.spawn(backend.clone(), cmd, core_tx.clone());
                        }
                        TuiEffect::CopyClipboard(cmd_str) => {
                            clipboard_worker.copy_async(cmd_str);
                        }
                        TuiEffect::RunElevated { item, plan } => {
                            // Stop & join stdin reader before entering cooked mode for sudo/elevation
                            if let Some(mut reader) = input_reader.take() {
                                reader.stop_and_join_async().await;
                            }
                            let elev_res = suspend_for_elevation_outcome_with_async_runner(
                                &mut guard,
                                &backend,
                                &item,
                                &plan,
                                run_interactive_elevated_command,
                            )
                            .await;
                            input_reader = Some(InputReaderHandle::spawn(input_tx.clone())?);
                            match elev_res {
                                Ok(res) if res.succeeded => {
                                    state.prune_cleaned_item_ids(std::slice::from_ref(&item.id));
                                    state.set_banner(StatusLevel::Success, res.summary_msg);
                                }
                                Ok(res) => {
                                    state.set_banner(StatusLevel::Warning, res.summary_msg);
                                }
                                Err(err) => state.set_banner(StatusLevel::Error, err.to_string()),
                            }
                            terminal.clear()?;
                            needs_redraw = true;
                        }
                        TuiEffect::RunElevatedCore(cmd) => {
                            // Stop & join stdin reader and suspend raw mode before interactive TTY elevation
                            if let Some(mut reader) = input_reader.take() {
                                reader.stop_and_join_async().await;
                            }
                            let kind = TaskKind::from_command(&cmd);
                            let child_cancel = cancel.child_token();
                            let (local_tx, mut local_rx) = mpsc::channel::<CoreEvent>(64);
                            guard.suspend()?;
                            println!("\n[broomie] Running elevated operation...\n");
                            let exec_res = tokio::select! {
                                res = backend.execute(cmd, local_tx, child_cancel.clone()) => Some(res),
                                _ = wait_for_sigterm(&mut sigterm) => {
                                    child_cancel.cancel();
                                    running = false;
                                    None
                                }
                            };
                            while let Ok(evt) = local_rx.try_recv() {
                                state.apply_event(evt);
                            }
                            if let Some(Err(err)) = exec_res {
                                let msg = err.to_string();
                                if !matches!(
                                    err,
                                    BroomieError::Cancelled | BroomieError::ElevationAuthFailed(_)
                                ) {
                                    state.record_core_error(msg.clone());
                                }
                                if matches!(kind, TaskKind::Clean | TaskKind::ApplyOptimization) {
                                    state.handle_elevation_submit_error(&msg);
                                }
                            }
                            if let Some(op) = kind.busy_op()
                                && !tracker.has_in_flight_busy_op(op)
                            {
                                state.finish_busy(op);
                            }
                            if matches!(kind, TaskKind::Clean | TaskKind::ApplyOptimization)
                                && let Some(modal) = &mut state.elevation_modal
                                && modal.submitting
                            {
                                modal.submitting = false;
                            }
                            if running {
                                let resume_res = guard.resume();
                                input_reader = Some(InputReaderHandle::spawn(input_tx.clone())?);
                                resume_res?;
                                terminal.clear()?;
                                needs_redraw = true;
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
            Some(clip_res) = clip_rx.recv() => {
                if clip_res.cmd.starts_with("## Broomie Diagnostic Report") {
                    match clip_res.result {
                        Ok(()) => {
                            state.set_banner_only(
                                StatusLevel::Success,
                                tr(state.language, "status.bug_report_copied"),
                            );
                        }
                        Err(_) => {
                            state.set_banner(
                                StatusLevel::Warning,
                                tr(state.language, "status.clipboard_fallback_generic"),
                            );
                        }
                    }
                } else if clip_res.cmd.starts_with("https://")
                    || clip_res.cmd.starts_with("http://")
                {
                    match clip_res.result {
                        Ok(()) => {
                            let msg = match state.language {
                                Language::En => format!(
                                    "Copied release URL to clipboard ({})",
                                    clip_res.cmd
                                ),
                                Language::Vi => format!(
                                    "Đã sao chép URL phát hành vào clipboard ({})",
                                    clip_res.cmd
                                ),
                            };
                            state.set_banner(StatusLevel::Success, msg);
                        }
                        Err(_) => {
                            state.set_banner(
                                StatusLevel::Warning,
                                format!(
                                    "{}{}",
                                    tr(state.language, "status.clipboard_fallback"),
                                    clip_res.cmd
                                ),
                            );
                        }
                    }
                } else {
                    state.copy_elevation_cmd_with(&clip_res.cmd, |_| clip_res.result);
                }
                needs_redraw = true;
            }
            _ = resource_tick.tick() => {
                tracker.spawn(backend.clone(), CoreCommand::SampleResources, core_tx.clone());
            }
            _ = tokio::time::sleep_until(next_ui_tick) => {
                let new_diags = global_diagnostics().entries_since(last_diag_id);
                if !new_diags.is_empty() {
                    for entry in new_diags {
                        last_diag_id = last_diag_id.max(entry.id);
                        state.push_diagnostic(entry, true);
                    }
                    needs_redraw = true;
                }
                if state.prune_expired_toasts(Instant::now()) {
                    needs_redraw = true;
                }
                if state.is_busy {
                    state.throbber_state.calc_next();
                    needs_redraw = true;
                }
                next_ui_tick = tokio::time::Instant::now() + tui_ui_tick_interval(&state);
            }
        }
    }

    cancel.cancel();
    drop(input_rx);
    if let Some(mut reader) = input_reader.take() {
        reader.stop_and_join_async().await;
    }
    guard.restore();
    drop(clipboard_worker);
    Ok(())
}

/// Sanitizes a drive ID into a cross-platform filename stem for `.img` outputs.
pub fn sanitize_drive_image_stem(drive_id: &str) -> String {
    let mut out = String::with_capacity(drive_id.len());
    let mut prev_underscore = false;
    for ch in drive_id.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            if ch == '_' {
                if !prev_underscore && !out.is_empty() {
                    out.push('_');
                    prev_underscore = true;
                }
            } else {
                out.push(ch);
                prev_underscore = false;
            }
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "drive".to_string()
    } else {
        out
    }
}

/// Returns the default initial [`PathBuf`] used when scanning disk spaces.
pub fn default_disk_root(paths: &StandardPaths) -> PathBuf {
    paths.home.clone()
}

#[cfg(test)]
mod tests {
    use broomie_core::MockCoreBackend;
    use broomie_core::recovery::{DriveEntry, EncryptionStatus, PartitionScheme};

    use super::*;

    #[test]
    fn sanitize_drive_image_stem_handles_windows_and_special_ids() {
        assert_eq!(sanitize_drive_image_stem("D:"), "D");
        assert_eq!(sanitize_drive_image_stem("C:\\"), "C");
        assert_eq!(sanitize_drive_image_stem("/dev/nvme0n1p2"), "dev_nvme0n1p2");
        assert_eq!(sanitize_drive_image_stem("disk-1_p2"), "disk-1_p2");
        assert_eq!(sanitize_drive_image_stem("___"), "drive");
        assert_eq!(sanitize_drive_image_stem(":::"), "drive");
        assert_eq!(sanitize_drive_image_stem(""), "drive");
    }

    #[test]
    fn recovery_create_image_gates_behind_confirm_modal_with_sanitized_path() {
        let backend = MockCoreBackend::new();
        let mut state = AppState::new(
            backend.profile(),
            backend.config(),
            backend.paths(),
            Some(TabId::Recovery),
        );
        state.recovery_subview = RecoverySubView::SessionsImaging;
        state.recovery_export_dest = PathBuf::from("/tmp/recovery-out");
        state.recovery_drives = vec![DriveEntry {
            id: "D:".to_string(),
            name: "Data Drive".to_string(),
            device_path: PathBuf::from("\\\\.\\D:"),
            mount_points: vec![PathBuf::from("D:\\")],
            total_bytes: 1024 * 1024,
            sector_size: 512,
            filesystem: Some("NTFS".to_string()),
            removable: true,
            is_ssd: Some(false),
            is_system_volume: false,
            encryption: EncryptionStatus::Unencrypted,
            scheme: PartitionScheme::Gpt,
        }];
        state.recovery_drive_selected = 0;

        let effects = state.apply_action(Action::RecoveryCreateImage);
        assert!(
            effects.is_empty(),
            "Action::RecoveryCreateImage must not dispatch CreateDiskImage before confirmation"
        );
        let modal = state
            .confirm_modal
            .as_ref()
            .expect("ConfirmModal should be opened");
        assert!(modal.message.contains("\\\\.\\D:"));
        assert!(modal.message.contains("D.img"));
        assert!(!modal.message.contains("D:.img"));
        assert_eq!(
            modal.action,
            ConfirmAction::RecoveryCreateImage {
                source_path: PathBuf::from("\\\\.\\D:"),
                dest_img_path: PathBuf::from("/tmp/recovery-out/D.img"),
            }
        );

        let confirmed = state.apply_action(Action::Confirm);
        assert!(state.confirm_modal.is_none());
        assert!(confirmed.iter().any(|eff| matches!(
            eff,
            TuiEffect::DispatchCore(CoreCommand::CreateDiskImage {
                source_path,
                dest_img_path,
                ..
            }) if source_path == &PathBuf::from("\\\\.\\D:")
                && dest_img_path == &PathBuf::from("/tmp/recovery-out/D.img")
        )));
    }

    struct MockTerminalOps;

    impl TerminalOps for MockTerminalOps {
        fn enter(&mut self) -> Result<(), TuiError> {
            Ok(())
        }

        fn leave(&mut self) -> Result<(), TuiError> {
            Ok(())
        }
    }

    enum TaskBehavior {
        WaitCancel,
        EmitError(String),
        PanicNow,
    }

    struct ProbeBackend {
        inner: MockCoreBackend,
        tokens: Arc<Mutex<Vec<(String, CancellationToken)>>>,
        behavior: TaskBehavior,
    }

    impl ProbeBackend {
        fn new(behavior: TaskBehavior) -> Self {
            Self {
                inner: MockCoreBackend::new(),
                tokens: Arc::new(Mutex::new(Vec::new())),
                behavior,
            }
        }
    }

    impl CoreBackend for ProbeBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let tag = format!("{cmd:?}");
            let tokens = self.tokens.clone();
            let mode = match &self.behavior {
                TaskBehavior::WaitCancel => 0,
                TaskBehavior::EmitError(s) => {
                    let msg = s.clone();
                    return Box::pin(async move {
                        if let Err(send_err) = events.send(CoreEvent::Error(msg)).await {
                            tracing::debug!(%send_err, "probe event send failed");
                        }
                        Ok(())
                    });
                }
                TaskBehavior::PanicNow => 2,
            };
            Box::pin(async move {
                if mode == 2 {
                    panic!("simulated backend worker panic");
                }
                tokens
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((tag, cancel.clone()));
                tokio::select! {
                    _ = cancel.cancelled() => Err(BroomieError::Cancelled),
                    _ = tokio::time::sleep(Duration::from_millis(80)) => Ok(()),
                }
            })
        }

        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }

        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }

        fn paths(&self) -> StandardPaths {
            self.inner.paths()
        }
    }

    #[tokio::test]
    async fn task_kind_does_not_alias_distinct_commands_or_cancel_siblings() {
        let root_cancel = CancellationToken::new();
        let mut tracker = TaskTracker::new(root_cancel.clone());
        let backend = Arc::new(ProbeBackend::new(TaskBehavior::WaitCancel));
        let (tx, mut rx) = mpsc::channel(64);

        let distinct_cmds = vec![
            CoreCommand::ScanCleaners {
                profile: ScanProfile::Quick,
                filter: None,
                idle_days_override: None,
                include_recent_projects: false,
                sweep_days: None,
            },
            CoreCommand::RunSmartCareScan,
            CoreCommand::ScanExternalVolume {
                root: PathBuf::from("/tmp"),
            },
            CoreCommand::GetAutoStartStatus,
            CoreCommand::GetTouchIdStatus,
            CoreCommand::ScanUniversalApps { root: None },
            CoreCommand::ListSentinelEvents { limit: 10 },
            CoreCommand::AcknowledgeSentinelEvent { id: 1 },
            CoreCommand::ListSnapshots,
            CoreCommand::BrowseSnapshotDir {
                snapshot_id: "snap-1".to_string(),
                rel_path: PathBuf::new(),
            },
            CoreCommand::InspectRecoverySource {
                source_path: PathBuf::from("/dev/null"),
            },
            CoreCommand::CheckRecoveryDestination {
                source_path: PathBuf::from("/dev/null"),
                dest_dir: PathBuf::from("/tmp"),
            },
            CoreCommand::ReadRecoverySourceHex {
                source_path: PathBuf::from("/dev/null"),
                offset: 0,
                length: 64,
            },
            CoreCommand::PreviewRecoveryCandidate {
                session_id: "sess-1".to_string(),
                candidate_id: 1,
            },
            CoreCommand::ListRecoverySessions { limit: 10 },
            CoreCommand::LoadRecoverySession {
                session_id: "sess-1".to_string(),
                category: None,
                recoverability: None,
                search: None,
                limit: 10,
                offset: 0,
            },
            CoreCommand::DeleteRecoverySession {
                session_id: "sess-1".to_string(),
            },
            CoreCommand::FindAppRemnants { app_filter: None },
            CoreCommand::ListInstalledApps,
        ];

        // Verify pairwise distinct TaskKinds for all of the above
        let mut kinds = HashSet::new();
        for cmd in &distinct_cmds {
            let kind = TaskKind::from_command(cmd);
            assert!(
                kinds.insert(kind),
                "TaskKind aliased for command {cmd:?}: {kind:?}"
            );
        }

        for cmd in distinct_cmds {
            tracker.spawn(backend.clone(), cmd, tx.clone());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;

        {
            let recorded = backend.tokens.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(recorded.len(), kinds.len());
            for (tag, tok) in recorded.iter() {
                assert!(
                    !tok.is_cancelled(),
                    "distinct sibling task `{tag}` must not be cancelled"
                );
            }
        }

        // Re-spawning the SAME cancellable scan kind MUST cancel the older generation
        tracker.spawn(backend.clone(), CoreCommand::RunSmartCareScan, tx.clone());
        tokio::time::sleep(Duration::from_millis(25)).await;
        {
            let recorded = backend.tokens.lock().unwrap_or_else(|e| e.into_inner());
            let smart_care_tokens: Vec<&CancellationToken> = recorded
                .iter()
                .filter(|(tag, _)| tag.starts_with("RunSmartCareScan"))
                .map(|(_, tok)| tok)
                .collect();
            assert_eq!(smart_care_tokens.len(), 2);
            assert!(
                smart_care_tokens[0].is_cancelled(),
                "re-spawning same cancellable scan must cancel prior generation"
            );
            assert!(!smart_care_tokens[1].is_cancelled());
        }

        root_cancel.cancel();
        while rx.try_recv().is_ok() {}
    }

    #[tokio::test]
    async fn task_tracker_error_and_panic_termination_clear_is_busy() {
        let mock = MockCoreBackend::new();
        let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);

        // 1. CoreEvent::Error from a spawned task clears is_busy and triggers redraw
        let root_cancel = CancellationToken::new();
        let mut tracker = TaskTracker::new(root_cancel.clone());
        let err_backend = Arc::new(ProbeBackend::new(TaskBehavior::EmitError(
            "disk inspect failed".to_string(),
        )));
        let (tx, mut rx) = mpsc::channel(32);

        state.sentinel_toggle_pending = true;
        state.auto_start_toggle_pending = true;
        state.start_busy(BusyOp::SentinelService, Some("Updating".to_string()));
        assert!(state.is_busy);
        tracker.spawn(
            Arc::new(ProbeBackend::new(TaskBehavior::EmitError(
                "sentinel error".to_string(),
            ))),
            CoreCommand::InstallSentinelService,
            tx.clone(),
        );
        drop(tx);
        while let Some(msg) = rx.recv().await {
            apply_tagged_core_msg(msg, &mut tracker, &mut state);
        }
        assert!(!state.is_busy);
        assert!(!state.sentinel_toggle_pending);

        let (tx, mut rx) = mpsc::channel(32);
        state.start_busy(
            BusyOp::RecoverySourceInspect,
            Some("Inspecting".to_string()),
        );
        assert!(state.is_busy);
        tracker.spawn(
            err_backend,
            CoreCommand::InspectRecoverySource {
                source_path: PathBuf::from("/dev/null"),
            },
            tx,
        );

        let mut saw_redraw = false;
        while let Some(msg) = rx.recv().await {
            if apply_tagged_core_msg(msg, &mut tracker, &mut state) {
                saw_redraw = true;
            }
        }
        assert!(saw_redraw);
        assert!(!state.is_busy, "CoreEvent::Error must clear is_busy");
        assert!(state.busy_label.is_none());

        // 2. Caught panic inside tokio::spawn task still sends Error + Done and clears is_busy
        let panic_backend = Arc::new(ProbeBackend::new(TaskBehavior::PanicNow));
        let (tx2, mut rx2) = mpsc::channel(32);
        state.start_busy(BusyOp::DiskTree, Some("Scanning disk".to_string()));
        assert!(state.is_busy);
        tracker.spawn(
            panic_backend,
            CoreCommand::ScanDisk {
                root: PathBuf::from("/tmp"),
                max_depth: Some(2),
            },
            tx2,
        );

        let mut saw_panic_redraw = false;
        while let Some(msg) = rx2.recv().await {
            if apply_tagged_core_msg(msg, &mut tracker, &mut state) {
                saw_panic_redraw = true;
            }
        }
        assert!(saw_panic_redraw);
        assert!(
            !state.is_busy,
            "task termination after worker panic must clear is_busy"
        );
        assert_eq!(tracker.active_busy_count(), 0);
    }

    #[test]
    fn panic_hook_only_claims_restore_on_owner_thread() {
        let mut guard = TerminalGuard::enter_with(MockTerminalOps, true).expect("enter guard");
        assert!(GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));
        let main_thread_id = std::thread::current().id();

        // A caught panic on a worker thread must NOT disarm the main-thread panic restore
        let worker_handle = std::thread::spawn(move || {
            let res = std::panic::catch_unwind(|| {
                panic!("worker thread panic");
            });
            assert!(res.is_err());
        });
        worker_handle.join().expect("worker join");

        assert!(
            GUARD_PANIC_ACTIVE.load(Ordering::SeqCst),
            "worker thread panic must not clear main-thread GUARD_PANIC_ACTIVE"
        );
        assert!(!claim_panic_restore_for_thread(
            std::thread::spawn(|| std::thread::current().id())
                .join()
                .unwrap()
        ));
        assert!(GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));

        // Suspending clears and resuming re-arms for the owner thread
        guard.suspend().expect("suspend");
        assert!(!GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));
        guard.resume().expect("resume");
        assert!(GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));

        // Main/owner thread panic DOES claim restore once and disarms it
        assert!(claim_panic_restore_for_thread(main_thread_id));
        assert!(!GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));
        assert!(!claim_panic_restore_for_thread(main_thread_id));

        drop(guard);
        assert!(!GUARD_PANIC_ACTIVE.load(Ordering::SeqCst));
    }
}
