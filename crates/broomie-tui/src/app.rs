use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use broomie_core::analyzer::{
    AppRemnant, DiskTreeNode, DuplicateGroup, DuplicateReport, HygieneScanReport, InstalledApp,
    LargeFileEntry, LargeOldFilter, StartupEntry,
};
use broomie_core::cleaners::dev::docker::{
    DOCKER_SYSTEM_PRUNE_ID, PODMAN_SYSTEM_PRUNE_ID, conflicting_prune_item_ids,
};
use broomie_core::cleaners::{
    CleanItem, CleanerCategory, ProjectActivityStatus, RiskLevel, ScanFilter,
};
use broomie_core::monitor::{
    AgentNode, AgentState, AgentTreeSnapshot, JunkReport, ReapAction, ReapReport, ResourceSnapshot,
    TimerStatus, TopProcessEntry,
};
use broomie_core::platform::{ElevationPlan, PlatformProfile, StandardPaths};
use broomie_core::storage::{AuditRecord, DirGrowthRecord, ProcessWriteSummary};
use broomie_core::{
    BroomieConfig, BroomieError, CleanSummary, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    Language, ScanProfile, ScanSummary, ThemeKind,
};
use crossterm::cursor::{Hide, Show};
use crossterm::event::{
    DisableMouseCapture, EnableMouseCapture, Event as CrosstermEvent, KeyEvent,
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

use crate::action::{Action, map_key_event, map_mouse_event};
use crate::components::{mini_hud, modals};
use crate::error::TuiError;
use crate::i18n::{next_language, tr};
use crate::theme::{ThemePalette, next_theme, theme_name};
use crate::views;

static PANIC_HOOK_ONCE: Once = Once::new();
static GUARD_PANIC_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Identifies the 8 top-level tabs of `broomie-tui`.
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
}

impl TabId {
    pub const ALL: [TabId; 8] = [
        TabId::Dashboard,
        TabId::Cleaner,
        TabId::DevCaches,
        TabId::Disk,
        TabId::Monitor,
        TabId::Agents,
        TabId::JunkRadar,
        TabId::Tools,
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
        }
    }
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
    ReapAgent(ReapAction),
    UninstallApp {
        identifier: String,
        remnants_only: bool,
    },
}

/// Confirmation dialog state.
#[derive(Debug, Clone)]
pub struct ConfirmModal {
    pub title: String,
    pub message: String,
    pub action: ConfirmAction,
}

/// Elevation dialog state showing the exact command and `[e]` / `[y]` controls.
#[derive(Debug, Clone)]
pub struct ElevationModal {
    pub item: CleanItem,
    pub plan: ElevationPlan,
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
        Self {
            input: Input::default(),
            selected: 0,
            commands: default_palette_commands(),
        }
    }
}

fn default_palette_commands() -> Vec<PaletteCommand> {
    vec![
        PaletteCommand {
            id: "scan.smart",
            label: "Run Smart Cleaner Scan",
            hint: "s",
            action: Action::TriggerScan,
        },
        PaletteCommand {
            id: "clean.selected",
            label: "Clean Selected Items (Trash)",
            hint: "c",
            action: Action::TriggerClean,
        },
        PaletteCommand {
            id: "select.safe",
            label: "Select Safe / Stale Items",
            hint: "a",
            action: Action::SelectSafe,
        },
        PaletteCommand {
            id: "tab.dashboard",
            label: "Go to Dashboard",
            hint: "1",
            action: Action::SelectTab(TabId::Dashboard),
        },
        PaletteCommand {
            id: "tab.cleaner",
            label: "Go to Cleaner",
            hint: "2",
            action: Action::SelectTab(TabId::Cleaner),
        },
        PaletteCommand {
            id: "tab.dev",
            label: "Go to Dev Caches",
            hint: "3",
            action: Action::SelectTab(TabId::DevCaches),
        },
        PaletteCommand {
            id: "tab.disk",
            label: "Go to Disk Analyzer",
            hint: "4",
            action: Action::SelectTab(TabId::Disk),
        },
        PaletteCommand {
            id: "tab.monitor",
            label: "Go to Resource Monitor",
            hint: "5",
            action: Action::SelectTab(TabId::Monitor),
        },
        PaletteCommand {
            id: "tab.agents",
            label: "Go to Coding Agents Reaper",
            hint: "6",
            action: Action::SelectTab(TabId::Agents),
        },
        PaletteCommand {
            id: "tab.radar",
            label: "Go to Junk Radar",
            hint: "7",
            action: Action::SelectTab(TabId::JunkRadar),
        },
        PaletteCommand {
            id: "tab.tools",
            label: "Go to Tools & Settings",
            hint: "8",
            action: Action::SelectTab(TabId::Tools),
        },
        PaletteCommand {
            id: "agents.reap_orphans",
            label: "Reap All Orphaned Agent Helpers",
            hint: "R",
            action: Action::ReapAllOrphans,
        },
        PaletteCommand {
            id: "radar.snapshot",
            label: "Capture Junk Radar Directory Snapshot",
            hint: "t",
            action: Action::TakeSnapshot,
        },
        PaletteCommand {
            id: "radar.timer_install",
            label: "Install Junk Radar Background Timer",
            hint: "i",
            action: Action::InstallRadarTimer,
        },
        PaletteCommand {
            id: "radar.timer_uninstall",
            label: "Uninstall Junk Radar Background Timer",
            hint: "u",
            action: Action::UninstallRadarTimer,
        },
        PaletteCommand {
            id: "config.save",
            label: "Save Configuration",
            hint: "S",
            action: Action::SaveConfig,
        },
        PaletteCommand {
            id: "ui.theme",
            label: "Cycle Color Theme",
            hint: "t",
            action: Action::CycleTheme,
        },
        PaletteCommand {
            id: "ui.lang",
            label: "Switch Language (EN / VI)",
            hint: "L",
            action: Action::CycleLanguage,
        },
        PaletteCommand {
            id: "ui.help",
            label: "Toggle Help Overlay",
            hint: "?",
            action: Action::ToggleHelp,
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
    Settings,
}

/// Side-effect returned by [`AppState::apply_action`] for the runtime loop to execute.
#[derive(Debug, Clone)]
pub enum TuiEffect {
    DispatchCore(CoreCommand),
    RunElevated {
        item: CleanItem,
        plan: ElevationPlan,
    },
    CopyClipboard(String),
    Quit,
}

/// Foreground task slots used to keep `is_busy` accurate across concurrent commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BusyOp {
    CleanerScan,
    Clean,
    Reap,
    DiskTree,
    DiskLargeOld,
    DiskDuplicates,
    AgentsScan,
    Snapshot,
    JunkReport,
    RadarTimer,
    AuditLogs,
    ToolsApps,
    ToolsStartup,
    Uninstall,
}

/// Complete Elm/TEA state for the 8-tab `broomie` terminal UI.
pub struct AppState {
    pub active_tab: TabId,
    pub theme_kind: ThemeKind,
    pub language: Language,
    pub config: BroomieConfig,
    pub profile: PlatformProfile,
    pub paths: StandardPaths,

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

    pub resources: Option<ResourceSnapshot>,
    pub cpu_history: Vec<u64>,
    pub net_rx_history: Vec<u64>,
    pub net_tx_history: Vec<u64>,

    pub agents: Option<AgentTreeSnapshot>,
    pub agent_selected: usize,
    pub agent_tree_state: TreeState<u32>,
    pub last_reap_report: Option<ReapReport>,

    pub scan_summary: Option<ScanSummary>,
    pub selected_item_ids: HashSet<String>,
    pub cleaner_selected: usize,
    pub dev_selected: usize,
    pub last_clean_summary: Option<CleanSummary>,

    pub disk_tree: Option<DiskTreeNode>,
    pub disk_breadcrumb: Vec<String>,
    pub disk_selected: usize,
    pub disk_subview: DiskSubView,
    pub large_files: Vec<LargeFileEntry>,
    pub duplicates: Option<DuplicateReport>,
    pub hygiene: Option<HygieneScanReport>,

    pub junk_report: Option<JunkReport>,
    pub audit_logs: Vec<AuditRecord>,
    pub radar_timer: Option<TimerStatus>,
    pub radar_subview: RadarSubView,
    pub radar_selected: usize,

    pub installed_apps: Vec<InstalledApp>,
    pub app_remnants: Vec<AppRemnant>,
    pub startup_entries: Vec<StartupEntry>,
    pub tools_subview: ToolsSubView,
    pub tools_selected: usize,
    pub settings_selected: usize,

    pub tab_bar_areas: Vec<(TabId, Rect)>,
    pub subview_bar_areas: Vec<(usize, Rect)>,
    pub list_body_area: Rect,
    pub content_area: Rect,

    pub cleaner_list_state: ListState,
    pub dev_table_state: TableState,
    pub disk_tree_table_state: TableState,
    pub disk_large_table_state: TableState,
    pub disk_dupes_list_state: ListState,
    pub radar_writers_table_state: TableState,
    pub radar_growth_table_state: TableState,
    pub radar_audit_table_state: TableState,
    pub tools_apps_table_state: TableState,
    pub tools_startup_table_state: TableState,
    pub tools_settings_list_state: ListState,
    pub palette_list_state: ListState,

    busy_ops: HashSet<BusyOp>,
    cleaner_scanned: bool,
    dev_scanned: bool,
}

impl AppState {
    /// Initializes [`AppState`] from detected platform profile, config, paths, and optional initial tab.
    pub fn new(
        profile: PlatformProfile,
        config: BroomieConfig,
        paths: StandardPaths,
        initial_tab: Option<TabId>,
    ) -> Self {
        Self {
            active_tab: initial_tab.unwrap_or(TabId::Dashboard),
            theme_kind: config.theme,
            language: config.lang,
            config,
            profile,
            paths,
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
            resources: None,
            cpu_history: Vec::new(),
            net_rx_history: Vec::new(),
            net_tx_history: Vec::new(),
            agents: None,
            agent_selected: 0,
            agent_tree_state: TreeState::default(),
            last_reap_report: None,
            scan_summary: None,
            selected_item_ids: HashSet::new(),
            cleaner_selected: 0,
            dev_selected: 0,
            last_clean_summary: None,
            disk_tree: None,
            disk_breadcrumb: Vec::new(),
            disk_selected: 0,
            disk_subview: DiskSubView::Tree,
            large_files: Vec::new(),
            duplicates: None,
            hygiene: None,
            junk_report: None,
            audit_logs: Vec::new(),
            radar_timer: None,
            radar_subview: RadarSubView::Writers,
            radar_selected: 0,
            installed_apps: Vec::new(),
            app_remnants: Vec::new(),
            startup_entries: Vec::new(),
            tools_subview: ToolsSubView::Apps,
            tools_selected: 0,
            settings_selected: 0,
            tab_bar_areas: Vec::new(),
            subview_bar_areas: Vec::new(),
            list_body_area: Rect::default(),
            content_area: Rect::default(),
            cleaner_list_state: ListState::default(),
            dev_table_state: TableState::default(),
            disk_tree_table_state: TableState::default(),
            disk_large_table_state: TableState::default(),
            disk_dupes_list_state: ListState::default(),
            radar_writers_table_state: TableState::default(),
            radar_growth_table_state: TableState::default(),
            radar_audit_table_state: TableState::default(),
            tools_apps_table_state: TableState::default(),
            tools_startup_table_state: TableState::default(),
            tools_settings_list_state: ListState::default(),
            palette_list_state: ListState::default(),
            busy_ops: HashSet::new(),
            cleaner_scanned: false,
            dev_scanned: false,
        }
    }

    pub fn palette(&self) -> ThemePalette {
        ThemePalette::from_kind(self.theme_kind)
    }

    pub fn set_banner(&mut self, level: StatusLevel, message: impl Into<String>) {
        self.status_banner = Some(StatusBanner {
            level,
            message: message.into(),
        });
    }

    pub fn cleaner_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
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
            .filter(|item| {
                needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect()
    }

    pub fn dev_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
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
            .filter(|item| {
                needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect()
    }

    /// Returns the tree identifier path (`Vec<pid>`) and whether the currently highlighted
    /// agent node has visible children under the active filter.
    pub fn selected_agent_tree_path(&self) -> Option<(Vec<u32>, bool)> {
        fn collect<'a>(
            nodes: &'a [AgentNode],
            prefix: &[u32],
            needle: &str,
            out: &mut Vec<(Vec<u32>, &'a AgentNode)>,
        ) {
            for node in nodes {
                if !agent_node_or_descendant_matches(node, needle) {
                    continue;
                }
                let mut path = prefix.to_vec();
                path.push(node.pid);
                out.push((path.clone(), node));
                collect(&node.children, &path, needle, out);
            }
        }
        let snap = self.agents.as_ref()?;
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut all = Vec::new();
        collect(&snap.roots, &[], &needle, &mut all);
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
            node: &'a AgentNode,
            needle: &str,
        ) {
            if !agent_node_or_descendant_matches(node, needle) {
                return;
            }
            out.push((depth, node));
            for child in &node.children {
                push_node(out, depth + 1, child, needle);
            }
        }
        let Some(snap) = &self.agents else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut out = Vec::new();
        for root in &snap.roots {
            push_node(&mut out, 0, root, &needle);
        }
        out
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

    pub fn filtered_top_processes(&self) -> Vec<&TopProcessEntry> {
        let Some(res) = &self.resources else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        res.top_processes
            .iter()
            .filter(|p| {
                needle.is_empty()
                    || p.name.to_ascii_lowercase().contains(&needle)
                    || p.pid.to_string().contains(&needle)
            })
            .collect()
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

    fn clamp_selections(&mut self) {
        let cleaner_len = self.cleaner_items().len();
        self.cleaner_selected = clamp_index(self.cleaner_selected, cleaner_len);
        let dev_len = self.dev_items().len();
        self.dev_selected = clamp_index(self.dev_selected, dev_len);
        let agents_len = self.flattened_agents().len();
        self.agent_selected = clamp_index(self.agent_selected, agents_len);
        let disk_len = match self.disk_subview {
            DiskSubView::Tree => self.filtered_disk_children().len(),
            DiskSubView::LargeOld => self.filtered_large_files().len(),
            DiskSubView::Duplicates => self.filtered_duplicate_groups().len(),
        };
        self.disk_selected = clamp_index(self.disk_selected, disk_len);
        let radar_len = match self.radar_subview {
            RadarSubView::Writers => self.filtered_writers().len(),
            RadarSubView::Growth => self.filtered_growth().len(),
            RadarSubView::Audit => self.filtered_audit_logs().len(),
        };
        self.radar_selected = clamp_index(self.radar_selected, radar_len);
        let tools_len = match self.tools_subview {
            ToolsSubView::Apps => self.filtered_installed_apps().len(),
            ToolsSubView::Startup => self.filtered_startup_entries().len(),
            ToolsSubView::Settings => 5,
        };
        if self.tools_subview != ToolsSubView::Settings {
            self.tools_selected = clamp_index(self.tools_selected, tools_len);
        } else {
            self.settings_selected = clamp_index(self.settings_selected, 5);
        }
    }

    /// Removes cleaned item IDs from `scan_summary` and `selected_item_ids`, recomputing totals.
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
        self.clamp_selections();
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
                self.start_busy(
                    BusyOp::CleanerScan,
                    Some(format!("{module_id} ({scanned_files})")),
                );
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
                self.clamp_selections();

                self.set_banner(
                    StatusLevel::Success,
                    format!("Scan complete: {found_count} items found ({duration_ms} ms)"),
                );
            }
            CoreEvent::CleanProgress {
                completed, total, ..
            } => {
                self.start_busy(BusyOp::Clean, Some(format!("Clean {completed}/{total}")));
            }
            CoreEvent::CleanCompleted(summary) => {
                self.finish_busy(BusyOp::Clean);
                self.finish_busy(BusyOp::Uninstall);
                if summary.mode != DeletionMode::DryRun {
                    let mut cleaned_ids = Vec::new();
                    let mut cleaned_paths = HashSet::new();
                    for outcome in &summary.outcomes {
                        if outcome.error.is_none()
                            && !matches!(outcome.outcome.as_str(), "Skipped" | "Failed" | "DryRun")
                        {
                            cleaned_ids.push(outcome.item_id.clone());
                            cleaned_paths.insert(outcome.path.clone());
                        }
                    }
                    self.prune_cleaned_item_ids(&cleaned_ids);
                    if !cleaned_paths.is_empty() {
                        self.app_remnants
                            .retain(|r| !cleaned_paths.contains(&r.path));
                    }
                }
                self.set_banner(
                    StatusLevel::Success,
                    format!(
                        "Cleaned {} items ({} skipped, {} failed)",
                        summary.succeeded_count, summary.skipped_count, summary.failed_count
                    ),
                );
                self.last_clean_summary = Some(summary);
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
            }
            CoreEvent::AgentTick(snap) => {
                self.finish_busy(BusyOp::AgentsScan);
                open_all_agent_tree_nodes(&mut self.agent_tree_state, &snap.roots, &[]);
                self.agents = Some(snap);
                self.clamp_selections();
            }
            CoreEvent::AgentsReaped(report) => {
                self.finish_busy(BusyOp::Reap);
                self.set_banner(
                    StatusLevel::Info,
                    format!(
                        "Reaped {:?} (protected skipped: {:?})",
                        report.reaped_pids, report.skipped_protected_pids
                    ),
                );
                self.last_reap_report = Some(report);
            }
            CoreEvent::DiskTreeReady(tree) => {
                self.finish_busy(BusyOp::DiskTree);
                self.disk_breadcrumb.clear();
                self.disk_selected = 0;
                self.disk_tree = Some(tree);
                self.clamp_selections();
            }
            CoreEvent::LargeOldReady(entries) => {
                self.finish_busy(BusyOp::DiskLargeOld);
                self.large_files = entries;
                self.clamp_selections();
            }
            CoreEvent::DuplicatesReady {
                duplicates,
                hygiene,
            } => {
                self.finish_busy(BusyOp::DiskDuplicates);
                self.duplicates = Some(duplicates);
                self.hygiene = Some(hygiene);
                self.clamp_selections();
            }
            CoreEvent::JunkSnapshotSaved { count } => {
                self.finish_busy(BusyOp::Snapshot);
                self.set_banner(
                    StatusLevel::Success,
                    format!("Captured {count} directory snapshots."),
                );
            }
            CoreEvent::JunkReportReady(report) => {
                self.finish_busy(BusyOp::JunkReport);
                self.junk_report = Some(report);
                self.clamp_selections();
            }
            CoreEvent::RadarTimerUpdated(status) => {
                self.finish_busy(BusyOp::RadarTimer);
                self.set_banner(StatusLevel::Info, status.detail.clone());
                self.radar_timer = Some(status);
            }
            CoreEvent::AuditLogsReady(logs) => {
                self.finish_busy(BusyOp::AuditLogs);
                self.audit_logs = logs;
                self.clamp_selections();
            }
            CoreEvent::StartupListReady(entries) => {
                self.finish_busy(BusyOp::ToolsStartup);
                self.startup_entries = entries;
                self.clamp_selections();
            }
            CoreEvent::StartupUpdated { id, enabled } => {
                if let Some(entry) = self.startup_entries.iter_mut().find(|e| e.id == id) {
                    entry.enabled = enabled;
                }
                self.set_banner(
                    StatusLevel::Success,
                    format!("Startup entry {id} -> enabled={enabled}"),
                );
            }
            CoreEvent::UninstallerReady { apps, remnants } => {
                self.finish_busy(BusyOp::ToolsApps);
                self.installed_apps = apps;
                self.app_remnants = remnants;
                self.clamp_selections();
            }
            CoreEvent::ConfigUpdated(cfg) => {
                self.theme_kind = cfg.theme;
                self.language = cfg.lang;
                self.config = cfg;
                self.set_banner(
                    StatusLevel::Success,
                    tr(self.language, "status.config_saved"),
                );
            }
            CoreEvent::Error(msg) => {
                self.busy_ops.clear();
                self.is_busy = false;
                self.busy_label = None;
                self.set_banner(StatusLevel::Error, msg);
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
            }
            Action::OpenCommandPalette => {
                self.command_palette = Some(CommandPaletteState::default());
            }
            Action::OpenSearch => {
                self.search_active = true;
            }
            Action::NextTab => {
                self.active_tab = self.active_tab.next();
                effects.extend(self.effects_for_tab_entry());
            }
            Action::PrevTab => {
                self.active_tab = self.active_tab.prev();
                effects.extend(self.effects_for_tab_entry());
            }
            Action::SelectTab(tab) => {
                self.active_tab = tab;
                effects.extend(self.effects_for_tab_entry());
            }
            Action::CycleTheme => {
                self.theme_kind = next_theme(self.theme_kind);
                self.config.theme = self.theme_kind;
                self.set_banner(
                    StatusLevel::Info,
                    format!("Theme: {}", theme_name(self.theme_kind)),
                );
            }
            Action::CycleLanguage => {
                self.language = next_language(self.language);
                self.config.lang = self.language;
                self.set_banner(StatusLevel::Info, format!("Language: {:?}", self.language));
            }
            Action::SaveConfig => {
                self.config.theme = self.theme_kind;
                self.config.lang = self.language;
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
                    self.elevation_modal = None;
                } else if self.confirm_modal.is_some() {
                    self.confirm_modal = None;
                } else if self.search_active {
                    self.search_active = false;
                    self.search_input.reset();
                    self.clamp_selections();
                } else if !self.search_input.value().is_empty() {
                    self.search_input.reset();
                    self.clamp_selections();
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
                            }));
                        }
                    }
                }
            }
            Action::MoveUp => self.move_selection(-1),
            Action::MoveDown => self.move_selection(1),
            Action::MoveLeft => self.switch_subview(-1),
            Action::MoveRight => self.switch_subview(1),
            Action::EnterItem => {
                effects.extend(self.enter_current_item());
            }
            Action::GoBack => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    self.disk_breadcrumb.pop();
                    self.disk_selected = 0;
                }
            }
            Action::ToggleSelect => {
                effects.extend(self.toggle_current_selection());
            }
            Action::SelectSafe => {
                self.select_safe_items();
            }
            Action::TriggerScan => {
                effects.extend(self.trigger_tab_scan());
            }
            Action::TriggerClean => {
                if !matches!(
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
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message: format!(
                                "Move {} selected item(s) ({}) to Trash?",
                                items.len(),
                                crate::components::widgets::format_bytes(total_bytes)
                            ),
                            action: ConfirmAction::CleanSelected,
                        });
                    }
                }
            }
            Action::OpenElevationModal => {
                if let Some(item) = self.focused_clean_item().cloned() {
                    if let Some(plan) = item.requires_elevation.clone() {
                        self.elevation_modal = Some(ElevationModal { item, plan });
                    } else {
                        self.set_banner(
                            StatusLevel::Info,
                            "Selected item does not require elevation.",
                        );
                    }
                }
            }
            Action::ExecuteElevation => {
                if let Some(modal) = self.elevation_modal.take() {
                    effects.push(TuiEffect::RunElevated {
                        item: modal.item,
                        plan: modal.plan,
                    });
                }
            }
            Action::CopyElevationCmd => {
                let cmd = self
                    .elevation_modal
                    .as_ref()
                    .map(|m| m.plan.display_command())
                    .or_else(|| {
                        self.focused_clean_item()
                            .and_then(|i| i.requires_elevation.as_ref())
                            .map(ElevationPlan::display_command)
                    });
                if let Some(cmd_str) = cmd {
                    effects.push(TuiEffect::CopyClipboard(cmd_str));
                } else {
                    self.set_banner(StatusLevel::Info, "No elevation command for current item.");
                }
            }
            Action::ReapSelected => {
                let flat = self.flattened_agents();
                if let Some((_, node)) = flat
                    .get(clamp_index(self.agent_selected, flat.len()))
                    .map(|(d, n)| (*d, (*n).clone()))
                {
                    let reap = ReapAction::GracefulKill { pid: node.pid };
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message: format!(
                            "Send SIGTERM -> SIGKILL to agent `{}` (PID {})?",
                            node.name, node.pid
                        ),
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
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message: format!(
                            "Force tree-kill process group rooted at `{}` (PID {})?",
                            node.name, node.pid
                        ),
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
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message: format!(
                                "Send SIGCHLD / reap parent PID {parent_pid} for zombie PID {}?",
                                node.pid
                            ),
                            action: ConfirmAction::ReapAgent(reap),
                        });
                    } else {
                        self.set_banner(
                            StatusLevel::Warning,
                            "Selected process is not a TrueZombie with known parent PID.",
                        );
                    }
                }
            }
            Action::ReapAllOrphans => {
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "modal.confirm_title").to_string(),
                    message: "Reap all orphaned coding agent helpers and runaways?".to_string(),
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
                    interval_minutes: 15,
                }));
            }
            Action::UninstallRadarTimer => {
                self.start_busy(BusyOp::RadarTimer, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::UninstallRadarTimer));
            }
            Action::MouseClick(col, row) => {
                if self.show_help
                    || self.command_palette.is_some()
                    || self.elevation_modal.is_some()
                    || self.confirm_modal.is_some()
                {
                    return effects;
                }
                if let Some((tab, _)) = self
                    .tab_bar_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                {
                    let target = *tab;
                    self.active_tab = target;
                    effects.extend(self.effects_for_tab_entry());
                } else if let Some((sub_idx, _)) = self
                    .subview_bar_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                {
                    self.select_subview_index(*sub_idx);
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
                    } else {
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let offset = self.active_list_scroll_offset();
                        self.set_selection_index(offset.saturating_add(rel));
                    }
                }
            }
            Action::MouseScroll(delta) => {
                self.move_selection(delta as isize);
            }
        }
        effects
    }

    fn handle_text_input(&mut self, key: KeyEvent) {
        let evt = CrosstermEvent::Key(key);
        if let Some(req) = to_input_request(&evt) {
            if let Some(palette) = &mut self.command_palette {
                palette.input.handle(req);
                palette.selected = 0;
            } else if self.search_active {
                self.search_input.handle(req);
                self.cleaner_selected = 0;
                self.dev_selected = 0;
                self.agent_selected = 0;
                self.disk_selected = 0;
                self.radar_selected = 0;
                self.tools_selected = 0;
            }
        }
    }

    fn effects_for_tab_entry(&mut self) -> Vec<TuiEffect> {
        match self.active_tab {
            TabId::Dashboard | TabId::Monitor => {
                vec![TuiEffect::DispatchCore(CoreCommand::SampleResources)]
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
                    DiskSubView::Duplicates => self.duplicates.is_none(),
                };
                if needs_scan {
                    self.trigger_tab_scan()
                } else {
                    Vec::new()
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
                self.start_busy(BusyOp::ToolsStartup, None);
                vec![
                    TuiEffect::DispatchCore(CoreCommand::FindAppRemnants { app_filter: None }),
                    TuiEffect::DispatchCore(CoreCommand::ListStartup),
                ]
            }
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
                })]
            }
            TabId::Disk => {
                let root = self.paths.home.clone();
                match self.disk_subview {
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
                                min_size_bytes: 50 * 1024 * 1024,
                                min_age_days: None,
                                top: 30,
                            },
                        })]
                    }
                    DiskSubView::Duplicates => {
                        self.start_busy(BusyOp::DiskDuplicates, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::FindDuplicates {
                            root,
                            min_size_bytes: 1024 * 1024,
                            include_empty_broken: true,
                        })]
                    }
                }
            }
            TabId::Monitor => vec![TuiEffect::DispatchCore(CoreCommand::SampleResources)],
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
                self.start_busy(BusyOp::ToolsApps, Some(scan_label.clone()));
                self.start_busy(BusyOp::ToolsStartup, Some(scan_label));
                vec![
                    TuiEffect::DispatchCore(CoreCommand::FindAppRemnants { app_filter: None }),
                    TuiEffect::DispatchCore(CoreCommand::ListStartup),
                ]
            }
        }
    }

    fn move_selection(&mut self, delta: isize) {
        if self.show_help {
            if delta < 0 {
                self.help_scroll = self.help_scroll.saturating_sub(delta.unsigned_abs() as u16);
            } else {
                self.help_scroll = self.help_scroll.saturating_add(delta as u16);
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

        match self.active_tab {
            TabId::Cleaner => {
                let len = self.cleaner_items().len();
                self.cleaner_selected = shift_index(self.cleaner_selected, delta, len);
            }
            TabId::DevCaches => {
                let len = self.dev_items().len();
                self.dev_selected = shift_index(self.dev_selected, delta, len);
            }
            TabId::Disk => {
                let len = match self.disk_subview {
                    DiskSubView::Tree => self.filtered_disk_children().len(),
                    DiskSubView::LargeOld => self.filtered_large_files().len(),
                    DiskSubView::Duplicates => self.filtered_duplicate_groups().len(),
                };
                self.disk_selected = shift_index(self.disk_selected, delta, len);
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
                ToolsSubView::Settings => {
                    self.settings_selected = shift_index(self.settings_selected, delta, 5);
                }
            },
            TabId::Dashboard | TabId::Monitor => {}
        }
    }

    fn active_list_scroll_offset(&self) -> usize {
        match self.active_tab {
            TabId::Cleaner => self.cleaner_list_state.offset(),
            TabId::DevCaches => self.dev_table_state.offset(),
            TabId::Disk => match self.disk_subview {
                DiskSubView::Tree => self.disk_tree_table_state.offset(),
                DiskSubView::LargeOld => self.disk_large_table_state.offset(),
                DiskSubView::Duplicates => self.disk_dupes_list_state.offset(),
            },
            TabId::Agents => self.agent_tree_state.get_offset(),
            TabId::JunkRadar => match self.radar_subview {
                RadarSubView::Writers => self.radar_writers_table_state.offset(),
                RadarSubView::Growth => self.radar_growth_table_state.offset(),
                RadarSubView::Audit => self.radar_audit_table_state.offset(),
            },
            TabId::Tools => match self.tools_subview {
                ToolsSubView::Apps => self.tools_apps_table_state.offset(),
                ToolsSubView::Startup => self.tools_startup_table_state.offset(),
                ToolsSubView::Settings => self.tools_settings_list_state.offset(),
            },
            TabId::Dashboard | TabId::Monitor => 0,
        }
    }

    fn select_subview_index(&mut self, idx: usize) {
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
                    ToolsSubView::Settings,
                ];
                if let Some(&sub) = order.get(idx) {
                    self.tools_subview = sub;
                    self.tools_selected = 0;
                }
            }
            _ => {}
        }
    }

    fn set_selection_index(&mut self, index: usize) {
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
                let len = match self.disk_subview {
                    DiskSubView::Tree => self.filtered_disk_children().len(),
                    DiskSubView::LargeOld => self.filtered_large_files().len(),
                    DiskSubView::Duplicates => self.filtered_duplicate_groups().len(),
                };
                if len > 0 {
                    self.disk_selected = index.min(len - 1);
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
                ToolsSubView::Settings => {
                    self.settings_selected = index.min(4);
                }
            },
            _ => {}
        }
    }

    fn switch_subview(&mut self, dir: isize) {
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
                }
            }
            _ => {}
        }
    }

    fn enter_current_item(&mut self) -> Vec<TuiEffect> {
        match self.active_tab {
            TabId::Disk if self.disk_subview == DiskSubView::Tree => {
                let children = self.filtered_disk_children();
                let idx = clamp_index(self.disk_selected, children.len());
                if let Some(child) = children.get(idx)
                    && child.is_dir
                {
                    let name = child.name.clone();
                    self.disk_breadcrumb.push(name);
                    self.disk_selected = 0;
                }
                Vec::new()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Settings => {
                self.activate_selected_setting()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Startup => {
                self.toggle_selected_startup()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Apps => {
                let apps = self.filtered_installed_apps();
                let idx = clamp_index(self.tools_selected, apps.len());
                if let Some((name, identifier)) = apps
                    .get(idx)
                    .map(|a| (a.name.clone(), a.identifier.clone()))
                {
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message: format!("Remove leftover remnants for `{name}`?"),
                        action: ConfirmAction::UninstallApp {
                            identifier,
                            remnants_only: true,
                        },
                    });
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn toggle_current_selection(&mut self) -> Vec<TuiEffect> {
        match self.active_tab {
            TabId::Cleaner => {
                let items: Vec<CleanItem> = self.cleaner_items().into_iter().cloned().collect();
                let idx = clamp_index(self.cleaner_selected, items.len());
                if let Some(item) = items.get(idx) {
                    if let Some(plan) = item.requires_elevation.clone() {
                        self.elevation_modal = Some(ElevationModal {
                            item: item.clone(),
                            plan,
                        });
                    } else {
                        self.toggle_item_id(&item.id);
                    }
                }
                Vec::new()
            }
            TabId::DevCaches => {
                let items: Vec<CleanItem> = self.dev_items().into_iter().cloned().collect();
                let idx = clamp_index(self.dev_selected, items.len());
                if let Some(item) = items.get(idx) {
                    if let Some(plan) = item.requires_elevation.clone() {
                        self.elevation_modal = Some(ElevationModal {
                            item: item.clone(),
                            plan,
                        });
                    } else {
                        self.toggle_item_id(&item.id);
                    }
                }
                Vec::new()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Startup => {
                self.toggle_selected_startup()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Settings => {
                self.activate_selected_setting()
            }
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

    fn activate_selected_setting(&mut self) -> Vec<TuiEffect> {
        match self.settings_selected {
            0 => {
                self.theme_kind = next_theme(self.theme_kind);
                self.config.theme = self.theme_kind;
            }
            1 => {
                self.language = next_language(self.language);
                self.config.lang = self.language;
            }
            2 => {
                self.config.idle_days = match self.config.idle_days {
                    7 => 14,
                    14 => 30,
                    _ => 7,
                };
            }
            3 | 4 => {
                self.set_banner(
                    StatusLevel::Info,
                    tr(self.language, "status.settings_readonly"),
                );
            }
            _ => {}
        }
        Vec::new()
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
        self.set_banner(
            StatusLevel::Success,
            format!("Selected {added} safe/stale items."),
        );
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

fn open_all_agent_tree_nodes(state: &mut TreeState<u32>, nodes: &[AgentNode], prefix: &[u32]) {
    for node in nodes {
        if !node.children.is_empty() {
            let mut path = prefix.to_vec();
            path.push(node.pid);
            state.open(path.clone());
            open_all_agent_tree_nodes(state, &node.children, &path);
        }
    }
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
    let full = frame.area();
    let palette = state.palette();

    // Paint base background
    frame.render_widget(
        ratatui::widgets::Block::default().style(palette.base_style()),
        full,
    );

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(full);

    mini_hud::render_header(frame, outer[0], state);
    state.content_area = outer[1];
    state.list_body_area = Rect::default();
    state.subview_bar_areas.clear();

    match state.active_tab {
        TabId::Dashboard => views::dashboard::render(frame, outer[1], state),
        TabId::Cleaner => views::cleaner::render(frame, outer[1], state),
        TabId::DevCaches => views::dev_caches::render(frame, outer[1], state),
        TabId::Disk => views::disk::render(frame, outer[1], state),
        TabId::Monitor => views::monitor::render(frame, outer[1], state),
        TabId::Agents => views::agents::render(frame, outer[1], state),
        TabId::JunkRadar => views::junk_radar::render(frame, outer[1], state),
        TabId::Tools => views::tools::render(frame, outer[1], state),
    }

    mini_hud::render_mini_hud(frame, outer[2], state);
    modals::render_active_overlays(frame, full, state);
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

fn ensure_panic_hook_installed() {
    PANIC_HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if GUARD_PANIC_ACTIVE.swap(false, Ordering::SeqCst) {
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

async fn suspend_for_elevation_outcome_with_runner<O, F>(
    guard: &mut TerminalGuard<O>,
    backend: &Arc<dyn CoreBackend>,
    item: &CleanItem,
    plan: &ElevationPlan,
    runner: F,
) -> Result<ElevationRunResult, TuiError>
where
    O: TerminalOps,
    F: FnOnce(&ElevationPlan) -> Result<bool, String>,
{
    guard.suspend()?;
    let run_res = runner(plan);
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
    suspend_for_elevation_outcome_with_runner(guard, backend, item, plan, runner)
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
    suspend_for_elevation_with_runner(guard, backend, item, plan, |p| {
        println!(
            "\n[broomie] Running elevated command: {}\n",
            p.display_command()
        );
        std::process::Command::new(&p.command)
            .args(&p.args)
            .status()
            .map(|st| st.success())
            .map_err(|e| e.to_string())
    })
    .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TaskKind {
    DetectPlatform,
    Resources,
    CleanerScan,
    Clean,
    ElevatedAudit,
    Reap,
    DiskTree,
    DiskLargeOld,
    DiskDuplicates,
    AgentsScan,
    Snapshot,
    JunkReport,
    RadarTimer,
    AuditLogs,
    ToolsApps,
    ToolsStartup,
    Uninstall,
    StartupToggle,
    SaveConfig,
}

impl TaskKind {
    fn from_command(cmd: &CoreCommand) -> Self {
        match cmd {
            CoreCommand::DetectPlatform => Self::DetectPlatform,
            CoreCommand::SampleResources => Self::Resources,
            CoreCommand::ScanCleaners { .. } => Self::CleanerScan,
            CoreCommand::CleanItems { .. } => Self::Clean,
            CoreCommand::RecordElevatedAudit { .. } => Self::ElevatedAudit,
            CoreCommand::ReapAgents { .. } => Self::Reap,
            CoreCommand::ScanDisk { .. } => Self::DiskTree,
            CoreCommand::FindLargeOld { .. } => Self::DiskLargeOld,
            CoreCommand::FindDuplicates { .. } => Self::DiskDuplicates,
            CoreCommand::ScanAgents => Self::AgentsScan,
            CoreCommand::TakeJunkSnapshot => Self::Snapshot,
            CoreCommand::GenerateJunkReport { .. } => Self::JunkReport,
            CoreCommand::InstallRadarTimer { .. } | CoreCommand::UninstallRadarTimer => {
                Self::RadarTimer
            }
            CoreCommand::ListAuditLogs { .. } => Self::AuditLogs,
            CoreCommand::FindAppRemnants { .. } | CoreCommand::ListInstalledApps => Self::ToolsApps,
            CoreCommand::ListStartup => Self::ToolsStartup,
            CoreCommand::UninstallApp { .. } => Self::Uninstall,
            CoreCommand::SetStartupEnabled { .. } => Self::StartupToggle,
            CoreCommand::SaveConfig(_) => Self::SaveConfig,
        }
    }

    fn is_cancellable_scan(self) -> bool {
        matches!(
            self,
            Self::CleanerScan
                | Self::DiskTree
                | Self::DiskLargeOld
                | Self::DiskDuplicates
                | Self::AgentsScan
                | Self::JunkReport
                | Self::AuditLogs
                | Self::ToolsApps
                | Self::ToolsStartup
        )
    }

    fn busy_op(self) -> Option<BusyOp> {
        match self {
            Self::CleanerScan => Some(BusyOp::CleanerScan),
            Self::Clean => Some(BusyOp::Clean),
            Self::Reap => Some(BusyOp::Reap),
            Self::DiskTree => Some(BusyOp::DiskTree),
            Self::DiskLargeOld => Some(BusyOp::DiskLargeOld),
            Self::DiskDuplicates => Some(BusyOp::DiskDuplicates),
            Self::AgentsScan => Some(BusyOp::AgentsScan),
            Self::Snapshot => Some(BusyOp::Snapshot),
            Self::JunkReport => Some(BusyOp::JunkReport),
            Self::RadarTimer => Some(BusyOp::RadarTimer),
            Self::AuditLogs => Some(BusyOp::AuditLogs),
            Self::ToolsApps => Some(BusyOp::ToolsApps),
            Self::ToolsStartup => Some(BusyOp::ToolsStartup),
            Self::Uninstall => Some(BusyOp::Uninstall),
            Self::DetectPlatform
            | Self::Resources
            | Self::ElevatedAudit
            | Self::StartupToggle
            | Self::SaveConfig => None,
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
    resource_in_flight: bool,
}

impl TaskTracker {
    fn new(root_cancel: CancellationToken) -> Self {
        Self {
            root_cancel,
            slots: HashMap::new(),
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

        tokio::spawn(async move {
            let res = backend.execute(cmd, local_tx, child_cancel.clone()).await;
            if let Err(join_err) = fwd_handle.await {
                tracing::debug!(%join_err, "event forwarder task ended unexpectedly");
            }
            if let Err(err) = res
                && !(matches!(err, BroomieError::Cancelled) || child_cancel.is_cancelled())
                && let Err(send_err) = tagged_tx
                    .send(TaggedCoreMsg::Event {
                        kind,
                        generation: next_gen,
                        event: Box::new(CoreEvent::Error(err.to_string())),
                    })
                    .await
            {
                tracing::debug!(%send_err, "tagged event channel closed");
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
        if kind == TaskKind::Resources
            && self
                .slots
                .get(&kind)
                .is_some_and(|(cur, _)| *cur == generation)
        {
            self.resource_in_flight = false;
        }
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
}

impl Drop for InputReaderHandle {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// Runs the interactive 8-tab Ratatui TUI until the user exits (`q` / `Ctrl+C`).
pub async fn run_tui(
    backend: Arc<dyn CoreBackend>,
    initial_tab: Option<TabId>,
) -> Result<(), TuiError> {
    let mut guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(std::io::stdout()))?;
    terminal.clear()?;

    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        initial_tab,
    );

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
    for effect in state.effects_for_tab_entry() {
        if let TuiEffect::DispatchCore(cmd) = effect {
            tracker.spawn(backend.clone(), cmd, core_tx.clone());
        }
    }

    let mut resource_tick = tokio::time::interval(Duration::from_secs(2));
    resource_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ui_tick = tokio::time::interval(Duration::from_millis(150));
    ui_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut running = true;
    let mut needs_redraw = true;
    while running {
        if needs_redraw {
            terminal.draw(|frame| render_app(frame, &mut state))?;
            needs_redraw = false;
        }

        tokio::select! {
            core_opt = core_rx.recv() => {
                let Some(msg) = core_opt else {
                    break;
                };
                match msg {
                    TaggedCoreMsg::Event {
                        kind,
                        generation,
                        event,
                    } => {
                        if tracker.is_current(kind, generation) {
                            match *event {
                                CoreEvent::Error(msg) => {
                                    if let Some(op) = kind.busy_op() {
                                        state.finish_busy(op);
                                    }
                                    state.set_banner(StatusLevel::Error, msg);
                                }
                                other => state.apply_event(other),
                            }
                            needs_redraw = true;
                        }
                    }
                    TaggedCoreMsg::Done { kind, generation } => {
                        tracker.mark_done(kind, generation);
                        if tracker.is_current(kind, generation)
                            && let Some(op) = kind.busy_op()
                        {
                            let was_busy = state.is_busy;
                            state.finish_busy(op);
                            if was_busy != state.is_busy {
                                needs_redraw = true;
                            }
                        }
                    }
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
                                reader.stop_and_join();
                            }
                            let elev_res = suspend_for_elevation_outcome_with_runner(
                                &mut guard,
                                &backend,
                                &item,
                                &plan,
                                |p| {
                                    println!(
                                        "\n[broomie] Running elevated command: {}\n",
                                        p.display_command()
                                    );
                                    std::process::Command::new(&p.command)
                                        .args(&p.args)
                                        .status()
                                        .map(|st| st.success())
                                        .map_err(|e| e.to_string())
                                },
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
                    }
                }
            }
            Some(clip_res) = clip_rx.recv() => {
                state.copy_elevation_cmd_with(&clip_res.cmd, |_| clip_res.result);
                needs_redraw = true;
            }
            _ = resource_tick.tick() => {
                tracker.spawn(backend.clone(), CoreCommand::SampleResources, core_tx.clone());
            }
            _ = ui_tick.tick() => {
                if state.is_busy {
                    state.throbber_state.calc_next();
                    needs_redraw = true;
                }
            }
        }
    }

    cancel.cancel();
    drop(input_rx);
    if let Some(mut reader) = input_reader.take() {
        reader.stop_and_join();
    }
    guard.restore();
    drop(clipboard_worker);
    Ok(())
}

/// Returns the default initial [`PathBuf`] used when scanning disk spaces.
pub fn default_disk_root(paths: &StandardPaths) -> PathBuf {
    paths.home.clone()
}
