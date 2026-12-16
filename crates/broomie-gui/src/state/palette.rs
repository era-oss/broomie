use std::path::PathBuf;

use broomie_core::Language;
use broomie_core::monitor::{TriggerActionKind, TriggerComparator, TriggerMetric};
use broomie_i18n::tr;
use serde::{Deserialize, Serialize};

/// Maximum rows rendered per page in large GUI lists before pagination controls appear.
pub const GUI_LIST_PAGE_SIZE: usize = 50;

/// Identifiers for paginated large lists across GUI views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuiListKind {
    Cleaner,
    BrowserDomains,
    CloudItems,
    DevCaches,
    AppsInstalled,
    AppsOrphans,
    AppsOutdated,
    AppsStartup,
    AppsExtensions,
    AppsPersistence,
    Logs,
    Agents,
    AgentsMcpFindings,
    DiskChildren,
    DiskFlatFiles,
    DiskExactDupes,
    DiskMediaDupes,
    DiskSnapshots,
    DiskHygiene,
    DiskHygieneEmptyDirs,
    DiskHygieneBrokenSymlinks,
    DiskHygieneBrokenFiles,
    DiskHygieneBadExtensions,
    RecoverySnapshots,
    RecoveryDeepScan,
    RecoveryQuarantine,
    CleanerPrivacyPerms,
    CleanerPupFindings,
    DiskUnreadablePaths,
    MonitorAppGroups,
    DevAiDuplicates,
    DevAiModels,
    DevAiOrphans,
    DevAgentStorage,
    DevGitWorktrees,
    DevGitRepos,
    DevInfraXcode,
    DevInfraAndroidGradle,
    DevInfraToolchains,
    DevInfraVmDisks,
    AgentsMcpServers,
    AgentsMcpToxicFlows,
    OptimizeRules,
    RadarSentinelEvents,
}

/// Interface complexity mode (`Standard` streamlined vs `Power` full forensics & tuning).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GuiUiMode {
    #[default]
    Standard,
    Power,
}

impl GuiUiMode {
    pub const fn is_power(self) -> bool {
        matches!(self, Self::Power)
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Standard => "ui_mode.standard",
            Self::Power => "ui_mode.power",
        }
    }

    pub const fn toggle(self) -> Self {
        match self {
            Self::Standard => Self::Power,
            Self::Power => Self::Standard,
        }
    }
}

impl From<broomie_core::UiMode> for GuiUiMode {
    fn from(mode: broomie_core::UiMode) -> Self {
        match mode {
            broomie_core::UiMode::Standard => Self::Standard,
            broomie_core::UiMode::Power => Self::Power,
        }
    }
}

impl From<GuiUiMode> for broomie_core::UiMode {
    fn from(mode: GuiUiMode) -> Self {
        match mode {
            GuiUiMode::Standard => Self::Standard,
            GuiUiMode::Power => Self::Power,
        }
    }
}

/// Per-section scan freshness metadata used to gate redundant rescans on `GuiAction::Navigate`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SectionCacheMeta {
    pub loaded_once: bool,
    pub last_loaded_at: Option<std::time::Instant>,
    pub dirty: bool,
}

impl SectionCacheMeta {
    pub fn mark_loaded(&mut self) {
        self.loaded_once = true;
        self.last_loaded_at = Some(std::time::Instant::now());
        self.dirty = false;
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub fn needs_refresh(&self, ttl: std::time::Duration) -> bool {
        if !self.loaded_once || self.dirty {
            return true;
        }
        match self.last_loaded_at {
            Some(ts) => ts.elapsed() >= ttl,
            None => true,
        }
    }
}

/// Ephemeral UI state for Disk view controls (histogram hover, snapshot diff selection).
#[derive(Debug, Clone, Default)]
pub struct DiskUiLocalState {
    pub large_hist_hover: Option<usize>,
    pub snapshot_label_preset: usize,
    pub pair_before_id: Option<String>,
    pub pair_after_id: Option<String>,
    pub last_disk_root: PathBuf,
    pub last_snapshot_ids: Vec<String>,
    pub last_large_count: usize,
}

/// Ephemeral context-menu anchor for Space Lens Treemap.
#[derive(Debug, Clone)]
pub struct TreemapContextMenuState {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub is_dir: bool,
    #[cfg(feature = "rune-ui")]
    pub point: rune::PointerPress,
}

#[derive(Debug, Clone, Default)]
struct GuiUiEphemeralInner {
    treemap_ctx_menu: Option<TreemapContextMenuState>,
    treemap_card_hovered: Option<PathBuf>,
    disk_local: DiskUiLocalState,
}

/// Per-instance ephemeral UI state stored on [`GuiState`] (replacing process-global `thread_local!`s).
#[derive(Debug, Default)]
pub struct GuiUiEphemeral {
    inner: std::sync::Mutex<GuiUiEphemeralInner>,
}

impl Clone for GuiUiEphemeral {
    fn clone(&self) -> Self {
        let cloned = self.inner.lock().map(|g| g.clone()).unwrap_or_default();
        Self {
            inner: std::sync::Mutex::new(cloned),
        }
    }
}

impl GuiUiEphemeral {
    pub fn clear_treemap(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.treemap_ctx_menu = None;
            guard.treemap_card_hovered = None;
        }
    }

    pub fn treemap_ctx_menu(&self) -> Option<TreemapContextMenuState> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.treemap_ctx_menu.clone())
    }

    pub fn set_treemap_ctx_menu(&self, next: Option<TreemapContextMenuState>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.treemap_ctx_menu = next;
        }
    }

    pub fn set_treemap_card_hovered(&self, next: Option<PathBuf>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.treemap_card_hovered = next;
        }
    }

    pub fn is_treemap_card_hovered(&self, path: &std::path::Path) -> bool {
        self.inner
            .lock()
            .ok()
            .is_some_and(|g| g.treemap_card_hovered.as_deref() == Some(path))
    }

    pub fn sync_disk_local(
        &self,
        disk_root: &std::path::Path,
        large_count: usize,
        cur_ids: Vec<String>,
    ) -> DiskUiLocalState {
        let Ok(mut guard) = self.inner.lock() else {
            return DiskUiLocalState::default();
        };
        let entry = &mut guard.disk_local;
        if entry.last_disk_root != disk_root {
            entry.large_hist_hover = None;
            entry.pair_before_id = None;
            entry.pair_after_id = None;
            entry.snapshot_label_preset = 0;
            entry.last_disk_root = disk_root.to_path_buf();
        }
        if entry.last_large_count != large_count {
            entry.large_hist_hover = None;
            entry.last_large_count = large_count;
        }
        if entry.last_snapshot_ids != cur_ids {
            let had_any_overlap = !entry.last_snapshot_ids.is_empty()
                && entry
                    .last_snapshot_ids
                    .iter()
                    .any(|old| cur_ids.contains(old));
            if !had_any_overlap && !entry.last_snapshot_ids.is_empty() {
                entry.pair_before_id = None;
                entry.pair_after_id = None;
                entry.snapshot_label_preset = 0;
            } else {
                if entry
                    .pair_before_id
                    .as_ref()
                    .is_some_and(|id| !cur_ids.contains(id))
                {
                    entry.pair_before_id = None;
                }
                if entry
                    .pair_after_id
                    .as_ref()
                    .is_some_and(|id| !cur_ids.contains(id))
                {
                    entry.pair_after_id = None;
                }
            }
            entry.last_snapshot_ids = cur_ids;
        }
        entry.clone()
    }

    pub fn update_disk_local(&self, f: impl FnOnce(&mut DiskUiLocalState)) {
        if let Ok(mut guard) = self.inner.lock() {
            f(&mut guard.disk_local);
        }
    }
}

/// 5-Group Sidebar IA mapping cleanly onto [`GuiSection`] (`CleanStorage` & `SafetyRecovery` strictly isolated).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GuiSidebarGroup {
    CleanStorage,
    AppsTune,
    SafetyRecovery,
    MonitorAi,
    AppSystem,
}

impl GuiSidebarGroup {
    pub const ALL: [GuiSidebarGroup; 5] = [
        Self::CleanStorage,
        Self::AppsTune,
        Self::SafetyRecovery,
        Self::MonitorAi,
        Self::AppSystem,
    ];

    /// Maps a [`GuiSection`] to its owning sidebar group (`None` for top anchor `Dashboard` and footer `Logs`).
    pub const fn from_section(section: GuiSection) -> Option<Self> {
        match section {
            GuiSection::Cleaner | GuiSection::DevCaches | GuiSection::Disk => {
                Some(Self::CleanStorage)
            }
            GuiSection::AppsStartup | GuiSection::Optimize => Some(Self::AppsTune),
            GuiSection::Recovery => Some(Self::SafetyRecovery),
            GuiSection::Monitor | GuiSection::Agents | GuiSection::JunkRadar => {
                Some(Self::MonitorAi)
            }
            GuiSection::Settings | GuiSection::Update | GuiSection::About => Some(Self::AppSystem),
            GuiSection::Dashboard | GuiSection::Logs => None,
        }
    }

    /// Ordered [`GuiSection`]s rendered under this sidebar group header.
    pub const fn sections(self) -> &'static [GuiSection] {
        match self {
            Self::CleanStorage => &[GuiSection::Cleaner, GuiSection::DevCaches, GuiSection::Disk],
            Self::AppsTune => &[GuiSection::AppsStartup, GuiSection::Optimize],
            Self::SafetyRecovery => &[GuiSection::Recovery],
            Self::MonitorAi => &[
                GuiSection::Monitor,
                GuiSection::Agents,
                GuiSection::JunkRadar,
            ],
            Self::AppSystem => &[GuiSection::Settings, GuiSection::Update, GuiSection::About],
        }
    }

    /// Primary [`GuiSection`] inside this sidebar group.
    pub const fn default_section(self) -> GuiSection {
        match self {
            Self::CleanStorage => GuiSection::Cleaner,
            Self::AppsTune => GuiSection::AppsStartup,
            Self::SafetyRecovery => GuiSection::Recovery,
            Self::MonitorAi => GuiSection::Monitor,
            Self::AppSystem => GuiSection::Settings,
        }
    }

    /// Stable Rune element key for this sidebar group header.
    pub const fn group_key(self) -> &'static str {
        match self {
            Self::CleanStorage => "sidebar-group-clean-storage",
            Self::AppsTune => "sidebar-group-apps-tune",
            Self::SafetyRecovery => "sidebar-group-safety-recovery",
            Self::MonitorAi => "sidebar-group-monitor-ai",
            Self::AppSystem => "sidebar-group-app-system",
        }
    }

    /// `broomie-i18n` key for the localized group overline header.
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::CleanStorage => "nav.group.clean_storage",
            Self::AppsTune => "nav.group.apps_tune",
            Self::SafetyRecovery => "nav.group.safety_recovery",
            Self::MonitorAi => "nav.group.monitor_ai",
            Self::AppSystem => "nav.group.app_system",
        }
    }

    /// Concise localized group label resolved via `broomie-i18n`.
    pub fn localized_label(self, lang: Language) -> &'static str {
        tr(lang, self.i18n_key())
    }
}

/// Top-level tabs inside Settings (7 tabs: 5 in Standard, 7 in Power; Update & About live in dedicated sections).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    #[default]
    Appearance,
    CleaningVault,
    SmartCareRules,
    DaemonStartup,
    Permissions,
    Datasets,
    SystemHelper,
}

impl SettingsTab {
    pub const ALL: [Self; 7] = [
        Self::Appearance,
        Self::CleaningVault,
        Self::SmartCareRules,
        Self::DaemonStartup,
        Self::Permissions,
        Self::Datasets,
        Self::SystemHelper,
    ];

    pub fn i18n_key(self) -> &'static str {
        match self {
            Self::Appearance => "gui.state.appearance",
            Self::CleaningVault => "settings.group.cleaning_vault",
            Self::SmartCareRules => "gui.state.smart_care_rules",
            Self::DaemonStartup => "gui.state.daemon_startup",
            Self::Permissions => "gui.state.permissions",
            Self::Datasets => "datasets.tab_label",
            Self::SystemHelper => "helper.tab_label",
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        tr(lang, self.i18n_key())
    }

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(self, Self::Datasets | Self::SystemHelper)
    }

    #[must_use]
    pub const fn visible_in(self, mode: GuiUiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }
}

/// Unified 5-sub-tab Monitor workspace layout (1:1 parity with core and TUI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MonitorSubView {
    #[default]
    Overview,
    Processes,
    Hardware,
    Network,
    Automation,
}

impl MonitorSubView {
    pub const ALL: [Self; 5] = [
        Self::Overview,
        Self::Processes,
        Self::Hardware,
        Self::Network,
        Self::Automation,
    ];

    pub fn i18n_key(self) -> &'static str {
        match self {
            Self::Overview => "nav.section.overview",
            Self::Processes => "monitor.tab.processes",
            Self::Hardware => "gui.state.hardware_sensors",
            Self::Network => "monitor.tab.network",
            Self::Automation => "monitor.tab.automation_boot",
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        tr(lang, self.i18n_key())
    }

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(self, Self::Automation)
    }

    #[must_use]
    pub const fn visible_in(self, mode: GuiUiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }

    #[must_use]
    pub const fn from_core(core: broomie_core::ui_model::MonitorSubView) -> Self {
        match core {
            broomie_core::ui_model::MonitorSubView::Overview => Self::Overview,
            broomie_core::ui_model::MonitorSubView::Processes => Self::Processes,
            broomie_core::ui_model::MonitorSubView::Hardware => Self::Hardware,
            broomie_core::ui_model::MonitorSubView::Network => Self::Network,
            broomie_core::ui_model::MonitorSubView::Automation => Self::Automation,
        }
    }

    #[must_use]
    pub fn visible_list(mode: GuiUiMode) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|v| v.visible_in(mode))
            .collect()
    }
}

/// Internal segmented sub-tabs inside Monitor -> Hardware & Sensors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HardwareSubTab {
    #[default]
    PowerThermals,
    GpuNpu,
    StorageSmart,
}

impl HardwareSubTab {
    pub const ALL: [Self; 3] = [Self::PowerThermals, Self::GpuNpu, Self::StorageSmart];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::PowerThermals => "monitor.hw_tab.power_thermals",
            Self::GpuNpu => "monitor.hw_tab.gpu_npu",
            Self::StorageSmart => "monitor.hw_tab.storage_smart",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::PowerThermals => "power",
            Self::GpuNpu => "gpu",
            Self::StorageSmart => "storage",
        }
    }
}

/// Socket connection state filter inside Monitor -> Network -> Live Traffic & Ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SocketStateFilter {
    #[default]
    All,
    Listen,
    Established,
}

impl SocketStateFilter {
    pub const ALL: [Self; 3] = [Self::All, Self::Listen, Self::Established];

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Listen,
            Self::Listen => Self::Established,
            Self::Established => Self::All,
        }
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::All => "network.sock_state.all",
            Self::Listen => "network.sock_state.listen",
            Self::Established => "network.sock_state.established",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Listen => "listen",
            Self::Established => "established",
        }
    }
}

/// Internal segmented sub-tabs inside Monitor -> Network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkSubTab {
    #[default]
    LiveTrafficPorts,
    TimeMachine,
    SecurityAnomalies,
    Diagnostics,
}

impl NetworkSubTab {
    pub const ALL: [Self; 4] = [
        Self::LiveTrafficPorts,
        Self::TimeMachine,
        Self::SecurityAnomalies,
        Self::Diagnostics,
    ];

    pub const fn is_power_only(self) -> bool {
        !matches!(self, Self::LiveTrafficPorts)
    }

    pub fn visible_list(mode: GuiUiMode) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|t| !t.is_power_only() || mode.is_power())
            .collect()
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::LiveTrafficPorts => "monitor.net_tab.live_ports",
            Self::TimeMachine => "monitor.net_tab.time_machine",
            Self::SecurityAnomalies => "monitor.net_tab.security",
            Self::Diagnostics => "monitor.net_tab.diagnostics",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::LiveTrafficPorts => "live",
            Self::TimeMachine => "timemachine",
            Self::SecurityAnomalies => "security",
            Self::Diagnostics => "diagnostics",
        }
    }
}

/// Internal segmented sub-tabs inside Monitor -> Automation & Boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutomationSubTab {
    #[default]
    TriggersProBalance,
    LocksSleep,
    BootProfiler,
    Exporters,
}

impl AutomationSubTab {
    pub const ALL: [Self; 4] = [
        Self::TriggersProBalance,
        Self::LocksSleep,
        Self::BootProfiler,
        Self::Exporters,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::TriggersProBalance => "monitor.auto_tab.triggers_probalance",
            Self::LocksSleep => "monitor.auto_tab.locks_sleep",
            Self::BootProfiler => "monitor.auto_tab.boot_profiler",
            Self::Exporters => "monitor.auto_tab.exporters",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::TriggersProBalance => "triggers",
            Self::LocksSleep => "locks",
            Self::BootProfiler => "boot",
            Self::Exporters => "exporters",
        }
    }
}

/// Sparkline chart selector inside the Monitor Process Detail Inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessSparklineMetric {
    #[default]
    Cpu,
    Ram,
}

/// Collapsible sections inside the Monitor Process Detail Inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorInspectorSection {
    Ports,
    Paths,
    Cmdline,
}

/// Expansion state for collapsible metadata sections inside the Process Detail Inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorInspectorOpenSections {
    pub ports: bool,
    pub paths: bool,
    pub cmdline: bool,
}

impl Default for MonitorInspectorOpenSections {
    fn default() -> Self {
        Self {
            ports: true,
            paths: true,
            cmdline: false,
        }
    }
}

/// Chart series identifier inside Monitor for hover tooltips and telemetry cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorChartKind {
    Cpu,
    Memory,
    DiskIo,
    Network,
    Gpu,
    Thermals,
    CpuCore,
}

/// Top-level navigation sections rendered in the `broomie` desktop GUI (14 sections: Overview + 12 across 5 Sidebar groups + pinned Logs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GuiSection {
    Dashboard,
    Cleaner,
    DevCaches,
    Disk,
    AppsStartup,
    Optimize,
    Recovery,
    Monitor,
    Agents,
    JunkRadar,
    Settings,
    Update,
    About,
    Logs,
}

impl GuiSection {
    /// Ordered list of all 14 GUI navigation sections matching the 5-group Sidebar order.
    pub const ALL: [GuiSection; 14] = [
        GuiSection::Dashboard,
        GuiSection::Cleaner,
        GuiSection::DevCaches,
        GuiSection::Disk,
        GuiSection::AppsStartup,
        GuiSection::Optimize,
        GuiSection::Recovery,
        GuiSection::Monitor,
        GuiSection::Agents,
        GuiSection::JunkRadar,
        GuiSection::Settings,
        GuiSection::Update,
        GuiSection::About,
        GuiSection::Logs,
    ];

    /// Top 9 sidebar sections bound to `⌘1`..`⌘9` / `Ctrl+1`..`Ctrl+9`.
    pub const PRIMARY_SHORTCUT_SECTIONS: [GuiSection; 9] = [
        GuiSection::Dashboard,
        GuiSection::Cleaner,
        GuiSection::DevCaches,
        GuiSection::Disk,
        GuiSection::AppsStartup,
        GuiSection::Optimize,
        GuiSection::Recovery,
        GuiSection::Monitor,
        GuiSection::Agents,
    ];

    /// Returns the `1..=9` numeric shortcut index for the top 9 sidebar sections.
    pub const fn shortcut_digit(self) -> Option<u8> {
        match self {
            Self::Dashboard => Some(1),
            Self::Cleaner => Some(2),
            Self::DevCaches => Some(3),
            Self::Disk => Some(4),
            Self::AppsStartup => Some(5),
            Self::Optimize => Some(6),
            Self::Recovery => Some(7),
            Self::Monitor => Some(8),
            Self::Agents => Some(9),
            Self::JunkRadar | Self::Settings | Self::Update | Self::About | Self::Logs => None,
        }
    }

    /// `broomie-i18n` key for the localized section title.
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Dashboard => "nav.section.overview",
            Self::Cleaner => "nav.section.system_privacy",
            Self::DevCaches => "nav.section.dev_ai_caches",
            Self::Disk => "nav.section.space_lens_disk",
            Self::AppsStartup => "nav.section.apps_uninstaller",
            Self::Optimize => "nav.section.optimize_short",
            Self::Recovery => "nav.section.recovery",
            Self::Monitor => "nav.section.system_monitor",
            Self::Agents => "nav.section.agents",
            Self::JunkRadar => "nav.section.junk_radar",
            Self::Settings => "nav.section.settings",
            Self::Update => "nav.section.update",
            Self::About => "nav.section.about",
            Self::Logs => "nav.section.logs",
        }
    }

    /// Localized section title resolved via [`broomie_i18n::tr`].
    pub fn localized_label(self, lang: broomie_core::Language) -> &'static str {
        broomie_i18n::tr(lang, self.i18n_key())
    }

    /// Human-readable English section title fallback.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "Overview",
            Self::Cleaner => "System & Privacy",
            Self::DevCaches => "Dev & AI Caches",
            Self::Disk => "Space Lens & Disk",
            Self::AppsStartup => "Apps & Uninstaller",
            Self::Optimize => "Optimize",
            Self::Recovery => "Recovery",
            Self::Monitor => "System Monitor",
            Self::Agents => "Coding Agents",
            Self::JunkRadar => "Junk Radar",
            Self::Settings => "Settings",
            Self::Update => "Update",
            Self::About => "About",
            Self::Logs => "Error Logs",
        }
    }

    /// Returns `true` for sections that support the collapsible right-hand `SplitView::inspector`.
    pub const fn supports_inspector(self) -> bool {
        matches!(
            self,
            Self::Cleaner
                | Self::DevCaches
                | Self::Disk
                | Self::Monitor
                | Self::Recovery
                | Self::Agents
                | Self::AppsStartup
                | Self::Optimize
        )
    }

    /// Stable Rune element key for this section's navigation item.
    pub const fn nav_key(self) -> &'static str {
        match self {
            Self::Dashboard => "nav-dashboard",
            Self::Cleaner => "nav-cleaner",
            Self::DevCaches => "nav-dev-caches",
            Self::Disk => "nav-disk",
            Self::AppsStartup => "nav-apps",
            Self::Optimize => "nav-optimize",
            Self::Recovery => "nav-recovery",
            Self::Monitor => "nav-monitor",
            Self::Agents => "nav-agents",
            Self::JunkRadar => "nav-junk-radar",
            Self::Settings => "nav-settings",
            Self::Update => "nav-update",
            Self::About => "nav-about",
            Self::Logs => "nav-logs",
        }
    }
}

/// Draft state for authoring a new v0.13.0 Trigger Rule in Monitor.
#[derive(Debug, Clone)]
pub struct TriggerRuleDraft {
    pub name: String,
    pub metric: TriggerMetric,
    pub comparator: TriggerComparator,
    pub threshold_str: String,
    pub sustained_secs_str: String,
    pub cooldown_secs_str: String,
    pub action_kind: TriggerActionKind,
    pub action_target: String,
}

impl Default for TriggerRuleDraft {
    fn default() -> Self {
        Self {
            name: "High CPU Sustained".to_string(),
            metric: TriggerMetric::CpuPercent,
            comparator: TriggerComparator::Gt,
            threshold_str: "90".to_string(),
            sustained_secs_str: "60".to_string(),
            cooldown_secs_str: "300".to_string(),
            action_kind: TriggerActionKind::OsNotification,
            action_target: String::new(),
        }
    }
}

/// Additional stateful `rune::TextEdit` buffers for v0.13.0 sub-panels.
#[cfg(feature = "rune-ui")]
#[derive(Debug, Clone, Default)]
pub struct V13TextEdits {
    pub monitor_port_filter: rune::TextEdit,
    pub dev_ports_filter: rune::TextEdit,
    pub file_lock_path: rune::TextEdit,
    pub trigger_name: rune::TextEdit,
    pub trigger_threshold: rune::TextEdit,
    pub trigger_sustained: rune::TextEdit,
    pub trigger_cooldown: rune::TextEdit,
    pub trigger_target: rune::TextEdit,
    pub net_tm_process: rune::TextEdit,
    pub net_tm_country: rune::TextEdit,
    pub winapp2_ini: rune::TextEdit,
    pub winapp2_sha256: rune::TextEdit,
    pub dataset_local_path: rune::TextEdit,
    pub dataset_url: rune::TextEdit,
    pub dataset_sha256: rune::TextEdit,
    pub quarantine_filter: rune::TextEdit,
}

/// Output format for the DriveDx-style RMA Diagnostic Bundle export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RmaExportFormat {
    #[default]
    Zip,
    Pdf,
    Markdown,
    Json,
}

impl RmaExportFormat {
    pub const ALL: [Self; 4] = [Self::Zip, Self::Pdf, Self::Markdown, Self::Json];

    pub const fn extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Pdf => "pdf",
            Self::Markdown => "md",
            Self::Json => "json",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Zip => ".zip",
            Self::Pdf => ".pdf",
            Self::Markdown => ".md",
            Self::Json => ".json",
        }
    }
}

/// Stateful `rune::TextEdit` buffers introduced for v0.14.0 Recovery & Homelab controls.
#[cfg(feature = "rune-ui")]
#[derive(Debug, Clone)]
pub struct V14TextEdits {
    pub ddrescue_domain_map_path: rune::TextEdit,
    pub ddrescue_fill_marker: rune::TextEdit,
    pub keyword_query: rune::TextEdit,
    pub unlock_passphrase: rune::TextEdit,
    pub raid_new_member: rune::TextEdit,
    pub snapper_config: rune::TextEdit,
    pub snapper_pre_id: rune::TextEdit,
    pub snapper_post_id: rune::TextEdit,
    pub remote_ssh_uri: rune::TextEdit,
    pub ecmp_target: rune::TextEdit,
    pub prometheus_bind: rune::TextEdit,
    pub remote_upgrade_hosts: rune::TextEdit,
    pub fleet_tag: rune::TextEdit,
    pub proposal_uri: rune::TextEdit,
    pub llm_endpoint: rune::TextEdit,
    pub llm_model: rune::TextEdit,
    pub llm_api_key: rune::TextEdit,
}

#[cfg(feature = "rune-ui")]
impl Default for V14TextEdits {
    fn default() -> Self {
        Self {
            ddrescue_domain_map_path: rune::TextEdit::new(""),
            ddrescue_fill_marker: rune::TextEdit::new(""),
            keyword_query: rune::TextEdit::new(""),
            unlock_passphrase: rune::TextEdit::new(""),
            raid_new_member: rune::TextEdit::new(""),
            snapper_config: rune::TextEdit::new("root"),
            snapper_pre_id: rune::TextEdit::new("1"),
            snapper_post_id: rune::TextEdit::new("2"),
            remote_ssh_uri: rune::TextEdit::new(""),
            ecmp_target: rune::TextEdit::new("1.1.1.1"),
            prometheus_bind: rune::TextEdit::new("127.0.0.1:9100"),
            remote_upgrade_hosts: rune::TextEdit::new(""),
            fleet_tag: rune::TextEdit::new(""),
            proposal_uri: rune::TextEdit::new(""),
            llm_endpoint: rune::TextEdit::new(""),
            llm_model: rune::TextEdit::new(""),
            llm_api_key: rune::TextEdit::new(""),
        }
    }
}

#[cfg(feature = "rune-ui")]
impl Drop for V14TextEdits {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.unlock_passphrase.text.zeroize();
        self.llm_api_key.text.zeroize();
    }
}
