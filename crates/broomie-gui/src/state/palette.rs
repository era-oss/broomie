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

/// 6-Hub top-level sidebar destinations mapping cleanly onto [`GuiSection`] (`Clean` & `Recovery` strictly separate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GuiHub {
    Overview,
    Clean,
    Storage,
    Recovery,
    Live,
    System,
}

impl GuiHub {
    pub const ALL: [GuiHub; 6] = [
        Self::Overview,
        Self::Clean,
        Self::Storage,
        Self::Recovery,
        Self::Live,
        Self::System,
    ];

    /// Maps a [`GuiSection`] to its owning top-level hub (`None` for the pinned footer `Logs`).
    pub const fn from_section(section: GuiSection) -> Option<Self> {
        match section {
            GuiSection::Dashboard => Some(Self::Overview),
            GuiSection::Cleaner | GuiSection::DevCaches => Some(Self::Clean),
            GuiSection::Disk => Some(Self::Storage),
            GuiSection::Recovery => Some(Self::Recovery),
            GuiSection::Monitor | GuiSection::Agents | GuiSection::JunkRadar => Some(Self::Live),
            GuiSection::AppsStartup | GuiSection::Optimize | GuiSection::Settings => {
                Some(Self::System)
            }
            GuiSection::Logs => None,
        }
    }

    /// Primary [`GuiSection`] activated when clicking this hub in the sidebar.
    pub const fn default_section(self) -> GuiSection {
        match self {
            Self::Overview => GuiSection::Dashboard,
            Self::Clean => GuiSection::Cleaner,
            Self::Storage => GuiSection::Disk,
            Self::Recovery => GuiSection::Recovery,
            Self::Live => GuiSection::Monitor,
            Self::System => GuiSection::AppsStartup,
        }
    }

    /// Stable Rune element key for this sidebar hub item.
    pub const fn nav_key(self) -> &'static str {
        match self {
            Self::Overview => "nav-dashboard",
            Self::Clean => "nav-cleaner",
            Self::Storage => "nav-disk",
            Self::Recovery => "nav-recovery",
            Self::Live => "nav-live",
            Self::System => "nav-settings",
        }
    }

    /// `broomie-i18n` key for the localized hub label.
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Overview => "nav.hub.overview",
            Self::Clean => "nav.hub.clean",
            Self::Storage => "nav.hub.storage",
            Self::Recovery => "nav.hub.recovery",
            Self::Live => "nav.hub.live",
            Self::System => "nav.hub.system",
        }
    }

    /// Concise localized hub label resolved via `broomie-i18n`.
    pub fn localized_label(self, lang: Language) -> &'static str {
        tr(lang, self.i18n_key())
    }
}

/// Top-level tabs inside the redesigned Apple-style Settings hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    #[default]
    Appearance,
    CleaningVault,
    SmartCareRules,
    DaemonStartup,
    Permissions,
    Datasets,
    UpdatesAbout,
    SystemHelper,
}

impl SettingsTab {
    pub const ALL: [Self; 8] = [
        Self::Appearance,
        Self::CleaningVault,
        Self::SmartCareRules,
        Self::DaemonStartup,
        Self::Permissions,
        Self::Datasets,
        Self::UpdatesAbout,
        Self::SystemHelper,
    ];

    pub fn i18n_key(self) -> &'static str {
        match self {
            Self::Appearance => "gui.state.appearance",
            Self::CleaningVault => "settings.tab_cleaning",
            Self::SmartCareRules => "gui.state.smart_care_rules",
            Self::DaemonStartup => "gui.state.daemon_startup",
            Self::Permissions => "gui.state.permissions",
            Self::Datasets => "datasets.tab_label",
            Self::UpdatesAbout => "nav.section.updates_about",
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

/// Sub-tabs inside the Monitor workspace (eliminating the 9-card endless scroll).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MonitorSubView {
    #[default]
    Overview,
    Processes,
    Hardware,
    NetworkBoot,
}

impl MonitorSubView {
    pub const ALL: [Self; 4] = [
        Self::Overview,
        Self::Processes,
        Self::Hardware,
        Self::NetworkBoot,
    ];

    pub fn i18n_key(self) -> &'static str {
        match self {
            Self::Overview => "nav.section.overview",
            Self::Processes => "gui.state.processes_bandwidth",
            Self::Hardware => "gui.state.hardware_sensors",
            Self::NetworkBoot => "gui.state.sockets_boot",
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        tr(lang, self.i18n_key())
    }

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(self, Self::NetworkBoot)
    }

    #[must_use]
    pub const fn visible_in(self, mode: GuiUiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }
}

/// Chart series identifier inside Monitor for hover tooltips and telemetry cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorChartKind {
    Cpu,
    Memory,
    Network,
    CpuCore,
}

/// Top-level navigation sections rendered in the `broomie` desktop GUI (12 sections across 6 Hubs + pinned Logs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GuiSection {
    Dashboard,
    Cleaner,
    DevCaches,
    Disk,
    Recovery,
    Monitor,
    Agents,
    JunkRadar,
    AppsStartup,
    Optimize,
    Settings,
    Logs,
}

impl GuiSection {
    /// Ordered list of all 12 GUI navigation sections.
    pub const ALL: [GuiSection; 12] = [
        GuiSection::Dashboard,
        GuiSection::Cleaner,
        GuiSection::DevCaches,
        GuiSection::Disk,
        GuiSection::Recovery,
        GuiSection::Monitor,
        GuiSection::Agents,
        GuiSection::JunkRadar,
        GuiSection::AppsStartup,
        GuiSection::Optimize,
        GuiSection::Settings,
        GuiSection::Logs,
    ];

    /// `broomie-i18n` key for the localized section title.
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Dashboard => "nav.section.dashboard",
            Self::Cleaner => "nav.section.system_privacy",
            Self::DevCaches => "nav.section.dev_ai_caches",
            Self::Disk => "nav.section.disk",
            Self::Recovery => "nav.section.recovery",
            Self::Monitor => "nav.section.monitor",
            Self::Agents => "nav.section.agents",
            Self::JunkRadar => "nav.section.junk_radar_forensics",
            Self::AppsStartup => "nav.section.apps",
            Self::Optimize => "nav.section.optimize_security",
            Self::Settings => "nav.section.settings",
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
            Self::Dashboard => "Dashboard",
            Self::Cleaner => "System & Privacy",
            Self::DevCaches => "Dev & AI Caches",
            Self::Disk => "Disk & Space Lens",
            Self::Recovery => "Recovery",
            Self::Monitor => "Monitor",
            Self::Agents => "Coding Agents",
            Self::JunkRadar => "Junk Radar & Forensics",
            Self::AppsStartup => "Apps & Startup",
            Self::Optimize => "Optimize & Security",
            Self::Settings => "Settings",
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
            Self::Recovery => "nav-recovery",
            Self::Monitor => "nav-monitor",
            Self::Agents => "nav-agents",
            Self::JunkRadar => "nav-junk-radar",
            Self::AppsStartup => "nav-apps",
            Self::Optimize => "nav-optimize",
            Self::Settings => "nav-settings",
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
