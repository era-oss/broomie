//! Shared UI view-model enums and interactive modal state shared across TUI and GUI frontends.
//!
//! These types are pure data definitions and view-model predicates free of UI toolkit or
//! localization dependencies so `broomie-tui` and `broomie-gui` share identical semantics
//! without duplicating state enums or modal review helpers.

use std::path::{Path, PathBuf};

use broomie_analyzer::{AppRemnant, BasketItem, InstalledApp, LargeFileEntry};
use broomie_cleaners::CleanItem;
use broomie_platform::ElevationPlan;
use serde::{Deserialize, Serialize};

use crate::config::{DeletionMode, UiMode};
use crate::optimizer::OptimizationRecommendation;
use crate::safety::BasketItemRiskReport;

/// Discovered leftover item toggled inside the Uninstall Confirmation review modal.
#[derive(Debug, Clone)]
pub struct UninstallLeftoverChoice {
    pub remnant: AppRemnant,
    pub selected: bool,
    pub is_personal_data: bool,
}

/// Interactive leftover review and system-app guard state inside Uninstall Confirmation.
#[derive(Debug, Clone)]
pub struct UninstallReviewState {
    pub app: InstalledApp,
    pub is_system_app: bool,
    pub system_app_reason: Option<String>,
    pub official_warning: Option<String>,
    pub scanning: bool,
    pub scan_error: Option<String>,
    pub selected_idx: usize,
    pub scroll_offset: usize,
    pub leftovers: Vec<UninstallLeftoverChoice>,
}

impl UninstallReviewState {
    /// Returns the paths of all leftover items currently checked by the user.
    #[must_use]
    pub fn selected_paths(&self) -> Vec<PathBuf> {
        self.leftovers
            .iter()
            .filter(|item| item.selected)
            .map(|item| item.remnant.path.clone())
            .collect()
    }

    /// Returns `(selected_count, selected_bytes)` across all checked leftover items.
    #[must_use]
    pub fn selected_leftover_totals(&self) -> (usize, u64) {
        self.leftovers
            .iter()
            .filter(|item| item.selected)
            .fold((0usize, 0u64), |(cnt, bytes), item| {
                (cnt + 1, bytes.saturating_add(item.remnant.size_bytes))
            })
    }
}

/// Preflight safety inspection state attached to Collector Basket cleanup confirmation.
#[derive(Debug, Clone, Default)]
pub struct BasketRiskReviewState {
    pub scanning: bool,
    pub reports: Vec<BasketItemRiskReport>,
    pub acknowledged: bool,
    pub error: Option<String>,
}

impl BasketRiskReviewState {
    /// Returns `true` when any staged item contains nested `.git`/`.env*` markers or hit truncation.
    #[must_use]
    pub fn has_nested_project_markers_or_truncated(&self) -> bool {
        self.reports
            .iter()
            .any(|r| r.has_nested_project_markers() || r.scan_truncated)
    }

    /// Returns `true` when at least one staged item is unconditionally hard-blocked.
    #[must_use]
    pub fn any_hard_blocked(&self) -> bool {
        self.reports.iter().any(|r| r.hard_blocked_reason.is_some())
    }

    /// Returns `true` when at least one staged item is a cloud-only dataless placeholder (`0 B` local).
    #[must_use]
    pub fn any_cloud_placeholder(&self) -> bool {
        self.reports.iter().any(|r| r.is_cloud_placeholder)
    }

    /// Returns `true` when every staged item in `items` is hard-blocked.
    #[must_use]
    pub fn all_hard_blocked(&self, items: &[BasketItem]) -> bool {
        !items.is_empty()
            && self.reports.len() == items.len()
            && self.reports.iter().all(|r| r.hard_blocked_reason.is_some())
    }

    /// Returns `true` when explicit user acknowledgment is required before cleaning can proceed.
    #[must_use]
    pub fn requires_acknowledgment(&self) -> bool {
        self.has_nested_project_markers_or_truncated()
    }

    /// Looks up the preflight risk report matching `path`.
    #[must_use]
    pub fn report_for_path(&self, path: &Path) -> Option<&BasketItemRiskReport> {
        self.reports.iter().find(|r| r.path == path)
    }

    /// Returns `true` when preflight inspection succeeded without error and covers every `item`.
    #[must_use]
    pub fn is_ready_for(&self, items: &[BasketItem]) -> bool {
        !self.scanning
            && self.error.is_none()
            && !items.is_empty()
            && self.reports.len() == items.len()
            && items
                .iter()
                .all(|i| self.report_for_path(&i.path).is_some())
    }
}

/// Target operation awaiting administrator elevation.
#[derive(Debug, Clone)]
pub enum ElevationTarget {
    CleanBatch {
        items: Vec<CleanItem>,
        elevated_items: Vec<(CleanItem, ElevationPlan)>,
        mode: DeletionMode,
        allow_permanent_for_elevated: bool,
    },
    UninstallApp {
        app_identifier: String,
        remnants_only: bool,
        mode: DeletionMode,
        keep_data: bool,
        selected_remnant_paths: Option<Vec<PathBuf>>,
        allow_permanent_for_elevated: bool,
    },
    Optimize(Box<OptimizationRecommendation>),
    TouchId {
        enabled: bool,
        dry_run: bool,
    },
    Slim {
        paths: Vec<PathBuf>,
        dry_run: bool,
    },
}

/// Sub-tabs inside the System & Junk Cleaner workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CleanerSubView {
    #[default]
    CachesJunk,
    UserCache,
    OsTraces,
    DomainPrivacy,
    CloudStorage,
    ExternalVolume,
    PrivacyHygiene,
}

impl CleanerSubView {
    pub const ALL: [Self; 7] = [
        Self::CachesJunk,
        Self::UserCache,
        Self::OsTraces,
        Self::DomainPrivacy,
        Self::CloudStorage,
        Self::ExternalVolume,
        Self::PrivacyHygiene,
    ];

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::CachesJunk => "gui.cleaner.sub_caches",
            Self::UserCache => "gui.cleaner.sub_user_cache",
            Self::OsTraces => "gui.cleaner.sub_os_traces",
            Self::DomainPrivacy => "gui.cleaner.sub_domain_privacy",
            Self::CloudStorage => "gui.cleaner.sub_cloud_storage",
            Self::ExternalVolume => "gui.cleaner.sub_external",
            Self::PrivacyHygiene => "gui.cleaner.sub_privacy_hygiene",
        }
    }
}

/// Category filter pill in the Standard Cleaner view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CleanerCategoryFilter {
    #[default]
    All,
    System,
    UserCache,
    Browser,
    App,
    Privacy,
    Installers,
    ExternalVolume,
}

impl CleanerCategoryFilter {
    pub const ALL: [Self; 8] = [
        Self::All,
        Self::System,
        Self::UserCache,
        Self::Browser,
        Self::App,
        Self::Privacy,
        Self::Installers,
        Self::ExternalVolume,
    ];

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::All => "gui.cleaner.cat_all",
            Self::System => "gui.cleaner.cat_system",
            Self::UserCache => "gui.cleaner.cat_user_cache",
            Self::Browser => "gui.cleaner.cat_browser",
            Self::App => "gui.cleaner.cat_app",
            Self::Privacy => "gui.cleaner.cat_privacy",
            Self::Installers => "gui.cleaner.cat_installers",
            Self::ExternalVolume => "gui.cleaner.cat_external",
        }
    }
}

/// Protection filter pills for the Domain Storage Inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DomainFilterMode {
    #[default]
    All,
    Protected,
    Unprotected,
    SuggestedLogins,
}

impl DomainFilterMode {
    pub const ALL: [Self; 4] = [
        Self::All,
        Self::Protected,
        Self::Unprotected,
        Self::SuggestedLogins,
    ];

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::All => "privacy_domains.filter_all",
            Self::Protected => "privacy_domains.filter_protected",
            Self::Unprotected => "privacy_domains.filter_unprotected",
            Self::SuggestedLogins => "privacy_domains.filter_suggested",
        }
    }
}

/// Developer ecosystem category for Developer Cleanup filtering and badges.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum DevEcosystem {
    #[default]
    All,
    Rust,
    Go,
    NodeJs,
    Python,
    Ruby,
    SwiftXcode,
    JavaJvm,
    BrewToolchains,
    DockerVm,
    AiAgents,
    CppZig,
    OtherLangs,
    Other,
}

impl DevEcosystem {
    pub const ALL: [Self; 14] = [
        Self::All,
        Self::Rust,
        Self::Go,
        Self::NodeJs,
        Self::Python,
        Self::Ruby,
        Self::SwiftXcode,
        Self::JavaJvm,
        Self::BrewToolchains,
        Self::DockerVm,
        Self::AiAgents,
        Self::CppZig,
        Self::OtherLangs,
        Self::Other,
    ];

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::All => "dev.eco.all",
            Self::Rust => "dev.eco.rust",
            Self::Go => "dev.eco.go",
            Self::NodeJs => "dev.eco.nodejs",
            Self::Python => "dev.eco.python",
            Self::Ruby => "dev.eco.ruby",
            Self::SwiftXcode => "dev.eco.swift",
            Self::JavaJvm => "dev.eco.java",
            Self::BrewToolchains => "dev.eco.brew",
            Self::DockerVm => "dev.eco.docker",
            Self::AiAgents => "dev.eco.ai",
            Self::CppZig => "dev.eco.cpp",
            Self::OtherLangs => "dev.eco.other_langs",
            Self::Other => "dev.eco.other",
        }
    }
}

/// Rust `cargo sweep` cleanup age preset in Developer Cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CargoSweepOption {
    #[default]
    Off,
    Days14,
    Days30,
    Days60,
}

impl CargoSweepOption {
    pub const ALL: [Self; 4] = [Self::Off, Self::Days14, Self::Days30, Self::Days60];

    #[must_use]
    pub const fn days(self) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Days14 => Some(14),
            Self::Days30 => Some(30),
            Self::Days60 => Some(60),
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Off => Self::Days14,
            Self::Days14 => Self::Days30,
            Self::Days30 => Self::Days60,
            Self::Days60 => Self::Off,
        }
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Off => "dev.cargo_sweep_off",
            Self::Days14 => "dev.cargo_sweep_14d",
            Self::Days30 => "dev.cargo_sweep_30d",
            Self::Days60 => "dev.cargo_sweep_60d",
        }
    }
}

/// Active subview inside the System Monitor workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum MonitorSubView {
    #[default]
    Overview,
    Processes,
    Hardware,
    NetworkBoot,
    Bandwidth,
    Sensors,
    Boot,
    NetworkIntel,
    TriggersLocks,
    JunkRadar,
}

impl MonitorSubView {
    pub const ALL: [Self; 10] = [
        Self::Overview,
        Self::Processes,
        Self::Hardware,
        Self::NetworkBoot,
        Self::Bandwidth,
        Self::Sensors,
        Self::Boot,
        Self::NetworkIntel,
        Self::TriggersLocks,
        Self::JunkRadar,
    ];

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(
            self,
            Self::NetworkBoot
                | Self::Boot
                | Self::NetworkIntel
                | Self::TriggersLocks
                | Self::JunkRadar
        )
    }

    #[must_use]
    pub const fn visible_in(self, mode: UiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }
}

/// Active subview inside the Coding Agents workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum AgentsSubView {
    #[default]
    LiveTree,
    UsageCost,
    McpSecurity,
    FlightRecorder,
    Proposals,
    JunkRadar,
}

impl AgentsSubView {
    pub const ALL: [Self; 6] = [
        Self::LiveTree,
        Self::UsageCost,
        Self::McpSecurity,
        Self::FlightRecorder,
        Self::Proposals,
        Self::JunkRadar,
    ];

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(
            self,
            Self::McpSecurity | Self::FlightRecorder | Self::Proposals | Self::JunkRadar
        )
    }

    #[must_use]
    pub const fn visible_in(self, mode: UiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::LiveTree => "agents.tab_live_tree",
            Self::UsageCost => "agents.tab_usage_cost",
            Self::McpSecurity => "agents.tab_mcp_security",
            Self::FlightRecorder => "agents.tab_flight_recorder",
            Self::Proposals => "agents.tab_proposals",
            Self::JunkRadar => "agents.tab_junk_radar",
        }
    }
}

/// Sub-tabs within the Disk & Space Lens view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DiskSubView {
    #[default]
    SpaceLens,
    LargeOld,
    Duplicates,
    Basket,
    Insights,
}

impl DiskSubView {
    pub const ALL: [Self; 5] = [
        Self::SpaceLens,
        Self::LargeOld,
        Self::Duplicates,
        Self::Basket,
        Self::Insights,
    ];

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::SpaceLens => "gui.disk.tab_lens",
            Self::LargeOld => "gui.disk.tab_large",
            Self::Duplicates => "gui.disk.tab_dupes",
            Self::Basket => "gui.disk.tab_basket",
            Self::Insights => "gui.disk.tab_insights",
        }
    }
}

/// Active presentation mode within Space Lens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SpaceLensViewMode {
    #[default]
    Treemap,
    Sunburst,
    MillerColumns,
    FlatFiles,
}

impl SpaceLensViewMode {
    pub const ALL: [Self; 4] = [
        Self::Treemap,
        Self::Sunburst,
        Self::MillerColumns,
        Self::FlatFiles,
    ];

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(self, Self::MillerColumns | Self::FlatFiles)
    }

    #[must_use]
    pub const fn visible_in(self, mode: UiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Treemap => "space_lens.view_treemap",
            Self::Sunburst => "space_lens.view_sunburst",
            Self::MillerColumns => "space_lens.view_miller",
            Self::FlatFiles => "space_lens.view_flat",
        }
    }
}

/// Collector Basket staging status of a path inside Space Lens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BasketPathStatus {
    Unstaged,
    StagedDirect,
    CoveredByAncestor,
    ContainsStagedDescendants(usize),
}

/// Sub-tabs within the Junk Radar & Sentinel view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum RadarSubView {
    #[default]
    WritersGrowth,
    Growth,
    Audit,
    Sentinel,
    CausalForensics,
}

impl RadarSubView {
    pub const ALL: [Self; 5] = [
        Self::WritersGrowth,
        Self::Growth,
        Self::Audit,
        Self::Sentinel,
        Self::CausalForensics,
    ];

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(self, Self::Audit | Self::CausalForensics)
    }

    #[must_use]
    pub const fn visible_in(self, mode: UiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::WritersGrowth => "gui.radar.tab_writers",
            Self::Growth => "gui.radar.tab_growth",
            Self::Audit => "gui.radar.tab_audit",
            Self::Sentinel => "gui.radar.tab_sentinel",
            Self::CausalForensics => "forensics.tab_label",
        }
    }
}

/// Sort direction for the Top Processes table and process tree in Monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SortDirection {
    /// Largest / highest values first (e.g. CPU%, RAM, Disk, Energy, Network).
    #[default]
    Desc,
    /// Smallest / alphabetical values first (e.g. PID, Name).
    Asc,
}

impl SortDirection {
    /// Toggles between [`SortDirection::Desc`] and [`SortDirection::Asc`].
    #[must_use]
    pub const fn flipped(self) -> Self {
        match self {
            Self::Desc => Self::Asc,
            Self::Asc => Self::Desc,
        }
    }

    /// Maps into [`broomie_monitor::ProcessTreeSortDir`].
    #[must_use]
    pub const fn to_tree_dir(self) -> broomie_monitor::ProcessTreeSortDir {
        match self {
            Self::Desc => broomie_monitor::ProcessTreeSortDir::Desc,
            Self::Asc => broomie_monitor::ProcessTreeSortDir::Asc,
        }
    }
}

/// Sort criterion for the Top Processes table in Monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ProcessSort {
    #[default]
    Cpu,
    Ram,
    DiskWrite,
    EnergyImpact,
    Network,
    Pid,
    Name,
}

impl ProcessSort {
    pub const ALL: [Self; 7] = [
        Self::Cpu,
        Self::Ram,
        Self::DiskWrite,
        Self::EnergyImpact,
        Self::Network,
        Self::Pid,
        Self::Name,
    ];

    /// Natural default sort direction for this column.
    #[must_use]
    pub const fn default_direction(self) -> SortDirection {
        match self {
            Self::Pid | Self::Name => SortDirection::Asc,
            Self::Cpu | Self::Ram | Self::DiskWrite | Self::EnergyImpact | Self::Network => {
                SortDirection::Desc
            }
        }
    }

    /// Converts into [`broomie_monitor::ProcessTreeSortBy`].
    #[must_use]
    pub const fn to_tree_sort_by(self) -> broomie_monitor::ProcessTreeSortBy {
        match self {
            Self::Cpu => broomie_monitor::ProcessTreeSortBy::Cpu,
            Self::Ram => broomie_monitor::ProcessTreeSortBy::Ram,
            Self::DiskWrite => broomie_monitor::ProcessTreeSortBy::DiskWrite,
            Self::EnergyImpact => broomie_monitor::ProcessTreeSortBy::EnergyImpact,
            Self::Network => broomie_monitor::ProcessTreeSortBy::Network,
            Self::Pid => broomie_monitor::ProcessTreeSortBy::Pid,
            Self::Name => broomie_monitor::ProcessTreeSortBy::Name,
        }
    }

    /// Converts `(self, dir)` into [`broomie_monitor::ProcessTreeSort`].
    #[must_use]
    pub const fn to_tree_sort(self, dir: SortDirection) -> broomie_monitor::ProcessTreeSort {
        broomie_monitor::ProcessTreeSort::new(self.to_tree_sort_by(), dir.to_tree_dir())
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Cpu => "gui.monitor.sort_cpu",
            Self::Ram => "gui.monitor.sort_ram",
            Self::DiskWrite => "gui.monitor.sort_disk",
            Self::EnergyImpact => "gui.monitor.sort_energy",
            Self::Network => "gui.monitor.sort_network",
            Self::Pid => "gui.monitor.sort_pid",
            Self::Name => "gui.monitor.sort_name",
        }
    }
}

/// Convenience wrapper building a flattened process tree using [`ProcessSort`] and [`SortDirection`].
#[must_use]
pub fn build_process_tree_sorted(
    procs: &[broomie_monitor::TopProcessEntry],
    collapsed_pids: &std::collections::HashSet<u32>,
    sort: ProcessSort,
    dir: SortDirection,
) -> Vec<broomie_monitor::ProcessTreeRow> {
    broomie_monitor::build_process_tree(procs, collapsed_pids, sort.to_tree_sort(dir))
}

/// Sort field for the installed applications list in the Uninstaller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum AppSortBy {
    #[default]
    Name,
    Size,
    InstallDate,
    Source,
}

impl AppSortBy {
    pub const ALL: [Self; 4] = [Self::Name, Self::Size, Self::InstallDate, Self::Source];

    #[must_use]
    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Size => "size",
            Self::InstallDate => "date",
            Self::Source => "source",
        }
    }

    #[must_use]
    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::InstallDate)
    }
}

/// Sort field for Standard Cleanup items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CleanupSortBy {
    #[default]
    Size,
    Name,
    Risk,
    Category,
}

impl CleanupSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Name, Self::Risk, Self::Category];

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Name,
            Self::Name => Self::Risk,
            Self::Risk => Self::Category,
            Self::Category => Self::Size,
        }
    }

    #[must_use]
    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size)
    }

    #[must_use]
    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Name => "name",
            Self::Risk => "risk",
            Self::Category => "category",
        }
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "gui.sort.size",
            Self::Name => "gui.sort.name",
            Self::Risk => "gui.sort.risk",
            Self::Category => "gui.sort.category",
        }
    }
}

/// Sort criterion for Domain Storage Inspector entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DomainSortBy {
    #[default]
    Size,
    Name,
    Cookies,
    Browser,
}

impl DomainSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Name, Self::Cookies, Self::Browser];

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Name,
            Self::Name => Self::Browser,
            Self::Browser => Self::Cookies,
            Self::Cookies => Self::Size,
        }
    }

    #[must_use]
    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::Cookies)
    }

    #[must_use]
    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Name => "name",
            Self::Cookies => "cookies",
            Self::Browser => "browser",
        }
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "privacy_domains.sort_size",
            Self::Name => "privacy_domains.sort_name",
            Self::Cookies => "privacy_domains.sort_cookies",
            Self::Browser => "privacy_domains.sort_browser",
        }
    }
}

/// Sort criterion for Cloud Storage actionable items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CloudSortBy {
    #[default]
    Size,
    Name,
    Provider,
    Status,
}

impl CloudSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Name, Self::Provider, Self::Status];

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Name,
            Self::Name => Self::Provider,
            Self::Provider => Self::Status,
            Self::Status => Self::Size,
        }
    }

    #[must_use]
    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size)
    }

    #[must_use]
    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Name => "name",
            Self::Provider => "provider",
            Self::Status => "status",
        }
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "gui.sort.size",
            Self::Name => "gui.sort.name",
            Self::Provider => "gui.sort.provider",
            Self::Status => "gui.sort.status",
        }
    }
}

/// Sort criterion for Developer Cleanup items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DevSortBy {
    #[default]
    Size,
    Name,
    Risk,
    Ecosystem,
}

impl DevSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Name, Self::Risk, Self::Ecosystem];

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Name,
            Self::Name => Self::Risk,
            Self::Risk => Self::Ecosystem,
            Self::Ecosystem => Self::Size,
        }
    }

    #[must_use]
    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size)
    }

    #[must_use]
    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Name => "name",
            Self::Risk => "risk",
            Self::Ecosystem => "ecosystem",
        }
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "gui.sort.size",
            Self::Name => "gui.sort.name",
            Self::Risk => "gui.sort.risk",
            Self::Ecosystem => "gui.sort.ecosystem",
        }
    }
}

/// Sort field for Orphaned App Data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum OrphanSortBy {
    #[default]
    Size,
    Confidence,
    Name,
    Kind,
}

impl OrphanSortBy {
    pub const ALL: [Self; 4] = [Self::Confidence, Self::Size, Self::Name, Self::Kind];

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Confidence,
            Self::Confidence => Self::Name,
            Self::Name => Self::Kind,
            Self::Kind => Self::Size,
        }
    }

    #[must_use]
    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Confidence | Self::Size)
    }

    #[must_use]
    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Confidence => "confidence",
            Self::Size => "size",
            Self::Name => "name",
            Self::Kind => "kind",
        }
    }
}

/// File category filter for Large & Old Files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LargeFileCategory {
    Archives,
    Videos,
    DiskImages,
    VirtualMachines,
    ModelsAndData,
    Other,
}

impl LargeFileCategory {
    pub const ALL: [Self; 6] = [
        Self::Archives,
        Self::Videos,
        Self::DiskImages,
        Self::VirtualMachines,
        Self::ModelsAndData,
        Self::Other,
    ];

    /// Classifies a filesystem path into a coarse large-file category by filename/extension.
    #[must_use]
    pub fn classify(path: &Path) -> Self {
        let lower = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();

        if matches!(
            ext.as_str(),
            "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "7z" | "rar" | "lz4"
        ) || lower.ends_with(".tar.gz")
            || lower.ends_with(".tar.xz")
            || lower.ends_with(".tar.zst")
        {
            Self::Archives
        } else if matches!(
            ext.as_str(),
            "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" | "prores" | "mpg" | "mpeg" | "ts"
        ) {
            Self::Videos
        } else if matches!(
            ext.as_str(),
            "dmg" | "iso" | "img" | "pkg" | "msi" | "appimage" | "deb" | "rpm" | "exe" | "cab"
        ) {
            Self::DiskImages
        } else if matches!(
            ext.as_str(),
            "vmdk" | "vdi" | "qcow2" | "vhdx" | "vhd" | "ova" | "ovf" | "pvm" | "sparseimage"
        ) {
            Self::VirtualMachines
        } else if matches!(
            ext.as_str(),
            "gguf"
                | "safetensors"
                | "bin"
                | "pt"
                | "pth"
                | "onnx"
                | "ckpt"
                | "parquet"
                | "sqlite"
                | "db"
                | "h5"
                | "hdf5"
                | "npz"
                | "csv"
                | "jsonl"
                | "arrow"
        ) {
            Self::ModelsAndData
        } else {
            Self::Other
        }
    }

    #[must_use]
    pub fn from_entry(entry: &LargeFileEntry) -> Self {
        Self::classify(&entry.path)
    }

    #[must_use]
    pub fn next_opt(current: Option<Self>) -> Option<Self> {
        match current {
            None => Some(Self::Archives),
            Some(Self::Archives) => Some(Self::Videos),
            Some(Self::Videos) => Some(Self::DiskImages),
            Some(Self::DiskImages) => Some(Self::VirtualMachines),
            Some(Self::VirtualMachines) => Some(Self::ModelsAndData),
            Some(Self::ModelsAndData) => Some(Self::Other),
            Some(Self::Other) => None,
        }
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Archives => "gui.disk.cat_archives",
            Self::Videos => "gui.disk.cat_videos",
            Self::DiskImages => "gui.disk.cat_disk_images",
            Self::VirtualMachines => "gui.disk.cat_vms",
            Self::ModelsAndData => "gui.disk.cat_models_data",
            Self::Other => "gui.disk.cat_other",
        }
    }
}

/// Sort column for the Large & Old Files table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LargeFileSortBy {
    #[default]
    Size,
    Age,
    Name,
    Category,
    Modified,
}

impl LargeFileSortBy {
    pub const ALL: [Self; 5] = [
        Self::Size,
        Self::Age,
        Self::Name,
        Self::Category,
        Self::Modified,
    ];

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Age,
            Self::Age => Self::Name,
            Self::Name => Self::Category,
            Self::Category => Self::Modified,
            Self::Modified => Self::Size,
        }
    }

    #[must_use]
    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::Age | Self::Modified)
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "space_lens.sort_size",
            Self::Age => "gui.disk.age_col",
            Self::Name => "space_lens.sort_name",
            Self::Category => "logs.field_category",
            Self::Modified => "space_lens.sort_modified",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_analyzer::{AppSource, FileVisualCategory, RemnantKind};

    #[test]
    fn uninstall_review_selected_totals_and_paths_work() {
        let state = UninstallReviewState {
            app: InstalledApp {
                name: "Demo".to_string(),
                identifier: "com.example.demo".to_string(),
                source: AppSource::MacAppBundle,
                install_path: Some(PathBuf::from("/Applications/Demo.app")),
                version: None,
                estimated_size_bytes: Some(1024),
                installed_at: None,
                icon_path: None,
            },
            is_system_app: false,
            system_app_reason: None,
            official_warning: None,
            scanning: false,
            scan_error: None,
            selected_idx: 0,
            scroll_offset: 0,
            leftovers: vec![
                UninstallLeftoverChoice {
                    remnant: AppRemnant {
                        app_name: "Demo".to_string(),
                        path: PathBuf::from("/tmp/demo-cache"),
                        size_bytes: 200,
                        kind: RemnantKind::Cache,
                    },
                    selected: true,
                    is_personal_data: false,
                },
                UninstallLeftoverChoice {
                    remnant: AppRemnant {
                        app_name: "Demo".to_string(),
                        path: PathBuf::from("/tmp/demo-docs"),
                        size_bytes: 500,
                        kind: RemnantKind::Data,
                    },
                    selected: false,
                    is_personal_data: true,
                },
            ],
        };

        assert_eq!(
            state.selected_paths(),
            vec![PathBuf::from("/tmp/demo-cache")]
        );
        assert_eq!(state.selected_leftover_totals(), (1, 200));
    }

    #[test]
    fn basket_risk_review_predicates_enforce_readiness_and_blocks() {
        let p1 = PathBuf::from("/tmp/a");
        let basket = vec![BasketItem {
            path: p1.clone(),
            size_bytes: 10,
            is_dir: false,
            category: FileVisualCategory::Other,
        }];
        let mut review = BasketRiskReviewState {
            scanning: false,
            reports: vec![BasketItemRiskReport {
                path: p1.clone(),
                hard_blocked_reason: Some("protected".to_string()),
                nested_git_samples: Vec::new(),
                nested_git_count: 0,
                nested_env_samples: Vec::new(),
                nested_env_count: 0,
                scan_truncated: false,
                is_cloud_placeholder: true,
                cloud_provider: Some("iCloud".to_string()),
            }],
            acknowledged: false,
            error: None,
        };

        assert!(review.is_ready_for(&basket));
        assert!(review.any_hard_blocked());
        assert!(review.all_hard_blocked(&basket));
        assert!(review.any_cloud_placeholder());
        assert!(!review.requires_acknowledgment());

        review.reports[0].scan_truncated = true;
        assert!(review.requires_acknowledgment());
    }

    #[test]
    fn subviews_and_sorts_expose_expected_defaults_and_visibility() {
        assert!(!MonitorSubView::NetworkIntel.visible_in(UiMode::Standard));
        assert!(MonitorSubView::NetworkIntel.visible_in(UiMode::Power));
        assert!(!AgentsSubView::Proposals.visible_in(UiMode::Standard));
        assert!(AgentsSubView::LiveTree.visible_in(UiMode::Standard));
        assert!(!SpaceLensViewMode::MillerColumns.visible_in(UiMode::Standard));
        assert!(!RadarSubView::CausalForensics.visible_in(UiMode::Standard));
        assert_eq!(CargoSweepOption::Off.next().days(), Some(14));
        assert_eq!(
            LargeFileCategory::classify(Path::new("/tmp/model.gguf")),
            LargeFileCategory::ModelsAndData
        );
        assert!(CleanupSortBy::Size.default_desc());
        assert!(OrphanSortBy::Confidence.default_desc());
        assert_eq!(ProcessSort::ALL.len(), 7);
        assert_eq!(ProcessSort::Name.default_direction(), SortDirection::Asc);
        assert_eq!(
            ProcessSort::EnergyImpact.default_direction(),
            SortDirection::Desc
        );
        assert_eq!(SortDirection::Desc.flipped(), SortDirection::Asc);
    }
}
