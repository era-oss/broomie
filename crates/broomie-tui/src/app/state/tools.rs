use std::collections::HashMap;
use std::path::Path;

use broomie_core::analyzer::{
    AppPermissionEntry, AppRemnant, BrowserExtensionInfo, InstalledApp, OrphanedAppEntry,
    PersistenceEntry, RemnantConfidence, SecretHygieneFinding, StartupEntry, UpgradePlanItem,
    official_uninstaller_warning,
};
use broomie_core::cleaners::dev::docker::{
    DockerRiskTier, docker_risk_tier, extract_docker_runtime_label,
};
use broomie_core::cleaners::{AgentStorageEntry, CleanItem, CleanerCategory};
use broomie_core::platform::TrustStatus;
use broomie_core::recovery::ConflictPolicy;
use broomie_core::ui_model::{
    AppSortBy, DevSortBy, OrphanSortBy, UninstallLeftoverChoice, UninstallReviewState,
};
use broomie_core::{CoreCommand, Language, OptimizationRecommendation, UiMode};

use crate::components::widgets::format_optimization_category_label;
use crate::i18n::tr;

use super::*;

/// Confidence filter on `[8] Tools -> Orphans`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OrphanConfidenceFilter {
    #[default]
    All,
    Definite,
    High,
    Medium,
    Low,
}

impl OrphanConfidenceFilter {
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::High,
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low => Self::Definite,
            Self::Definite => Self::All,
        }
    }

    pub fn matches(self, c: RemnantConfidence) -> bool {
        match self {
            Self::All => true,
            Self::Definite => c == RemnantConfidence::Definite,
            Self::High => c == RemnantConfidence::High,
            Self::Medium => c == RemnantConfidence::Medium,
            Self::Low => c == RemnantConfidence::Low,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr(lang, "privacy_domains.filter_all"),
            Self::Definite => tr(lang, "uninstaller.bcu_definite"),
            Self::High => tr(lang, "uninstaller.bcu_high"),
            Self::Medium => tr(lang, "uninstaller.bcu_medium"),
            Self::Low => tr(lang, "uninstaller.bcu_low"),
        }
    }
}

/// Filter on `[9] Apps & Upgrades -> Extensions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExtensionFilter {
    #[default]
    All,
    RiskyOnly,
    DisabledOnly,
}

impl ExtensionFilter {
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::RiskyOnly,
            Self::RiskyOnly => Self::DisabledOnly,
            Self::DisabledOnly => Self::All,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::All => tr(lang, "privacy_domains.filter_all"),
            Self::RiskyOnly => tr(lang, "tui.state.risky"),
            Self::DisabledOnly => tr(lang, "tui_m.status_disabled"),
        }
    }
}

/// Manager/Category filter on `[8] Tools -> Upgrades`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UpgradeManagerFilter {
    #[default]
    All,
    Os,
    Dev,
    Named(String),
}

/// Minimum age filter on `[3] Dev Caches -> Agents Data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AgentStorageAgeFilter {
    #[default]
    All,
    Days7,
    Days14,
    Days30,
    Days90,
    Custom(u64),
}

impl AgentStorageAgeFilter {
    pub const PRESETS: [Self; 5] = [
        Self::All,
        Self::Days7,
        Self::Days14,
        Self::Days30,
        Self::Days90,
    ];

    /// Normalizes a day count into a preset or `Custom(days)` (`0` maps to `All`).
    pub const fn from_days(days: u64) -> Self {
        match days {
            0 => Self::All,
            7 => Self::Days7,
            14 => Self::Days14,
            30 => Self::Days30,
            90 => Self::Days90,
            d => Self::Custom(d),
        }
    }

    pub const fn min_days(self) -> Option<u64> {
        match self {
            Self::All | Self::Custom(0) => None,
            Self::Days7 => Some(7),
            Self::Days14 => Some(14),
            Self::Days30 => Some(30),
            Self::Days90 => Some(90),
            Self::Custom(d) => Some(d),
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Days7,
            Self::Days7 => Self::Days14,
            Self::Days14 => Self::Days30,
            Self::Days30 => Self::Days90,
            Self::Days90 | Self::Custom(_) => Self::All,
        }
    }

    pub fn pill_label(self, lang: Language) -> String {
        match self {
            Self::All | Self::Custom(0) => tr(lang, "dev.filter.all").to_string(),
            Self::Days7 => ">7d".to_string(),
            Self::Days14 => ">14d".to_string(),
            Self::Days30 => ">30d".to_string(),
            Self::Days90 => ">90d".to_string(),
            Self::Custom(d) => format!(">{d}d"),
        }
    }

    pub fn label(self, lang: Language) -> String {
        match self {
            Self::All | Self::Custom(0) => tr(lang, "tui.state.any_age").to_string(),
            _ => self.pill_label(lang),
        }
    }
}

/// Sort criterion on `[3] Dev Caches -> Agents Data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AgentStorageSortBy {
    #[default]
    Size,
    Age,
    Name,
    Risk,
}

impl AgentStorageSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Age, Self::Name, Self::Risk];

    pub const fn next(self) -> Self {
        match self {
            Self::Size => Self::Age,
            Self::Age => Self::Name,
            Self::Name => Self::Risk,
            Self::Risk => Self::Size,
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::Age)
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Size => tr(lang, "privacy_domains.sort_size"),
            Self::Age => tr(lang, "gui.sort.age"),
            Self::Name => tr(lang, "privacy_domains.sort_name"),
            Self::Risk => tr(lang, "gui.sort.risk"),
        }
    }
}

/// Active ecosystem filter category on `[3] Developer Cleanup -> Caches`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DevEcosystem {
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
    /// All ecosystem categories in display order.
    pub const ALL: [Self; 13] = [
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

    /// Localization key in `broomie-i18n`.
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Rust => "dev.eco.rust",
            Self::Go => "dev.eco.go",
            Self::NodeJs => "dev.eco.nodejs",
            Self::Python => "dev.eco.python",
            Self::Ruby => "dev.eco.ruby",
            Self::SwiftXcode => "dev.eco.swift_xcode",
            Self::JavaJvm => "dev.eco.java_jvm",
            Self::BrewToolchains => "dev.eco.brew_toolchains",
            Self::DockerVm => "dev.eco.docker_vm",
            Self::AiAgents => "dev.eco.ai_agents",
            Self::CppZig => "dev.eco.cpp_zig",
            Self::OtherLangs => "dev.eco.other_langs",
            Self::Other => "dev.eco.other",
        }
    }

    /// Compact row tag suitable for 80-column tables.
    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::Go => "Go",
            Self::NodeJs => "Node",
            Self::Python => "Py",
            Self::Ruby => "Ruby",
            Self::SwiftXcode => "Swift",
            Self::JavaJvm => "JVM",
            Self::BrewToolchains => "Brew",
            Self::DockerVm => "Docker",
            Self::AiAgents => "AI",
            Self::CppZig => "C/Zig",
            Self::OtherLangs => "Lang",
            Self::Other => "Other",
        }
    }

    /// Localized compact row tag suitable for 80-column tables.
    pub fn short_tag_for(self, lang: Language) -> &'static str {
        match self {
            Self::Other => tr(lang, "dev.eco.other"),
            _ => self.short_tag(),
        }
    }
}

const DEV_ECO_KEYWORDS: &[(DevEcosystem, &[&str])] = &[
    (
        DevEcosystem::SwiftXcode,
        &[
            "xcode",
            "swift",
            "cocoapods",
            "coresimulator",
            "devicesupport",
            "deriveddata",
            ".swiftpm",
        ],
    ),
    (
        DevEcosystem::JavaJvm,
        &["gradle", "maven", "android", ".m2", "jvm", "kotlin"],
    ),
    (DevEcosystem::Rust, &["cargo", "rust", "sccache"]),
    (
        DevEcosystem::Go,
        &[
            "gocache",
            "gomodcache",
            "go-build",
            "golangci-lint",
            "go build",
            "go module",
            "go scattered",
            "go/pkg/mod",
            "go\\pkg\\mod",
            "golang",
        ],
    ),
    (
        DevEcosystem::NodeJs,
        &[
            "node_modules",
            "npm",
            "pnpm",
            "yarn",
            "bun",
            "deno",
            "turbo",
            "next.js",
            ".next",
            "nuxt",
            "vite",
            "webpack",
            "parcel",
            "svelte",
            "playwright",
            "cypress",
            "corepack",
            "nx global",
            "/.nx",
            "/nx",
        ],
    ),
    (
        DevEcosystem::Python,
        &[
            "python",
            "pip",
            "uv ",
            "/uv",
            "pypoetry",
            "poetry",
            "conda",
            "micromamba",
            "ruff",
            "mypy",
            "pytest",
            "pre-commit",
            ".venv",
            "__pycache__",
            ".tox",
        ],
    ),
    (
        DevEcosystem::Ruby,
        &["ruby", "bundler", "rubygems", ".bundle", ".gem", "/gem"],
    ),
    (
        DevEcosystem::DockerVm,
        &[
            "docker",
            "podman",
            "colima",
            "orbstack",
            "lima",
            "utm",
            "parallels",
            "vmware",
            "wsl",
            "qemu",
        ],
    ),
    (
        DevEcosystem::AiAgents,
        &[
            "ollama",
            "huggingface",
            "hugging face",
            "lm-studio",
            "lm studio",
            "mlx",
            "llama.cpp",
            "gpt4all",
            "comfyui",
            "pytorch",
            "triton",
            "claude",
            "codex",
            "cursor",
            "opencode",
            "gemini",
            "windsurf",
            "aider",
            "copilot",
        ],
    ),
    (
        DevEcosystem::BrewToolchains,
        &[
            "homebrew", "brew", "mise", "nix", "asdf", "volta", "fnm", "rustup", "pyenv", "rbenv",
        ],
    ),
    (
        DevEcosystem::CppZig,
        &[
            "ccache",
            "bazel",
            "zig",
            "cmake",
            "ninja",
            "c/c++",
            "terraform",
        ],
    ),
    (
        DevEcosystem::OtherLangs,
        &[
            "nuget",
            ".net",
            "composer",
            "php",
            "dart",
            "flutter",
            ".pub-cache",
            "pub cache",
        ],
    ),
];

/// Classifies a Developer Cleanup item into its primary [`DevEcosystem`].
pub fn classify_dev_ecosystem(item: &CleanItem) -> DevEcosystem {
    let id = item.cleaner_id.as_str();
    match id {
        "dev.rust" | "dev.rust.sweep" => return DevEcosystem::Rust,
        "dev.go" => return DevEcosystem::Go,
        "dev.nodejs" => return DevEcosystem::NodeJs,
        "dev.python" => return DevEcosystem::Python,
        "dev.xcode" => return DevEcosystem::SwiftXcode,
        "dev.android_gradle" => return DevEcosystem::JavaJvm,
        "dev.docker" | "dev.vm_compact" => return DevEcosystem::DockerVm,
        "dev.ai_dev" | "agent.storage" => return DevEcosystem::AiAgents,
        "dev.mise" | "dev.homebrew" => return DevEcosystem::BrewToolchains,
        _ if id.starts_with("ai.") => return DevEcosystem::AiAgents,
        _ => {}
    }

    let hay = format!("{} {}", item.label, item.path.display()).to_ascii_lowercase();
    for &(eco, keywords) in DEV_ECO_KEYWORDS {
        if keywords.iter().any(|kw| hay.contains(kw)) {
            return eco;
        }
    }
    DevEcosystem::Other
}

/// Active subview within Tab `[3] Dev Caches`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DevSubView {
    #[default]
    Caches,
    Docker,
    AiModels,
    AgentStorage,
    GitHygiene,
    DevInfra,
}

impl DevSubView {
    pub const ALL: [Self; 6] = [
        Self::Caches,
        Self::Docker,
        Self::AiModels,
        Self::AgentStorage,
        Self::GitHygiene,
        Self::DevInfra,
    ];

    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => {
                matches!(
                    self,
                    Self::Caches | Self::Docker | Self::AiModels | Self::AgentStorage
                )
            }
        }
    }

    pub fn visible_list(mode: UiMode) -> Vec<Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(|v| v.visible_in(mode))
            .collect()
    }
}

fn is_docker_item(item: &CleanItem) -> bool {
    item.cleaner_id == "dev.docker" || item.id.starts_with("dev.docker:")
}

/// Flattened row inside `DevSubView::AiModels`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiModelListRow {
    DuplicateCluster(usize),
    Orphan(usize),
    Model(usize),
}

/// Flattened row inside `DevSubView::GitHygiene`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitHygieneRow {
    Worktree(usize),
    Repo(usize),
}

/// Flattened row inside `DevSubView::DevInfra`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevInfraRow {
    Xcode(usize),
    AndroidGradle(usize),
    Toolchain(usize),
    ContainerSummary,
    ContainerImage(usize),
    ContainerVolume(usize),
    VmDisk(usize),
    NixGcRoot(usize),
}

/// Active subview within `[5] Apps & Uninstaller` or `[6] Optimize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolsSubView {
    Apps,
    Startup,
    Optimize,
    Persistence,
    Secrets,
    Privacy,
    Upgrades,
    Orphans,
    Extensions,
    Permissions,
}

impl ToolsSubView {
    pub const fn visible_in(self, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => {
                !matches!(self, Self::Extensions | Self::Persistence | Self::Secrets)
            }
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Apps => tr(lang, "tools.sub_apps"),
            Self::Startup => tr(lang, "tools.sub_startup"),
            Self::Optimize => tr(lang, "tui_m.subview_optimize"),
            Self::Persistence => tr(lang, "tui_m.subview_persistence"),
            Self::Secrets => tr(lang, "tui_m.subview_secrets"),
            Self::Privacy => tr(lang, "tui_m.subview_privacy"),
            Self::Upgrades => tr(lang, "gui.apps.tab_outdated"),
            Self::Orphans => tr(lang, "tui_m.subview_orphans"),
            Self::Extensions => tr(lang, "tui_m.subview_extensions"),
            Self::Permissions => tr(lang, "tui_m.subview_permissions"),
        }
    }
}

/// Ordered subviews for `[5] Apps & Uninstaller`.
pub const APPS_SUBVIEWS: [ToolsSubView; 6] = [
    ToolsSubView::Apps,
    ToolsSubView::Orphans,
    ToolsSubView::Upgrades,
    ToolsSubView::Startup,
    ToolsSubView::Extensions,
    ToolsSubView::Persistence,
];

/// Ordered subviews for `[6] Optimize`.
pub const OPTIMIZE_SUBVIEWS: [ToolsSubView; 4] = [
    ToolsSubView::Optimize,
    ToolsSubView::Secrets,
    ToolsSubView::Privacy,
    ToolsSubView::Permissions,
];

/// Collapsible groups in `[0] Settings` covering all 48 setting IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsGroup {
    GeneralAppearance = 0,
    CleaningVault = 1,
    SmartCareAutomation = 2,
    DaemonElevationUpdates = 3,
}

impl SettingsGroup {
    pub const ALL: [Self; 4] = [
        Self::GeneralAppearance,
        Self::CleaningVault,
        Self::SmartCareAutomation,
        Self::DaemonElevationUpdates,
    ];

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::GeneralAppearance => "settings.group.general_appearance",
            Self::CleaningVault => "settings.group.cleaning_vault",
            Self::SmartCareAutomation => "settings.group.smart_care_automation",
            Self::DaemonElevationUpdates => "settings.group.daemon_elevation_updates",
        }
    }

    pub const fn setting_ids(self) -> &'static [usize] {
        match self {
            Self::GeneralAppearance => &[38, 0, 1, 3, 29, 46],
            Self::CleaningVault => &[2, 4, 11, 12, 26, 27, 30, 31, 14, 15, 16, 39, 40],
            Self::SmartCareAutomation => &[17, 18, 19, 20, 21, 5, 6, 7, 24, 25, 41, 42, 43, 47],
            Self::DaemonElevationUpdates => {
                &[8, 13, 9, 10, 28, 32, 33, 34, 22, 23, 35, 36, 37, 44, 45]
            }
        }
    }

    pub const fn is_setting_visible_in(id: usize, mode: UiMode) -> bool {
        match mode {
            UiMode::Power => true,
            UiMode::Standard => !matches!(
                id,
                15 | 16 | 24 | 25 | 28 | 30 | 31 | 32 | 37 | 39 | 40 | 41 | 42 | 43 | 44 | 45
            ),
        }
    }
}

/// Flattened visible row inside the 4-group collapsible Settings view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsRow {
    GroupHeader(SettingsGroup),
    Item(usize),
}

pub(in crate::app) fn app_matches_remnant(app: &InstalledApp, remnant: &AppRemnant) -> bool {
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

/// Returns `true` when a package manager belongs to a developer / language toolchain ecosystem.
pub fn is_dev_package_manager(manager: &str) -> bool {
    matches!(
        manager.to_ascii_lowercase().as_str(),
        "cargo"
            | "rustup"
            | "uv"
            | "pip"
            | "pipx"
            | "npm"
            | "pnpm"
            | "yarn"
            | "bun"
            | "go"
            | "deno"
            | "mise"
            | "gem"
            | "composer"
    )
}

/// Heuristic indicating whether a remnant path holds personal documents or user settings rather
/// than disposable cache/binary artifacts.
pub fn is_personal_remnant_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains("documents")
        || lower.contains("desktop")
        || lower.contains("downloads")
        || lower.contains("/.config/")
        || lower.contains("\\appdata\\roaming\\")
        || lower.contains("/preferences/")
}

/// Drains post-completion follow-up [`CoreCommand`]s triggered by mutations (such as refreshing
/// Space Lens after a Collector Basket clean while preserving breadcrumbs, or reloading Installed
/// Apps + Remnants + Orphans after a live uninstall/remnant/orphan clean).
pub fn take_post_event_commands(state: &mut AppState) -> Vec<CoreCommand> {
    let mut cmds = Vec::new();
    if std::mem::take(&mut state.basket_refresh_needed) {
        let root = state
            .disk_scanned_root
            .clone()
            .unwrap_or_else(|| state.paths.home.clone());
        let scan_label = tr(state.language, "status.scanning").to_string();
        state.start_busy(BusyOp::DiskTree, Some(scan_label));
        cmds.push(CoreCommand::ScanDisk {
            root,
            max_depth: Some(3),
        });
        cmds.push(CoreCommand::ListHiddenSpaceInsights);
    }
    if std::mem::take(&mut state.apps_reload_needed) {
        let label = tr(state.language, "status.scanning").to_string();
        state.start_busy(BusyOp::ToolsInstalledApps, Some(label.clone()));
        state.start_busy(BusyOp::ToolsApps, Some(label));
        cmds.push(CoreCommand::ListInstalledApps);
        cmds.push(CoreCommand::FindAppRemnants { app_filter: None });
        cmds.push(CoreCommand::ScanOrphanedAppData);
    }
    if std::mem::take(&mut state.trash_reload_needed) {
        let label = tr(state.language, "status.scanning").to_string();
        state.start_busy(BusyOp::RecoveryTrash, Some(label));
        cmds.push(CoreCommand::ScanTrashAndAuditUndo);
        cmds.push(CoreCommand::SampleResources);
        cmds.push(CoreCommand::GetSpaceReclaimedAnalytics { days: 30 });
    }
    if let Some(item_ids) = state.pending_quick_undo_restore_ids.take()
        && !item_ids.is_empty()
    {
        cmds.push(CoreCommand::RestoreTrashItems {
            item_ids,
            dest_dir: None,
            conflict_policy: ConflictPolicy::Rename,
            dry_run: false,
        });
    }
    if let Some(retry_cmd) = state.locksmith_retry_command.take() {
        cmds.push(retry_cmd);
    }
    cmds
}

pub(in crate::app) fn take_post_event_dev_sweep_refresh(state: &mut AppState) -> Option<u64> {
    state.dev_sweep_refresh_needed.take()
}

pub(super) fn orphan_confidence_rank(conf: RemnantConfidence) -> u8 {
    match conf {
        RemnantConfidence::Low => 0,
        RemnantConfidence::Medium => 1,
        RemnantConfidence::High => 2,
        RemnantConfidence::Definite => 3,
    }
}

impl AppState {
    /// Ordered subviews for `[5] Apps & Uninstaller` or `[6] Optimize`.
    pub fn active_tools_subviews(&self) -> &'static [ToolsSubView] {
        match self.active_tab {
            TabId::Apps => &APPS_SUBVIEWS,
            TabId::Optimize => &OPTIMIZE_SUBVIEWS,
            _ => &[],
        }
    }

    /// Ordered subviews visible in the current [`UiMode`] for `[5]` or `[6]`.
    pub fn visible_tools_subviews(&self) -> Vec<ToolsSubView> {
        let mode = self.ui_mode();
        self.active_tools_subviews()
            .iter()
            .copied()
            .filter(|s| s.visible_in(mode))
            .collect()
    }

    /// Visible flattened rows in the 4-group collapsible Settings pane.
    pub fn visible_settings_rows(&self) -> Vec<SettingsRow> {
        let mode = self.ui_mode();
        let mut rows = Vec::with_capacity(4 + SETTINGS_COUNT);
        for group in SettingsGroup::ALL {
            rows.push(SettingsRow::GroupHeader(group));
            if self.settings_expanded_groups[group.index()] {
                for &id in group.setting_ids() {
                    if SettingsGroup::is_setting_visible_in(id, mode) {
                        rows.push(SettingsRow::Item(id));
                    }
                }
            }
        }
        rows
    }

    /// Currently selected row in the 4-group Settings view.
    pub fn selected_setting_row(&self) -> Option<SettingsRow> {
        self.visible_settings_rows()
            .get(self.settings_selected)
            .copied()
    }

    /// Toggles expansion state of a Settings group and clamps selection.
    pub fn toggle_settings_group(&mut self, group: SettingsGroup) {
        let idx = group.index();
        self.settings_expanded_groups[idx] = !self.settings_expanded_groups[idx];
        let len = self.visible_settings_rows().len();
        self.settings_selected = clamp_index(self.settings_selected, len);
    }

    /// Expands the group containing `id` and selects its row.
    pub fn expand_and_select_setting(&mut self, id: usize) {
        for group in SettingsGroup::ALL {
            if group.setting_ids().contains(&id) {
                self.settings_expanded_groups[group.index()] = true;
                break;
            }
        }
        if let Some(pos) = self
            .visible_settings_rows()
            .iter()
            .position(|row| *row == SettingsRow::Item(id))
        {
            self.settings_selected = pos;
        }
    }

    pub(in crate::app) fn sync_tools_cursor_from_active(&mut self) {
        match self.tools_subview {
            ToolsSubView::Apps => self.tools_apps_selected = self.tools_selected,
            ToolsSubView::Startup => self.tools_startup_selected = self.tools_selected,
            ToolsSubView::Optimize => self.tools_optimize_selected = self.tools_selected,
            ToolsSubView::Upgrades => self.tools_upgrades_selected = self.tools_selected,
            _ => {}
        }
    }

    pub(in crate::app) fn set_tools_cursor(&mut self, subview: ToolsSubView, idx: usize) {
        match subview {
            ToolsSubView::Apps => self.tools_apps_selected = idx,
            ToolsSubView::Startup => self.tools_startup_selected = idx,
            ToolsSubView::Optimize => self.tools_optimize_selected = idx,
            ToolsSubView::Upgrades => self.tools_upgrades_selected = idx,
            _ => {}
        }
        if self.tools_subview == subview {
            self.tools_selected = idx;
        }
    }

    pub(in crate::app) fn switch_tools_subview(&mut self, next: ToolsSubView) {
        if self.tools_subview != next {
            self.sync_tools_cursor_from_active();
            self.tools_subview = next;
            self.tools_selected = match next {
                ToolsSubView::Apps => self.tools_apps_selected,
                ToolsSubView::Startup => self.tools_startup_selected,
                ToolsSubView::Optimize => self.tools_optimize_selected,
                ToolsSubView::Upgrades => self.tools_upgrades_selected,
                _ => 0,
            };
        }
    }

    /// Returns flattened selectable rows for `DevSubView::AiModels` matching search query and sorted by `dev_sort_by`.
    pub fn ai_model_rows(&self) -> Vec<AiModelListRow> {
        let Some(inv) = &self.ai_models else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let desc = self.dev_sort_desc;
        let mut rows = Vec::new();

        let mut cluster_indices: Vec<usize> = inv
            .duplicate_clusters
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                needle.is_empty()
                    || c.sha256_or_key.to_ascii_lowercase().contains(&needle)
                    || c.entries.iter().any(|e| {
                        e.model_name.to_ascii_lowercase().contains(&needle)
                            || e.runtime
                                .display_name()
                                .to_ascii_lowercase()
                                .contains(&needle)
                    })
            })
            .map(|(idx, _)| idx)
            .collect();
        cluster_indices.sort_by(|&ia, &ib| {
            let a = &inv.duplicate_clusters[ia];
            let b = &inv.duplicate_clusters[ib];
            let a_name = a
                .entries
                .first()
                .map(|e| e.model_name.to_ascii_lowercase())
                .unwrap_or_default();
            let b_name = b
                .entries
                .first()
                .map(|e| e.model_name.to_ascii_lowercase())
                .unwrap_or_default();
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.reclaimable_bytes.cmp(&b.reclaimable_bytes), desc),
                DevSortBy::Name => cmp_dir(a_name.cmp(&b_name), desc),
                DevSortBy::Risk => cmp_dir(a.entries.len().cmp(&b.entries.len()), desc),
                DevSortBy::Ecosystem => {
                    let ra = a.entries.first().map_or("", |e| e.runtime.display_name());
                    let rb = b.entries.first().map_or("", |e| e.runtime.display_name());
                    cmp_dir(ra.cmp(rb), desc)
                }
            };
            primary
                .then_with(|| b.reclaimable_bytes.cmp(&a.reclaimable_bytes))
                .then_with(|| a_name.cmp(&b_name))
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(
            cluster_indices
                .into_iter()
                .map(AiModelListRow::DuplicateCluster),
        );

        let mut orphan_indices: Vec<usize> = inv
            .orphan_blobs
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                needle.is_empty()
                    || o.model_name.to_ascii_lowercase().contains(&needle)
                    || o.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .map(|(idx, _)| idx)
            .collect();
        orphan_indices.sort_by(|&ia, &ib| {
            let a = &inv.orphan_blobs[ia];
            let b = &inv.orphan_blobs[ib];
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name | DevSortBy::Risk => cmp_dir(
                    a.model_name
                        .to_ascii_lowercase()
                        .cmp(&b.model_name.to_ascii_lowercase()),
                    desc,
                ),
                DevSortBy::Ecosystem => {
                    cmp_dir(a.runtime.display_name().cmp(b.runtime.display_name()), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.model_name
                        .to_ascii_lowercase()
                        .cmp(&b.model_name.to_ascii_lowercase())
                })
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(orphan_indices.into_iter().map(AiModelListRow::Orphan));

        let mut model_indices: Vec<usize> = inv
            .models
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                needle.is_empty()
                    || m.model_name.to_ascii_lowercase().contains(&needle)
                    || m.runtime
                        .display_name()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || m.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .map(|(idx, _)| idx)
            .collect();
        model_indices.sort_by(|&ia, &ib| {
            let a = &inv.models[ia];
            let b = &inv.models[ib];
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name | DevSortBy::Risk => cmp_dir(
                    a.model_name
                        .to_ascii_lowercase()
                        .cmp(&b.model_name.to_ascii_lowercase()),
                    desc,
                ),
                DevSortBy::Ecosystem => {
                    cmp_dir(a.runtime.display_name().cmp(b.runtime.display_name()), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.model_name
                        .to_ascii_lowercase()
                        .cmp(&b.model_name.to_ascii_lowercase())
                })
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(model_indices.into_iter().map(AiModelListRow::Model));
        rows
    }

    /// Returns coding agent storage entries matching the active age filter and search query,
    /// sorted by `agent_storage_sort_by` and `agent_storage_sort_desc`.
    pub fn filtered_agent_storage_entries(&self) -> Vec<&AgentStorageEntry> {
        let Some(report) = &self.agent_storage else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let min_days = self.agent_storage_age_filter.min_days();
        let mut entries: Vec<&AgentStorageEntry> = report
            .entries
            .iter()
            .filter(|e| min_days.is_none_or(|d| e.age_days >= d))
            .filter(|e| {
                needle.is_empty()
                    || e.agent_name.to_ascii_lowercase().contains(&needle)
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.safe_action_hint.to_ascii_lowercase().contains(&needle)
            })
            .collect();
        let desc = self.agent_storage_sort_desc;
        entries.sort_by(|a, b| {
            let primary = match self.agent_storage_sort_by {
                AgentStorageSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                AgentStorageSortBy::Age => cmp_dir(a.age_days.cmp(&b.age_days), desc),
                AgentStorageSortBy::Name => cmp_dir(
                    a.agent_name
                        .to_ascii_lowercase()
                        .cmp(&b.agent_name.to_ascii_lowercase()),
                    desc,
                ),
                AgentStorageSortBy::Risk => {
                    let ra = u8::from(!a.can_vacuum);
                    let rb = u8::from(!b.can_vacuum);
                    cmp_dir(ra.cmp(&rb), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.agent_name
                        .to_ascii_lowercase()
                        .cmp(&b.agent_name.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        entries
    }

    /// Returns flattened selectable rows for `DevSubView::GitHygiene` matching search query and sorted by `dev_sort_by`.
    pub fn git_hygiene_rows(&self) -> Vec<GitHygieneRow> {
        let Some(report) = &self.git_hygiene else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let desc = self.dev_sort_desc;
        let mut rows = Vec::new();

        let mut wt_indices: Vec<usize> = report
            .worktrees
            .iter()
            .enumerate()
            .filter(|(_, wt)| {
                needle.is_empty()
                    || wt.worktree_name.to_ascii_lowercase().contains(&needle)
                    || wt
                        .worktree_path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || wt
                        .branch
                        .as_deref()
                        .is_some_and(|b| b.to_ascii_lowercase().contains(&needle))
            })
            .map(|(idx, _)| idx)
            .collect();
        wt_indices.sort_by(|&ia, &ib| {
            let a = &report.worktrees[ia];
            let b = &report.worktrees[ib];
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name => cmp_dir(
                    a.worktree_name
                        .to_ascii_lowercase()
                        .cmp(&b.worktree_name.to_ascii_lowercase()),
                    desc,
                ),
                DevSortBy::Risk => {
                    let rank = |w: &broomie_core::cleaners::GitWorktreeInfo| -> u8 {
                        if w.is_dirty {
                            3
                        } else if w.is_unmerged {
                            2
                        } else if w.is_primary_worktree() {
                            0
                        } else {
                            1
                        }
                    };
                    cmp_dir(rank(a).cmp(&rank(b)), desc)
                }
                DevSortBy::Ecosystem => cmp_dir(a.repo_root.cmp(&b.repo_root), desc),
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.worktree_name
                        .to_ascii_lowercase()
                        .cmp(&b.worktree_name.to_ascii_lowercase())
                })
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(wt_indices.into_iter().map(GitHygieneRow::Worktree));

        let mut repo_indices: Vec<usize> = report
            .repos
            .iter()
            .enumerate()
            .filter(|(_, repo)| {
                needle.is_empty()
                    || repo
                        .repo_root
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || repo
                        .branch
                        .as_deref()
                        .is_some_and(|b| b.to_ascii_lowercase().contains(&needle))
            })
            .map(|(idx, _)| idx)
            .collect();
        repo_indices.sort_by(|&ia, &ib| {
            let a = &report.repos[ia];
            let b = &report.repos[ib];
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.git_dir_bytes.cmp(&b.git_dir_bytes), desc),
                DevSortBy::Name | DevSortBy::Ecosystem => {
                    cmp_dir(a.repo_root.cmp(&b.repo_root), desc)
                }
                DevSortBy::Risk => cmp_dir(a.is_dirty.cmp(&b.is_dirty), desc),
            };
            primary
                .then_with(|| b.git_dir_bytes.cmp(&a.git_dir_bytes))
                .then_with(|| a.repo_root.cmp(&b.repo_root))
                .then_with(|| ia.cmp(&ib))
        });
        rows.extend(repo_indices.into_iter().map(GitHygieneRow::Repo));
        rows
    }

    /// Returns flattened selectable rows for `DevSubView::DevInfra` matching search query and sorted by `dev_sort_by`.
    pub fn dev_infra_rows(&self) -> Vec<DevInfraRow> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let desc = self.dev_sort_desc;
        let sort_by = self.dev_sort_by;
        let mut rows = Vec::new();

        if let Some(inv) = &self.dev_infra {
            let mut xcode_indices: Vec<usize> = inv
                .xcode
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    needle.is_empty()
                        || e.name.to_ascii_lowercase().contains(&needle)
                        || e.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                })
                .map(|(idx, _)| idx)
                .collect();
            xcode_indices.sort_by(|&ia, &ib| {
                let a = &inv.xcode.entries[ia];
                let b = &inv.xcode.entries[ib];
                let primary = match sort_by {
                    DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                    DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                        a.name
                            .to_ascii_lowercase()
                            .cmp(&b.name.to_ascii_lowercase()),
                        desc,
                    ),
                };
                primary
                    .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                    .then_with(|| ia.cmp(&ib))
            });
            rows.extend(xcode_indices.into_iter().map(DevInfraRow::Xcode));

            let mut android_indices: Vec<usize> = inv
                .android_gradle
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    needle.is_empty()
                        || e.name.to_ascii_lowercase().contains(&needle)
                        || e.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                })
                .map(|(idx, _)| idx)
                .collect();
            android_indices.sort_by(|&ia, &ib| {
                let a = &inv.android_gradle.entries[ia];
                let b = &inv.android_gradle.entries[ib];
                let primary = match sort_by {
                    DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                    DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                        a.name
                            .to_ascii_lowercase()
                            .cmp(&b.name.to_ascii_lowercase()),
                        desc,
                    ),
                };
                primary
                    .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                    .then_with(|| ia.cmp(&ib))
            });
            rows.extend(android_indices.into_iter().map(DevInfraRow::AndroidGradle));

            let mut tool_indices: Vec<usize> = inv
                .toolchains
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    needle.is_empty()
                        || e.name.to_ascii_lowercase().contains(&needle)
                        || e.path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                })
                .map(|(idx, _)| idx)
                .collect();
            tool_indices.sort_by(|&ia, &ib| {
                let a = &inv.toolchains.entries[ia];
                let b = &inv.toolchains.entries[ib];
                let primary = match sort_by {
                    DevSortBy::Size => cmp_dir(a.dedup_bytes.cmp(&b.dedup_bytes), desc),
                    DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                        a.name
                            .to_ascii_lowercase()
                            .cmp(&b.name.to_ascii_lowercase()),
                        desc,
                    ),
                };
                primary
                    .then_with(|| b.dedup_bytes.cmp(&a.dedup_bytes))
                    .then_with(|| ia.cmp(&ib))
            });
            rows.extend(tool_indices.into_iter().map(DevInfraRow::Toolchain));

            if inv.containers.runtime.is_some()
                && (needle.is_empty() || "docker podman container".contains(&needle))
            {
                rows.push(DevInfraRow::ContainerSummary);
            }

            let mut img_indices: Vec<usize> = inv
                .containers
                .images
                .iter()
                .enumerate()
                .filter(|(_, img)| {
                    needle.is_empty()
                        || img.repository.to_ascii_lowercase().contains(&needle)
                        || img.tag.to_ascii_lowercase().contains(&needle)
                })
                .map(|(idx, _)| idx)
                .collect();
            img_indices.sort_by(|&ia, &ib| {
                let a = &inv.containers.images[ia];
                let b = &inv.containers.images[ib];
                let primary = match sort_by {
                    DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                    DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                        a.repository
                            .to_ascii_lowercase()
                            .cmp(&b.repository.to_ascii_lowercase()),
                        desc,
                    ),
                };
                primary
                    .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                    .then_with(|| ia.cmp(&ib))
            });
            rows.extend(img_indices.into_iter().map(DevInfraRow::ContainerImage));

            let mut vol_indices: Vec<usize> = inv
                .containers
                .volumes
                .iter()
                .enumerate()
                .filter(|(_, vol)| {
                    needle.is_empty() || vol.name.to_ascii_lowercase().contains(&needle)
                })
                .map(|(idx, _)| idx)
                .collect();
            vol_indices.sort_by(|&ia, &ib| {
                let a = &inv.containers.volumes[ia];
                let b = &inv.containers.volumes[ib];
                let primary = match sort_by {
                    DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                    DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                        a.name
                            .to_ascii_lowercase()
                            .cmp(&b.name.to_ascii_lowercase()),
                        desc,
                    ),
                };
                primary
                    .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                    .then_with(|| ia.cmp(&ib))
            });
            rows.extend(vol_indices.into_iter().map(DevInfraRow::ContainerVolume));

            let mut vm_indices: Vec<usize> = inv
                .vm_disks
                .disks
                .iter()
                .enumerate()
                .filter(|(_, disk)| {
                    needle.is_empty()
                        || disk.label.to_ascii_lowercase().contains(&needle)
                        || disk
                            .path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                })
                .map(|(idx, _)| idx)
                .collect();
            vm_indices.sort_by(|&ia, &ib| {
                let a = &inv.vm_disks.disks[ia];
                let b = &inv.vm_disks.disks[ib];
                let primary = match sort_by {
                    DevSortBy::Size => cmp_dir(a.physical_bytes.cmp(&b.physical_bytes), desc),
                    DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                        a.label
                            .to_ascii_lowercase()
                            .cmp(&b.label.to_ascii_lowercase()),
                        desc,
                    ),
                };
                primary
                    .then_with(|| b.physical_bytes.cmp(&a.physical_bytes))
                    .then_with(|| ia.cmp(&ib))
            });
            rows.extend(vm_indices.into_iter().map(DevInfraRow::VmDisk));
        }

        if let Some(nix) = &self.nix_gc_roots {
            let mut nix_indices: Vec<usize> = nix
                .pins
                .iter()
                .enumerate()
                .filter(|(_, pin)| {
                    needle.is_empty()
                        || pin.explanation.to_ascii_lowercase().contains(&needle)
                        || pin
                            .target_path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                        || pin.project_dir.as_ref().is_some_and(|p| {
                            p.to_string_lossy().to_ascii_lowercase().contains(&needle)
                        })
                })
                .map(|(idx, _)| idx)
                .collect();
            nix_indices.sort_by(|&ia, &ib| {
                let a = &nix.pins[ia];
                let b = &nix.pins[ib];
                let primary = match sort_by {
                    DevSortBy::Size => cmp_dir(a.store_bytes.cmp(&b.store_bytes), desc),
                    DevSortBy::Name | DevSortBy::Risk | DevSortBy::Ecosystem => cmp_dir(
                        a.target_path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .cmp(&b.target_path.to_string_lossy().to_ascii_lowercase()),
                        desc,
                    ),
                };
                primary
                    .then_with(|| b.store_bytes.cmp(&a.store_bytes))
                    .then_with(|| ia.cmp(&ib))
            });
            rows.extend(nix_indices.into_iter().map(DevInfraRow::NixGcRoot));
        }
        rows
    }

    /// Returns audited persistence entries matching `persistence_hide_verified_os` and search filter.
    pub fn filtered_persistence_entries(&self) -> Vec<&PersistenceEntry> {
        let Some(report) = &self.persistence_audit else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .entries
            .iter()
            .filter(|e| {
                !self.persistence_hide_verified_os || e.trust.status != TrustStatus::VerifiedOs
            })
            .filter(|e| {
                needle.is_empty()
                    || e.name.to_ascii_lowercase().contains(&needle)
                    || e.id.to_ascii_lowercase().contains(&needle)
                    || e.executable_path
                        .as_ref()
                        .is_some_and(|p| p.to_string_lossy().to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Returns redacted secret hygiene findings matching the active search query.
    pub fn filtered_secret_findings(&self) -> Vec<&SecretHygieneFinding> {
        let Some(report) = &self.secret_hygiene else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .findings
            .iter()
            .filter(|f| {
                needle.is_empty()
                    || f.rule_id.to_ascii_lowercase().contains(&needle)
                    || f.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || f.redacted_preview.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    /// Returns application privacy permission entries matching the active search query.
    pub fn filtered_privacy_permissions(&self) -> Vec<&AppPermissionEntry> {
        let Some(report) = &self.privacy_permissions else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        report
            .entries
            .iter()
            .filter(|e| {
                needle.is_empty()
                    || e.app_name.to_ascii_lowercase().contains(&needle)
                    || e.app_id.to_ascii_lowercase().contains(&needle)
                    || e.detail.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn dev_total_bytes(&self) -> u64 {
        let Some(summary) = &self.scan_summary else {
            return 0;
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let eco_filter = self.dev_ecosystem_filter;
        summary
            .items
            .iter()
            .filter(|i| {
                matches!(
                    i.category,
                    CleanerCategory::DevGlobal
                        | CleanerCategory::AiAgent
                        | CleanerCategory::DevProject
                )
            })
            .filter(|item| {
                let matches_eco = eco_filter.is_none_or(|eco| classify_dev_ecosystem(item) == eco);
                let matches_search = needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle);
                matches_eco && matches_search
            })
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes))
    }

    /// Detected ecosystems present in scanned developer caches, sorted by total size desc.
    pub fn detected_dev_ecosystems(&self) -> Vec<(DevEcosystem, usize, u64)> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let mut totals: HashMap<DevEcosystem, (usize, u64)> = HashMap::new();
        for item in &summary.items {
            if matches!(
                item.category,
                CleanerCategory::DevGlobal | CleanerCategory::DevProject | CleanerCategory::AiAgent
            ) {
                let eco = classify_dev_ecosystem(item);
                let entry = totals.entry(eco).or_insert((0, 0));
                entry.0 += 1;
                entry.1 = entry.1.saturating_add(item.size_bytes);
            }
        }
        let mut out: Vec<(DevEcosystem, usize, u64)> =
            totals.into_iter().map(|(e, (c, b))| (e, c, b)).collect();
        out.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));
        out
    }

    /// Cycles [`Self::dev_ecosystem_filter`] across `None` (All) and detected ecosystems.
    pub fn cycle_dev_ecosystem_filter(&mut self) {
        let detected: Vec<DevEcosystem> = self
            .detected_dev_ecosystems()
            .into_iter()
            .map(|(e, _, _)| e)
            .collect();
        if detected.is_empty() {
            self.dev_ecosystem_filter = None;
            return;
        }
        self.dev_ecosystem_filter = match self.dev_ecosystem_filter {
            None => Some(detected[0]),
            Some(cur) => detected
                .iter()
                .position(|&e| e == cur)
                .and_then(|pos| detected.get(pos + 1).copied()),
        };
    }

    /// Toggles a Git worktree clean ID in [`Self::selected_worktree_ids`], enforcing primary and
    /// locked/active-CWD safety checks.
    pub fn toggle_worktree_selection(&mut self, clean_id: &str) -> Result<bool, String> {
        let Some(report) = &self.git_hygiene else {
            return Err(tr(self.language, "git_hygiene.empty").to_string());
        };
        let Some(wt) = report
            .worktrees
            .iter()
            .find(|w| w.clean_item_id() == clean_id)
        else {
            return Err(tr(self.language, "git_hygiene.empty").to_string());
        };
        if wt.is_primary_worktree() {
            return Err(tr(self.language, "git_hygiene.badge_primary").to_string());
        }
        if !wt.is_removable() {
            let msg = if wt.is_locked {
                tr(self.language, "git_hygiene.badge_locked").to_string()
            } else {
                tr(self.language, "git_hygiene.dirty_guard").to_string()
            };
            return Err(msg);
        }
        if self.selected_worktree_ids.remove(clean_id) {
            Ok(false)
        } else {
            self.selected_worktree_ids.insert(clean_id.to_string());
            Ok(true)
        }
    }

    /// Selects all safe removable Git worktrees (orphaned or stale agent, never primary/locked/dirty/unmerged).
    pub fn select_all_safe_worktrees(&mut self) -> usize {
        let before = self.selected_worktree_ids.len();
        if let Some(report) = &self.git_hygiene {
            for wt in &report.worktrees {
                if wt.is_safe_for_select_all() {
                    self.selected_worktree_ids.insert(wt.clean_item_id());
                }
            }
        }
        self.selected_worktree_ids.len().saturating_sub(before)
    }

    pub fn dev_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let eco_filter = self.dev_ecosystem_filter;
        let mut items: Vec<&CleanItem> = summary
            .items
            .iter()
            .filter(|i| {
                !is_docker_item(i)
                    && matches!(
                        i.category,
                        CleanerCategory::DevGlobal
                            | CleanerCategory::AiAgent
                            | CleanerCategory::DevProject
                    )
            })
            .filter(|item| {
                let matches_eco = eco_filter.is_none_or(|eco| classify_dev_ecosystem(item) == eco);
                let matches_search = needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || item
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle);
                matches_eco && matches_search
            })
            .collect();
        let desc = self.dev_sort_desc;
        items.sort_by(|a, b| {
            let primary = match self.dev_sort_by {
                DevSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                DevSortBy::Name => cmp_dir(
                    a.label
                        .to_ascii_lowercase()
                        .cmp(&b.label.to_ascii_lowercase()),
                    desc,
                ),
                DevSortBy::Risk => cmp_dir(a.risk.cmp(&b.risk), desc),
                DevSortBy::Ecosystem => {
                    let ea = tr(self.language, classify_dev_ecosystem(a).i18n_key());
                    let eb = tr(self.language, classify_dev_ecosystem(b).i18n_key());
                    cmp_dir(ea.cmp(eb), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    a.label
                        .to_ascii_lowercase()
                        .cmp(&b.label.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        items
    }

    pub fn dev_total_count(&self) -> usize {
        let Some(summary) = &self.scan_summary else {
            return 0;
        };
        summary
            .items
            .iter()
            .filter(|item| {
                !is_docker_item(item)
                    && matches!(
                        item.category,
                        CleanerCategory::DevGlobal
                            | CleanerCategory::DevProject
                            | CleanerCategory::AiAgent
                    )
            })
            .count()
    }

    pub fn docker_runtime_labels(&self) -> Vec<String> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let mut labels: Vec<String> = Vec::new();
        for item in summary.items.iter().filter(|i| is_docker_item(i)) {
            let rt = extract_docker_runtime_label(item);
            if !labels.contains(&rt) {
                labels.push(rt);
            }
        }
        labels.sort();
        labels
    }

    pub fn docker_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let rt_filter = self.docker_runtime_filter.as_deref();
        let mut items: Vec<&CleanItem> = summary
            .items
            .iter()
            .filter(|i| is_docker_item(i))
            .filter(|item| {
                let matches_rt = rt_filter
                    .is_none_or(|rt| extract_docker_runtime_label(item).eq_ignore_ascii_case(rt));
                let matches_search = needle.is_empty()
                    || item.label.to_ascii_lowercase().contains(&needle)
                    || extract_docker_runtime_label(item)
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || item.id.to_ascii_lowercase().contains(&needle);
                matches_rt && matches_search
            })
            .collect();
        items.sort_by(|a, b| {
            docker_risk_tier(a)
                .cmp(&docker_risk_tier(b))
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| a.label.cmp(&b.label))
                .then_with(|| a.id.cmp(&b.id))
        });
        items
    }

    pub fn docker_total_count(&self) -> usize {
        self.scan_summary.as_ref().map_or(0, |s| {
            s.items.iter().filter(|item| is_docker_item(item)).count()
        })
    }

    pub fn docker_items_by_tier(&self) -> (Vec<&CleanItem>, Vec<&CleanItem>, Vec<&CleanItem>) {
        let mut t1 = Vec::new();
        let mut t2 = Vec::new();
        let mut t3 = Vec::new();
        for item in self.docker_items() {
            match docker_risk_tier(item) {
                DockerRiskTier::Safe => t1.push(item),
                DockerRiskTier::Moderate => t2.push(item),
                DockerRiskTier::DangerVolumes => t3.push(item),
            }
        }
        (t1, t2, t3)
    }

    pub fn filtered_installed_apps(&self) -> Vec<&InstalledApp> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut apps: Vec<&InstalledApp> = self
            .installed_apps
            .iter()
            .filter(|a| {
                needle.is_empty()
                    || a.name.to_ascii_lowercase().contains(&needle)
                    || a.identifier.to_ascii_lowercase().contains(&needle)
            })
            .collect();
        let desc = self.apps_sort_desc;
        apps.sort_by(|a, b| {
            let ord = match self.apps_sort_by {
                AppSortBy::Name => {
                    let c = a
                        .name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase());
                    if desc { c.reverse() } else { c }
                }
                AppSortBy::Size => match (a.estimated_size_bytes, b.estimated_size_bytes) {
                    (Some(sa), Some(sb)) => {
                        if desc {
                            sb.cmp(&sa)
                        } else {
                            sa.cmp(&sb)
                        }
                    }
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                },
                AppSortBy::InstallDate => match (a.installed_at, b.installed_at) {
                    (Some(da), Some(db)) => {
                        if desc {
                            db.cmp(&da)
                        } else {
                            da.cmp(&db)
                        }
                    }
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                },
                AppSortBy::Source => {
                    let sa = crate::components::widgets::format_app_source_label(a.source);
                    let sb = crate::components::widgets::format_app_source_label(b.source);
                    let c = sa.cmp(sb);
                    if desc { c.reverse() } else { c }
                }
            };
            ord.then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.identifier.cmp(&b.identifier))
        });
        apps
    }

    /// Returns universal upgrade plan items matching manager/category filter and inline search query.
    pub fn filtered_upgrade_items(&self) -> Vec<&UpgradePlanItem> {
        let Some(plan) = &self.universal_upgrade_plan else {
            return Vec::new();
        };
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        plan.items
            .iter()
            .filter(|item| match &self.upgrade_manager_filter {
                UpgradeManagerFilter::All => true,
                UpgradeManagerFilter::Os => !is_dev_package_manager(&item.candidate.manager),
                UpgradeManagerFilter::Dev => is_dev_package_manager(&item.candidate.manager),
                UpgradeManagerFilter::Named(name) => {
                    item.candidate.manager.eq_ignore_ascii_case(name)
                }
            })
            .filter(|item| {
                needle.is_empty()
                    || item
                        .candidate
                        .manager
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || item.candidate.name.to_ascii_lowercase().contains(&needle)
                    || item
                        .candidate
                        .update_command
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect()
    }

    /// Returns filtered orphaned app data entries in `[8] Tools -> Orphans`, sorted by `orphan_sort_by`.
    pub fn filtered_orphaned_app_data(&self) -> Vec<&OrphanedAppEntry> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        let mut entries: Vec<&OrphanedAppEntry> = self
            .orphaned_app_data
            .iter()
            .filter(|e| self.orphan_confidence_filter.matches(e.confidence))
            .filter(|e| {
                needle.is_empty()
                    || e.app_guess.to_ascii_lowercase().contains(&needle)
                    || e.path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();
        let desc = self.orphan_sort_desc;
        entries.sort_by(|a, b| {
            let primary = match self.orphan_sort_by {
                OrphanSortBy::Size => cmp_dir(a.size_bytes.cmp(&b.size_bytes), desc),
                OrphanSortBy::Confidence => cmp_dir(
                    orphan_confidence_rank(a.confidence).cmp(&orphan_confidence_rank(b.confidence)),
                    desc,
                ),
                OrphanSortBy::Name => cmp_dir(
                    a.app_guess
                        .to_ascii_lowercase()
                        .cmp(&b.app_guess.to_ascii_lowercase()),
                    desc,
                ),
                OrphanSortBy::Kind => {
                    let ka = crate::components::widgets::format_remnant_kind_label(
                        a.kind,
                        self.language,
                    );
                    let kb = crate::components::widgets::format_remnant_kind_label(
                        b.kind,
                        self.language,
                    );
                    cmp_dir(ka.cmp(kb), desc)
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| {
                    orphan_confidence_rank(b.confidence).cmp(&orphan_confidence_rank(a.confidence))
                })
                .then_with(|| {
                    a.app_guess
                        .to_ascii_lowercase()
                        .cmp(&b.app_guess.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        entries
    }

    /// Returns filtered browser extensions in `[8] Tools -> Extensions`.
    pub fn filtered_browser_extensions(&self) -> Vec<&BrowserExtensionInfo> {
        let needle = self.search_input.value().trim().to_ascii_lowercase();
        self.browser_extensions
            .iter()
            .filter(|ext| match self.extension_filter {
                ExtensionFilter::All => true,
                ExtensionFilter::RiskyOnly => !ext.risk_flags.is_empty(),
                ExtensionFilter::DisabledOnly => ext.enabled == Some(false),
            })
            .filter(|ext| {
                needle.is_empty()
                    || ext.name.to_ascii_lowercase().contains(&needle)
                    || ext.id.to_ascii_lowercase().contains(&needle)
                    || ext.browser.to_ascii_lowercase().contains(&needle)
                    || ext.profile.to_ascii_lowercase().contains(&needle)
                    || ext
                        .risk_flags
                        .iter()
                        .any(|r| r.to_ascii_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Opens an Uninstall Review modal with optional leftover pre-population and system-app warning.
    pub fn open_uninstall_review(&mut self, app: InstalledApp, matched: &[AppRemnant]) {
        let is_system_app = app.is_system_app();
        if is_system_app {
            self.uninstall_remnants_only = true;
        }
        let system_app_reason = app.system_app_reason().map(str::to_string);
        let official_warning =
            official_uninstaller_warning(&app.name, Some(app.identifier.as_str()))
                .map(str::to_string);
        let keep_data = self.uninstall_keep_data;
        let leftovers = matched
            .iter()
            .cloned()
            .map(|remnant| {
                let is_personal_data = is_personal_remnant_path(&remnant.path);
                let selected = !keep_data || !is_personal_data;
                UninstallLeftoverChoice {
                    remnant,
                    selected,
                    is_personal_data,
                }
            })
            .collect();
        self.uninstall_review = Some(UninstallReviewState {
            app: app.clone(),
            is_system_app,
            system_app_reason: system_app_reason.clone(),
            official_warning: official_warning.clone(),
            scanning: matched.is_empty(),
            scan_error: None,
            selected_idx: 0,
            scroll_offset: 0,
            leftovers,
        });
        let mode_label = self.deletion_mode_short_label(self.cleaner_deletion_mode);
        let remnants_only = self.uninstall_remnants_only;
        let verb = if remnants_only {
            tr(self.language, "tui.state.remove_remnants_for")
        } else {
            tr(self.language, "tui.state.uninstall")
        };
        let mut msg = format!("{verb} `{}` ({}) [{mode_label}]?", app.name, app.identifier);
        if let Some(reason) = system_app_reason {
            msg.push_str("\n\n⚠ ");
            msg.push_str(&reason);
        }
        if let Some(warning) = official_warning {
            msg.push_str("\n\n⚠ ");
            msg.push_str(&warning);
        }
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "modal.confirm_title").to_string(),
            message: msg,
            action: ConfirmAction::UninstallApp {
                identifier: app.identifier,
                remnants_only,
            },
        });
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
    pub(crate) fn effective_dev_sweep_stale_days(&self) -> u64 {
        self.hygiene_profiles_list()
            .into_iter()
            .find(|p| p.is_dev_cache_sweep())
            .map(|p| p.effective_stale_days(self.config.idle_days))
            .unwrap_or(broomie_core::DEFAULT_DEV_CACHE_SWEEP_STALE_DAYS)
    }

    pub(crate) fn refresh_dev_sweep_steps_effect(&self) -> TuiEffect {
        TuiEffect::InspectDevCacheSweepSteps {
            stale_days: self.effective_dev_sweep_stale_days(),
        }
    }
}
