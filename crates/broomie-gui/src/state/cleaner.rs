use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

use broomie_core::cleaners::dev::docker::{
    DockerRiskTier, clean_item_is_volume_prune, conflicting_prune_ids_for,
    deduplicate_overlapping_prune_items, docker_risk_tier, extract_docker_runtime_label,
};
use broomie_core::cleaners::fs_util::make_item_id;
use broomie_core::cleaners::privacy::os_traces_to_clean_items;
use broomie_core::cleaners::{
    AgentStorageEntry, AiModelEntry, CleanItem, CleanMethod, CleanerCategory, DomainStorageEntry,
    GitRepoBloatInfo, GitRepoOptimizePreset, GitRepoOptimizeRequest, GitWorktreeInfo,
    ProjectActivityStatus, RiskLevel, agent_storage_to_clean_items, git_worktree_to_clean_item,
    git_worktrees_to_clean_items, git_worktrees_to_selected_clean_items,
};
use broomie_core::platform::{
    CloudProvider, ElevationPlan, StandardPaths, detect_cloud_provider_for_path,
};
use broomie_core::{
    CleanItemOutcome, CleanSummary, DeletionMode, DiagnosticLevel, ExplainerKind, Language,
    ScanProfile, ScanSummary, explain_entity,
};
use broomie_i18n::{format_number, tr, tr_fmt, tr_plural_fmt};

use super::modals::{
    ElevationTarget, GuiCleanAction, GuiConfirmAction, GuiElevationPrompt, GuiToastLevel,
    build_clean_items_confirm_modal, build_smart_care_confirm_modal,
};
use super::{
    GuiSection, GuiState, format_bytes_localized, format_cleaner_category,
    format_deletion_mode_localized,
};

/// Sub-tabs inside the System & Junk Cleaner view, including Domain Privacy & Cloud Storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CleanerSubView {
    #[default]
    CachesJunk,
    UserCache,
    DomainPrivacy,
    CloudStorage,
    ExternalVolume,
    PrivacyHygiene,
}

impl CleanerSubView {
    pub const ALL: [Self; 6] = [
        Self::CachesJunk,
        Self::UserCache,
        Self::DomainPrivacy,
        Self::CloudStorage,
        Self::ExternalVolume,
        Self::PrivacyHygiene,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::CachesJunk => "gui.cleaner.sub_caches",
            Self::UserCache => "gui.cleaner.sub_user_cache",
            Self::DomainPrivacy => "gui.cleaner.sub_domain_privacy",
            Self::CloudStorage => "gui.cleaner.sub_cloud_storage",
            Self::ExternalVolume => "gui.cleaner.sub_external",
            Self::PrivacyHygiene => "gui.cleaner.sub_privacy_hygiene",
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        tr(lang, self.i18n_key())
    }
}

/// Category filter pill in the Cleaner view.
pub use broomie_core::ui_model::CleanerCategoryFilter;

fn is_installer_clean_item(item: &CleanItem) -> bool {
    let lower = item.label.to_ascii_lowercase();
    item.cleaner_id.contains("installer")
        || lower.contains("installer")
        || lower.contains(".dmg")
        || lower.contains(".pkg")
}

/// Returns `true` if `item` belongs in the dedicated **User Cache** filter tab
/// (`~/Library/Caches/*`, `~/.cache/*` common user caches, and per-app cache entries).
pub fn is_user_cache_clean_item(item: &CleanItem) -> bool {
    if is_installer_clean_item(item) {
        return false;
    }
    if item.cleaner_id == "system.macos" {
        return item.id.starts_with("system.macos:cache_")
            || item.id.starts_with("system.macos:cache:")
            || item.label.starts_with("macOS Cache:");
    }
    if item.cleaner_id == "system.common" {
        return item.label == "Thumbnail Cache"
            || item.label == "Fontconfig Cache"
            || item.label.starts_with("User Cache:")
            || item.id.contains("thumbnails")
            || item.id.contains("fontconfig")
            || item.id.contains("user_cache");
    }
    if item.category == CleanerCategory::App {
        let lower_id = item.id.to_ascii_lowercase();
        let lower_label = item.label.to_ascii_lowercase();
        let path_str = item.path.to_string_lossy().to_ascii_lowercase();
        return lower_id.contains("cache")
            || lower_label.contains("cache")
            || path_str.contains("/caches/")
            || path_str.contains("\\caches\\")
            || path_str.contains("/.cache/")
            || path_str.contains("\\.cache\\");
    }
    false
}

/// Metadata captured for an item inside a Dev & AI Cache clean batch so the post-clean report
/// stays descriptive even after cleaned items are pruned or rescanned.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DevCleanItemMeta {
    pub label: String,
    pub cleaner_id: String,
    pub command_display: Option<String>,
    pub is_sqlite_vacuum: bool,
    pub pre_clean_bytes: u64,
}

impl DevCleanItemMeta {
    pub fn from_clean_item(item: &CleanItem) -> Self {
        let command_display = match &item.method {
            CleanMethod::CliCommand { program, args } => {
                if args.is_empty() {
                    Some(program.clone())
                } else {
                    Some(format!("{program} {}", args.join(" ")))
                }
            }
            _ => None,
        };
        Self {
            label: item.label.clone(),
            cleaner_id: item.cleaner_id.clone(),
            command_display,
            is_sqlite_vacuum: matches!(item.method, CleanMethod::SqliteVacuum),
            pre_clean_bytes: item.size_bytes,
        }
    }
}

/// Risk filter pill in the Cleaner view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RiskFilter {
    #[default]
    All,
    Safe,
    Moderate,
    Caution,
}

impl RiskFilter {
    pub const ALL: [Self; 4] = [Self::All, Self::Safe, Self::Moderate, Self::Caution];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::All => "gui.cleaner.risk_all",
            Self::Safe => "gui.cleaner.risk_safe",
            Self::Moderate => "gui.cleaner.risk_moderate",
            Self::Caution => "gui.cleaner.risk_caution",
        }
    }

    pub const fn matches(self, risk: RiskLevel) -> bool {
        match self {
            Self::All => true,
            Self::Safe => matches!(risk, RiskLevel::Safe),
            Self::Moderate => matches!(risk, RiskLevel::Moderate),
            Self::Caution => matches!(risk, RiskLevel::Caution),
        }
    }
}

/// Preset options for Rust `cargo sweep` incremental cleanup in Dev Caches.
pub use broomie_core::ui_model::CargoSweepOption;

/// Sub-tabs within the Dev Caches view (`F05` / `F06` / `F07` / `F08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DevCachesSubView {
    #[default]
    DevCaches,
    Docker,
    AiModels,
    AgentStorage,
    GitHygiene,
    DevInfra,
}

impl DevCachesSubView {
    pub const ALL: [Self; 6] = [
        Self::DevCaches,
        Self::Docker,
        Self::AiModels,
        Self::AgentStorage,
        Self::GitHygiene,
        Self::DevInfra,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::DevCaches => "nav.section.dev_caches",
            Self::Docker => "docker.title",
            Self::AiModels => "ai_models.title",
            Self::AgentStorage => "agent_storage.title",
            Self::GitHygiene => "git_hygiene.title",
            Self::DevInfra => "dev_infra.mobile_sdk",
        }
    }

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        // Git Hygiene is a flagship developer surface promoted into Standard mode (v1.7 IA).
        matches!(self, Self::DevInfra)
    }

    #[must_use]
    pub const fn visible_in(self, mode: super::GuiUiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }
}

/// Developer ecosystem / resource classification for Developer Cleanup badges and filtering.
pub use broomie_core::ui_model::DevEcosystem;

/// Returns the GUI localization key matching [`broomie_i18n`] for a [`DevEcosystem`].
#[must_use]
pub const fn dev_ecosystem_i18n_key(eco: DevEcosystem) -> &'static str {
    match eco {
        DevEcosystem::All => "dev.eco.all",
        DevEcosystem::Rust => "dev.eco.rust",
        DevEcosystem::Go => "dev.eco.go",
        DevEcosystem::NodeJs => "dev.eco.nodejs",
        DevEcosystem::Python => "dev.eco.python",
        DevEcosystem::Ruby => "dev.eco.ruby",
        DevEcosystem::SwiftXcode => "dev.eco.swift_xcode",
        DevEcosystem::JavaJvm => "dev.eco.java_jvm",
        DevEcosystem::BrewToolchains => "dev.eco.brew_toolchains",
        DevEcosystem::DockerVm => "dev.eco.docker_vm",
        DevEcosystem::AiAgents => "dev.eco.ai_agents",
        DevEcosystem::CppZig => "dev.eco.cpp_zig",
        DevEcosystem::OtherLangs => "dev.eco.other_langs",
        DevEcosystem::Other => "dev.eco.other",
    }
}

/// Returns the stable widget key slug for a [`DevEcosystem`].
#[must_use]
pub const fn dev_ecosystem_slug(eco: DevEcosystem) -> &'static str {
    match eco {
        DevEcosystem::All => "all",
        DevEcosystem::Rust => "rust",
        DevEcosystem::Go => "go",
        DevEcosystem::NodeJs => "nodejs",
        DevEcosystem::Python => "python",
        DevEcosystem::Ruby => "ruby",
        DevEcosystem::SwiftXcode => "swift-xcode",
        DevEcosystem::JavaJvm => "java-jvm",
        DevEcosystem::BrewToolchains => "brew-toolchains",
        DevEcosystem::DockerVm => "docker-vm",
        DevEcosystem::AiAgents => "ai-agents",
        DevEcosystem::CppZig => "cpp-zig",
        DevEcosystem::OtherLangs => "other-langs",
        DevEcosystem::Other => "other",
    }
}

/// Aggregated item count and byte footprint for one detected [`DevEcosystem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevEcosystemStat {
    pub ecosystem: DevEcosystem,
    pub count: usize,
    pub total_bytes: u64,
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
        &["ccache", "bazel", "zig", "cmake", "ninja", "c/c++"],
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

/// Aggregated item counts and deduplicated byte totals for a Cleanup / Developer Cleanup list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanSelectionStats {
    pub visible_count: usize,
    pub visible_selected_count: usize,
    pub visible_total_bytes: u64,
    pub visible_selected_bytes: u64,
    pub section_count: usize,
    pub section_selected_count: usize,
    pub section_total_bytes: u64,
    pub section_selected_bytes: u64,
}

/// Protection filter pills for the Domain Storage Inspector.
pub use broomie_core::ui_model::DomainFilterMode;

/// Sort criterion for Standard Cleanup (`Caches & Junk` and `User Cache`) items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CleanerSortBy {
    #[default]
    Size,
    Name,
    Risk,
    Category,
}

impl CleanerSortBy {
    pub const ALL: [Self; 4] = [Self::Size, Self::Name, Self::Risk, Self::Category];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "gui.sort.size",
            Self::Name => "gui.sort.name",
            Self::Risk => "gui.sort.risk",
            Self::Category => "gui.sort.category",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Name => "name",
            Self::Risk => "risk",
            Self::Category => "category",
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size)
    }
}

/// Sort criterion for External Volume Cleaner items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExternalSortBy {
    #[default]
    Size,
    Name,
    Files,
}

impl ExternalSortBy {
    pub const ALL: [Self; 3] = [Self::Size, Self::Name, Self::Files];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "gui.sort.size",
            Self::Name => "gui.sort.name",
            Self::Files => "gui.sort.files",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Name => "name",
            Self::Files => "files",
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::Files)
    }
}

/// Sort criterion for Domain Storage Inspector, Cloud Storage, and Developer Cleanup items.
pub use broomie_core::ui_model::{CloudSortBy, DevSortBy, DomainSortBy};

/// Sort criterion for Local AI & LLM Models entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AiModelSortBy {
    #[default]
    Size,
    Name,
    Runtime,
}

impl AiModelSortBy {
    pub const ALL: [Self; 3] = [Self::Size, Self::Name, Self::Runtime];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "gui.sort.size",
            Self::Name => "gui.sort.name",
            Self::Runtime => "gui.sort.runtime",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Name => "name",
            Self::Runtime => "runtime",
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size)
    }
}

/// Sort criterion for Coding Agent Data & Storage entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentStorageSortBy {
    #[default]
    Size,
    Name,
    Age,
}

impl AgentStorageSortBy {
    pub const ALL: [Self; 3] = [Self::Size, Self::Name, Self::Age];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "gui.sort.size",
            Self::Name => "gui.sort.name",
            Self::Age => "gui.sort.age",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Name => "name",
            Self::Age => "age",
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::Age)
    }
}

/// Minimum age filter for Coding Agent Data & Storage entries.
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

    pub fn label(self, lang: Language) -> String {
        match self {
            Self::All | Self::Custom(0) => tr(lang, "dev.filter.all").to_string(),
            Self::Days7 => ">7d".to_string(),
            Self::Days14 => ">14d".to_string(),
            Self::Days30 => ">30d".to_string(),
            Self::Days90 => ">90d".to_string(),
            Self::Custom(d) => format!(">{d}d"),
        }
    }
}

/// Sort criterion for Git Worktrees & Repository Hygiene entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GitHygieneSortBy {
    #[default]
    Size,
    Name,
    Status,
}

impl GitHygieneSortBy {
    pub const ALL: [Self; 3] = [Self::Size, Self::Name, Self::Status];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Size => "gui.sort.size",
            Self::Name => "gui.sort.name",
            Self::Status => "gui.sort.status",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Name => "name",
            Self::Status => "status",
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size)
    }
}

/// Grouping dimension for Developer Cleanup -> Developer Cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DevGroupBy {
    #[default]
    Ecosystem,
    Project,
    Scope,
    Flat,
}

impl DevGroupBy {
    pub const ALL: [Self; 4] = [Self::Ecosystem, Self::Project, Self::Scope, Self::Flat];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Ecosystem => "dev.group_by.ecosystem",
            Self::Project => "dev.group_by.project",
            Self::Scope => "dev.group_by.scope",
            Self::Flat => "dev.group_by.flat",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Ecosystem => "ecosystem",
            Self::Project => "project",
            Self::Scope => "scope",
            Self::Flat => "flat",
        }
    }
}

/// Collapsible group of filtered Developer Cleanup items with aggregated stats.
#[derive(Debug, Clone)]
pub struct DevCacheGroup<'a> {
    pub group_key: String,
    pub label: String,
    pub accent_ecosystem: Option<DevEcosystem>,
    pub items: Vec<&'a CleanItem>,
    pub total_bytes: u64,
    pub selected_count: usize,
    pub selected_bytes: u64,
}

/// Modal payload built for explicit single-worktree removal.
#[derive(Debug, Clone)]
pub struct WorktreeCleanPayload {
    pub items: Vec<CleanItem>,
    pub dirty_names: Vec<String>,
    pub unmerged_names: Vec<String>,
    pub untracked_names: Vec<String>,
}

const fn risk_sort_rank(risk: RiskLevel) -> u8 {
    match risk {
        RiskLevel::Safe => 0,
        RiskLevel::Moderate => 1,
        RiskLevel::Caution => 2,
    }
}

const fn cloud_status_sort_rank(item: &CleanItem) -> u8 {
    if matches!(item.method, CleanMethod::CloudDehydrate) {
        0
    } else {
        1
    }
}

fn worktree_status_sort_rank(wt: &GitWorktreeInfo) -> u8 {
    if wt.is_primary_worktree() {
        4
    } else if wt.is_dirty {
        3
    } else if wt.is_locked || (wt.is_unmerged && !wt.is_orphaned) {
        2
    } else if wt.is_orphaned || wt.is_stale_agent_worktree {
        1
    } else {
        0
    }
}

fn primary_domain_browser_key(entry: &DomainStorageEntry) -> String {
    let mut browsers: Vec<String> = entry
        .browsers
        .iter()
        .map(|b| b.trim().to_ascii_lowercase())
        .filter(|b| !b.is_empty())
        .collect();
    browsers.sort();
    browsers.join(", ")
}

/// Aggregated statistics for Domain Storage Inspector overview tiles & proportional bars.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DomainStorageStats {
    pub total_domains: usize,
    pub visible_domains: usize,
    pub total_bytes: u64,
    pub protected_count: usize,
    pub protected_bytes: u64,
    pub unprotected_count: usize,
    pub unprotected_bytes: u64,
    pub suggested_unprotected_count: usize,
    pub total_cookies: u64,
    pub total_history: u64,
    pub selected_count: usize,
    pub selected_bytes: u64,
    pub max_domain_bytes: u64,
}

#[derive(Debug, Default)]
struct CleanerExplainerCacheInner {
    paths: Option<StandardPaths>,
    entries: HashMap<Language, HashMap<String, String>>,
    total_entries: usize,
    #[cfg(test)]
    miss_count: u64,
}

/// Per-[`GuiState`] plain-English cleaner summary cache keyed by `(cleaner_id, lang)` with a
/// lazily resolved [`StandardPaths`] instance (no global mutex, auto-invalidated on language
/// switch).
#[derive(Debug, Default)]
pub struct CleanerExplainerCache {
    inner: RefCell<CleanerExplainerCacheInner>,
}

impl Clone for CleanerExplainerCache {
    fn clone(&self) -> Self {
        let b = self.inner.borrow();
        Self {
            inner: RefCell::new(CleanerExplainerCacheInner {
                paths: b.paths.clone(),
                entries: b.entries.clone(),
                total_entries: b.total_entries,
                #[cfg(test)]
                miss_count: 0,
            }),
        }
    }
}

impl CleanerExplainerCache {
    #[cfg(test)]
    pub(crate) fn miss_count(&self) -> u64 {
        self.inner.borrow().miss_count
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SliceSig {
    version: u64,
    ptr: usize,
    len: usize,
    checksum: u64,
}

type DockerFilterKey = (SliceSig, String, Option<String>);
type DevFilterKey = (SliceSig, String, DevEcosystem, DevSortBy, bool, Language);
type CloudFilterKey = (
    SliceSig,
    String,
    String,
    Option<CloudProvider>,
    CloudSortBy,
    bool,
);
type BrowserDomainsFilterKey = (
    SliceSig,
    String,
    String,
    DomainFilterMode,
    Option<String>,
    DomainSortBy,
    bool,
    u64,
);
type AiModelsFilterKey = (SliceSig, String, AiModelSortBy, bool);
type AgentStorageFilterKey = (
    SliceSig,
    String,
    AgentStorageAgeFilter,
    AgentStorageSortBy,
    bool,
);
type GitHygieneFilterKey = (SliceSig, String, GitHygieneSortBy, bool);

#[derive(Debug, Default)]
struct CleanerQueryCacheInner {
    dev_base: Option<(SliceSig, Vec<usize>)>,
    docker_base: Option<(SliceSig, Vec<usize>)>,
    docker_filtered: Option<(DockerFilterKey, Vec<usize>)>,
    dev_filtered: Option<(DevFilterKey, Vec<usize>)>,
    cloud_base: Option<(SliceSig, Vec<usize>)>,
    cloud_filtered: Option<(CloudFilterKey, Vec<usize>)>,
    browser_domains_filtered: Option<(BrowserDomainsFilterKey, Vec<usize>)>,
    ai_models_sorted: Option<(AiModelsFilterKey, Vec<usize>)>,
    ai_orphans_sorted: Option<(AiModelsFilterKey, Vec<usize>)>,
    agent_storage_sorted: Option<(AgentStorageFilterKey, Vec<usize>)>,
    git_worktrees_sorted: Option<(GitHygieneFilterKey, Vec<usize>)>,
    git_repos_sorted: Option<(GitHygieneFilterKey, Vec<usize>)>,
    #[cfg(test)]
    recompute_count: u64,
}

/// Self-warming, key-validated filtered/sorted index cache for Cleaner and Dev Caches queries.
#[derive(Debug, Default)]
pub struct CleanerQueryCache {
    inner: RefCell<CleanerQueryCacheInner>,
}

impl Clone for CleanerQueryCache {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl CleanerQueryCache {
    pub fn invalidate(&self) {
        let mut inner = self.inner.borrow_mut();
        #[cfg(test)]
        let recomputes = inner.recompute_count;
        *inner = CleanerQueryCacheInner::default();
        #[cfg(test)]
        {
            inner.recompute_count = recomputes;
        }
    }

    #[cfg(test)]
    pub(crate) fn recompute_count(&self) -> u64 {
        self.inner.borrow().recompute_count
    }
}

fn cmp_ascii_case_insensitive(a: &str, b: &str) -> Ordering {
    a.bytes()
        .map(|c| c.to_ascii_lowercase())
        .cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

fn cmp_path_ascii_case_insensitive(a: &Path, b: &Path) -> Ordering {
    cmp_ascii_case_insensitive(&a.to_string_lossy(), &b.to_string_lossy())
}

fn scan_summary_sig(version: u64, summary: &ScanSummary) -> SliceSig {
    let mut h = DefaultHasher::new();
    summary.total_bytes.hash(&mut h);
    summary.duration_ms.hash(&mut h);
    if let Some(first) = summary.items.first() {
        first.id.hash(&mut h);
        first.size_bytes.hash(&mut h);
    }
    if let Some(last) = summary.items.last() {
        last.id.hash(&mut h);
        last.size_bytes.hash(&mut h);
    }
    SliceSig {
        version,
        ptr: summary.items.as_ptr() as usize,
        len: summary.items.len(),
        checksum: h.finish(),
    }
}

fn browser_domains_sig(version: u64, entries: &[DomainStorageEntry]) -> SliceSig {
    let mut h = DefaultHasher::new();
    if let Some(first) = entries.first() {
        first.domain.hash(&mut h);
        first.total_bytes.hash(&mut h);
        first.cookie_count.hash(&mut h);
        first.is_allowlisted.hash(&mut h);
    }
    if let Some(last) = entries.last() {
        last.domain.hash(&mut h);
        last.total_bytes.hash(&mut h);
        last.cookie_count.hash(&mut h);
        last.is_allowlisted.hash(&mut h);
    }
    SliceSig {
        version,
        ptr: entries.as_ptr() as usize,
        len: entries.len(),
        checksum: h.finish(),
    }
}

fn ai_models_slice_sig(version: u64, total_bytes: u64, items: &[AiModelEntry]) -> SliceSig {
    let mut h = DefaultHasher::new();
    total_bytes.hash(&mut h);
    if let Some(first) = items.first() {
        first.id.hash(&mut h);
        first.size_bytes.hash(&mut h);
    }
    if let Some(last) = items.last() {
        last.id.hash(&mut h);
        last.size_bytes.hash(&mut h);
    }
    SliceSig {
        version,
        ptr: items.as_ptr() as usize,
        len: items.len(),
        checksum: h.finish(),
    }
}

fn agent_storage_sig(version: u64, total_bytes: u64, items: &[AgentStorageEntry]) -> SliceSig {
    let mut h = DefaultHasher::new();
    total_bytes.hash(&mut h);
    if let Some(first) = items.first() {
        first.id.hash(&mut h);
        first.size_bytes.hash(&mut h);
        first.age_days.hash(&mut h);
    }
    if let Some(last) = items.last() {
        last.id.hash(&mut h);
        last.size_bytes.hash(&mut h);
        last.age_days.hash(&mut h);
    }
    SliceSig {
        version,
        ptr: items.as_ptr() as usize,
        len: items.len(),
        checksum: h.finish(),
    }
}

fn git_worktrees_sig(version: u64, total_bytes: u64, items: &[GitWorktreeInfo]) -> SliceSig {
    let mut h = DefaultHasher::new();
    total_bytes.hash(&mut h);
    if let Some(first) = items.first() {
        first.worktree_path.hash(&mut h);
        first.size_bytes.hash(&mut h);
    }
    if let Some(last) = items.last() {
        last.worktree_path.hash(&mut h);
        last.size_bytes.hash(&mut h);
    }
    SliceSig {
        version,
        ptr: items.as_ptr() as usize,
        len: items.len(),
        checksum: h.finish(),
    }
}

fn git_repos_sig(version: u64, items: &[GitRepoBloatInfo]) -> SliceSig {
    let mut h = DefaultHasher::new();
    if let Some(first) = items.first() {
        first.repo_root.hash(&mut h);
        first.git_dir_bytes.hash(&mut h);
        first.is_dirty.hash(&mut h);
    }
    if let Some(last) = items.last() {
        last.repo_root.hash(&mut h);
        last.git_dir_bytes.hash(&mut h);
        last.is_dirty.hash(&mut h);
    }
    SliceSig {
        version,
        ptr: items.as_ptr() as usize,
        len: items.len(),
        checksum: h.finish(),
    }
}

fn hash_str_slice(items: &[String]) -> u64 {
    let mut h = DefaultHasher::new();
    items.hash(&mut h);
    h.finish()
}

impl GuiState {
    /// Increments [`Self::cleaner_data_version`] and clears derived Cleaner/Dev query caches.
    pub fn bump_cleaner_data_version(&mut self) {
        self.cleaner_data_version = self.cleaner_data_version.wrapping_add(1);
        self.cleaner_query_cache.invalidate();
    }

    /// Returns the localized plain-English cleaner summary for `cleaner_id`, cached per
    /// `(cleaner_id, active_lang)` with a lazily resolved [`StandardPaths`] instance.
    pub fn cleaner_explainer_summary(&self, cleaner_id: &str, label: &str) -> String {
        const CAP: usize = 256;
        let effective_config = if self.settings_dirty {
            &self.settings_draft
        } else {
            &self.config
        };
        let lang = effective_config.lang;
        let mut cache = self.cleaner_explainer_cache.inner.borrow_mut();
        if let Some(hit) = cache.entries.get(&lang).and_then(|m| m.get(cleaner_id)) {
            return hit.clone();
        }
        #[cfg(test)]
        {
            cache.miss_count = cache.miss_count.saturating_add(1);
        }
        let paths = cache.paths.get_or_insert_with(|| {
            StandardPaths::resolve()
                .unwrap_or_else(|_| StandardPaths::for_home(PathBuf::from("/tmp")))
        });
        let exp = explain_entity(
            ExplainerKind::Cleaner,
            cleaner_id,
            Some(label),
            false,
            effective_config,
            paths,
        );
        let summary = exp.summary;
        if cache.total_entries >= CAP {
            cache.entries.clear();
            cache.total_entries = 0;
        }
        let lang_map = cache.entries.entry(lang).or_default();
        if lang_map
            .insert(cleaner_id.to_string(), summary.clone())
            .is_none()
        {
            cache.total_entries = cache.total_entries.saturating_add(1);
        }
        summary
    }

    /// Rebuilds cached cleaner & filtered cleaner item indices on [`GuiState`].
    pub fn rebuild_cleaner_cache(&mut self) {
        let base = self.compute_cleaner_item_indices();
        let user_count = self
            .scan_summary
            .as_ref()
            .map(|summary| {
                base.iter()
                    .filter(|&&idx| is_user_cache_clean_item(&summary.items[idx]))
                    .count()
            })
            .unwrap_or(0);
        let filtered = self.compute_filtered_cleaner_indices(&base);
        let max_bytes = self
            .scan_summary
            .as_ref()
            .map(|summary| {
                filtered
                    .iter()
                    .filter_map(|&idx| summary.items.get(idx).map(|it| it.size_bytes))
                    .max()
                    .unwrap_or(1)
                    .max(1)
            })
            .unwrap_or(1);
        let src_len = self.scan_summary.as_ref().map_or(0, |s| s.items.len());
        self.cached_cleaner_item_indices = base;
        self.cached_user_cache_count = user_count;
        self.cached_filtered_cleaner_indices = filtered;
        self.cached_cleaner_max_bytes = max_bytes;
        self.cached_cleaner_filter_key = (
            src_len,
            self.search_query.clone(),
            self.cleaner_subview,
            self.cleaner_category_filter,
            self.cleaner_risk_filter,
            self.cleaner_admin_only,
            self.cleaner_sort_by,
            self.cleaner_sort_desc,
        );
    }

    fn is_cleaner_cache_valid(&self) -> bool {
        let src_len = self.scan_summary.as_ref().map_or(0, |s| s.items.len());
        self.cached_cleaner_filter_key.0 == src_len
            && self.cached_cleaner_filter_key.1 == self.search_query
            && self.cached_cleaner_filter_key.2 == self.cleaner_subview
            && self.cached_cleaner_filter_key.3 == self.cleaner_category_filter
            && self.cached_cleaner_filter_key.4 == self.cleaner_risk_filter
            && self.cached_cleaner_filter_key.5 == self.cleaner_admin_only
            && self.cached_cleaner_filter_key.6 == self.cleaner_sort_by
            && self.cached_cleaner_filter_key.7 == self.cleaner_sort_desc
    }

    fn compute_cleaner_item_indices(&self) -> Vec<usize> {
        self.scan_summary
            .as_ref()
            .map(|summary| {
                summary
                    .items
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, item)| (!is_dev_category(item.category)).then_some(idx))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn compute_filtered_cleaner_indices(&self, base_indices: &[usize]) -> Vec<usize> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let query = self.search_query.trim().to_ascii_lowercase();
        let force_user_cache = self.cleaner_subview == CleanerSubView::UserCache;
        let mut indices: Vec<usize> = base_indices
            .iter()
            .copied()
            .filter(|&idx| {
                let item = &summary.items[idx];
                if self.cleaner_admin_only && item.requires_elevation.is_none() {
                    return false;
                }
                if !self.cleaner_risk_filter.matches(item.risk) {
                    return false;
                }
                if force_user_cache && !is_user_cache_clean_item(item) {
                    return false;
                }
                let cat_ok = match self.cleaner_category_filter {
                    CleanerCategoryFilter::All => true,
                    CleanerCategoryFilter::System => {
                        item.category == CleanerCategory::System && !is_user_cache_clean_item(item)
                    }
                    CleanerCategoryFilter::UserCache => is_user_cache_clean_item(item),
                    CleanerCategoryFilter::Browser => item.category == CleanerCategory::Browser,
                    CleanerCategoryFilter::App => {
                        matches!(
                            item.category,
                            CleanerCategory::App | CleanerCategory::Remnant
                        )
                    }
                    CleanerCategoryFilter::Privacy => item.category == CleanerCategory::Privacy,
                    CleanerCategoryFilter::Installers => is_installer_clean_item(item),
                    CleanerCategoryFilter::ExternalVolume => false,
                };
                if !cat_ok {
                    return false;
                }
                if !query.is_empty() {
                    let hay = format!("{} {} {}", item.label, item.path.display(), item.cleaner_id)
                        .to_ascii_lowercase();
                    if !hay.contains(&query) {
                        return false;
                    }
                }
                true
            })
            .collect();

        let desc = self.cleaner_sort_desc;
        indices.sort_by(|&ia, &ib| {
            let a = &summary.items[ia];
            let b = &summary.items[ib];
            let primary = match self.cleaner_sort_by {
                CleanerSortBy::Size => {
                    let o = a.size_bytes.cmp(&b.size_bytes);
                    if desc { o.reverse() } else { o }
                }
                CleanerSortBy::Name => {
                    let o = cmp_ascii_case_insensitive(&a.label, &b.label)
                        .then_with(|| cmp_path_ascii_case_insensitive(&a.path, &b.path));
                    if desc { o.reverse() } else { o }
                }
                CleanerSortBy::Risk => {
                    let o = risk_sort_rank(a.risk).cmp(&risk_sort_rank(b.risk));
                    if desc { o.reverse() } else { o }
                }
                CleanerSortBy::Category => {
                    let o = cmp_ascii_case_insensitive(
                        format_cleaner_category(a.category),
                        format_cleaner_category(b.category),
                    );
                    if desc { o.reverse() } else { o }
                }
            };
            let tie = match self.cleaner_sort_by {
                CleanerSortBy::Size => cmp_ascii_case_insensitive(&a.label, &b.label)
                    .then_with(|| a.path.cmp(&b.path))
                    .then_with(|| a.id.cmp(&b.id)),
                CleanerSortBy::Name => b
                    .size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| a.id.cmp(&b.id)),
                CleanerSortBy::Risk | CleanerSortBy::Category => b
                    .size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| cmp_ascii_case_insensitive(&a.label, &b.label))
                    .then_with(|| a.id.cmp(&b.id)),
            };
            primary.then(tie)
        });
        indices
    }

    /// Returns count of general cleaner items in `O(1)` when cache is warm.
    pub fn cleaner_items_len(&self) -> usize {
        if self.is_cleaner_cache_valid() {
            self.cached_cleaner_item_indices.len()
        } else {
            self.compute_cleaner_item_indices().len()
        }
    }

    /// Returns count of user-cache clean items in `O(1)` when cache is warm.
    pub fn cleaner_user_cache_count(&self) -> usize {
        if self.is_cleaner_cache_valid() {
            self.cached_user_cache_count
        } else {
            self.cleaner_items()
                .into_iter()
                .filter(|i| is_user_cache_clean_item(i))
                .count()
        }
    }

    /// Returns count of filtered cleaner items in `O(1)` when cache is warm.
    pub fn filtered_cleaner_items_len(&self) -> usize {
        if self.is_cleaner_cache_valid() {
            self.cached_filtered_cleaner_indices.len()
        } else {
            let base = self.compute_cleaner_item_indices();
            self.compute_filtered_cleaner_indices(&base).len()
        }
    }

    /// Returns filtered cleaner item at `idx` in `O(1)` when cache is warm.
    pub fn filtered_cleaner_item_at(&self, idx: usize) -> Option<&CleanItem> {
        let summary = self.scan_summary.as_ref()?;
        if self.is_cleaner_cache_valid() {
            self.cached_filtered_cleaner_indices
                .get(idx)
                .and_then(|&src| summary.items.get(src))
        } else {
            let base = self.compute_cleaner_item_indices();
            let indices = self.compute_filtered_cleaner_indices(&base);
            indices.get(idx).and_then(|&src| summary.items.get(src))
        }
    }

    /// Returns items belonging to general cleaner categories (System, Browser, App, Privacy, etc.).
    pub fn cleaner_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        if self.is_cleaner_cache_valid() {
            return self
                .cached_cleaner_item_indices
                .iter()
                .filter_map(|&idx| summary.items.get(idx))
                .collect();
        }
        self.compute_cleaner_item_indices()
            .into_iter()
            .filter_map(|idx| summary.items.get(idx))
            .collect()
    }

    /// Returns items belonging to general cleaner categories filtered by active Cleaner controls
    /// and sorted by [`Self::cleaner_sort_by`] and [`Self::cleaner_sort_desc`].
    pub fn filtered_cleaner_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        if self.is_cleaner_cache_valid() {
            return self
                .cached_filtered_cleaner_indices
                .iter()
                .filter_map(|&idx| summary.items.get(idx))
                .collect();
        }
        let base = self.compute_cleaner_item_indices();
        self.compute_filtered_cleaner_indices(&base)
            .into_iter()
            .filter_map(|idx| summary.items.get(idx))
            .collect()
    }

    fn cached_dev_cache_indices(&self, summary: &ScanSummary) -> Vec<usize> {
        let sig = scan_summary_sig(self.cleaner_data_version, summary);
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        if let Some((k, v)) = &cache.dev_base
            && *k == sig
        {
            return v.clone();
        }
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        let indices: Vec<usize> = summary
            .items
            .iter()
            .enumerate()
            .filter_map(|(idx, item)| {
                (is_dev_category(item.category) && !is_docker_clean_item(item)).then_some(idx)
            })
            .collect();
        cache.dev_base = Some((sig, indices.clone()));
        indices
    }

    fn cached_docker_base_indices(&self, summary: &ScanSummary) -> Vec<usize> {
        let sig = scan_summary_sig(self.cleaner_data_version, summary);
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        if let Some((k, v)) = &cache.docker_base
            && *k == sig
        {
            return v.clone();
        }
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        let indices: Vec<usize> = summary
            .items
            .iter()
            .enumerate()
            .filter_map(|(idx, item)| is_docker_clean_item(item).then_some(idx))
            .collect();
        cache.docker_base = Some((sig, indices.clone()));
        indices
    }

    /// Returns items belonging to developer caches and AI agent caches (excluding `dev.docker`,
    /// which lives in the dedicated `Docker & Containers` sub-tab).
    pub fn dev_cache_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        self.cached_dev_cache_indices(summary)
            .into_iter()
            .filter_map(|idx| summary.items.get(idx))
            .collect()
    }

    /// Returns all Docker / Podman container prune items discovered under `dev.docker`.
    pub fn docker_clean_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        self.cached_docker_base_indices(summary)
            .into_iter()
            .filter_map(|idx| summary.items.get(idx))
            .collect()
    }

    /// Distinct runtime labels (`OrbStack`, `Kiri`, `Docker Desktop`, `Colima`, `Rancher Desktop`, `Podman`)
    /// with item counts and deduplicated byte totals.
    pub fn docker_runtime_labels(&self) -> Vec<(String, usize, u64)> {
        let mut grouped: BTreeMap<String, Vec<&CleanItem>> = BTreeMap::new();
        for item in self.docker_clean_items() {
            grouped
                .entry(extract_docker_runtime_label(item))
                .or_default()
                .push(item);
        }
        grouped
            .into_iter()
            .map(|(rt, items)| (rt, items.len(), deduplicated_bytes(&items)))
            .collect()
    }

    /// Returns container cleanup items matching [`Self::docker_runtime_filter`] and [`Self::search_query`],
    /// ordered by tier (`Safe -> Moderate -> DangerVolumes`), descending size, then label.
    pub fn filtered_docker_clean_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let sig = scan_summary_sig(self.cleaner_data_version, summary);
        let key: DockerFilterKey = (
            sig,
            self.search_query.clone(),
            self.docker_runtime_filter.clone(),
        );
        {
            let cache = self.cleaner_query_cache.inner.borrow();
            if let Some((k, indices)) = &cache.docker_filtered
                && *k == key
            {
                return indices
                    .iter()
                    .filter_map(|&idx| summary.items.get(idx))
                    .collect();
            }
        }
        let base_indices = self.cached_docker_base_indices(summary);
        let query = self.search_query.trim().to_ascii_lowercase();
        let rt_filter = self.docker_runtime_filter.as_deref();
        let mut indices: Vec<usize> = base_indices
            .into_iter()
            .filter(|&idx| {
                let item = &summary.items[idx];
                if let Some(target_rt) = rt_filter
                    && !extract_docker_runtime_label(item).eq_ignore_ascii_case(target_rt)
                {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                let rt = extract_docker_runtime_label(item);
                let hay = format!("{} {} {} {}", item.label, item.path.display(), item.id, rt)
                    .to_ascii_lowercase();
                hay.contains(&query)
            })
            .collect();
        indices.sort_by(|&ia, &ib| {
            let a = &summary.items[ia];
            let b = &summary.items[ib];
            docker_risk_tier(a)
                .cmp(&docker_risk_tier(b))
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| a.label.cmp(&b.label))
                .then_with(|| a.id.cmp(&b.id))
        });
        let out: Vec<&CleanItem> = indices
            .iter()
            .filter_map(|&idx| summary.items.get(idx))
            .collect();
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        cache.docker_filtered = Some((key, indices));
        out
    }

    /// Splits filtered Docker/Container items into Tier 1 (Safe), Tier 2 (Moderate), and Tier 3 (DangerVolumes).
    pub fn docker_items_by_tier(&self) -> (Vec<&CleanItem>, Vec<&CleanItem>, Vec<&CleanItem>) {
        let mut tier1 = Vec::new();
        let mut tier2 = Vec::new();
        let mut tier3 = Vec::new();
        for item in self.filtered_docker_clean_items() {
            match docker_risk_tier(item) {
                DockerRiskTier::Safe => tier1.push(item),
                DockerRiskTier::Moderate => tier2.push(item),
                DockerRiskTier::DangerVolumes => tier3.push(item),
            }
        }
        (tier1, tier2, tier3)
    }

    /// Returns the container item currently focused for the Global Right Inspector on `Docker & Containers`.
    pub fn selected_docker_inspect_item(&self) -> Option<&CleanItem> {
        let items = self.filtered_docker_clean_items();
        if let Some(id) = self.selected_dev_item_id.as_deref()
            && let Some(found) = items.iter().copied().find(|i| i.id == id)
        {
            return Some(found);
        }
        items
            .iter()
            .copied()
            .find(|i| self.selected_clean_ids.contains(&i.id))
            .or_else(|| items.first().copied())
    }

    /// Returns filtered Developer Cleanup items matching the active ecosystem filter and search
    /// query, sorted by [`Self::dev_sort_by`] and [`Self::dev_sort_desc`].
    pub fn filtered_dev_cache_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let sig = scan_summary_sig(self.cleaner_data_version, summary);
        let lang = self.active_lang();
        let key: DevFilterKey = (
            sig,
            self.search_query.clone(),
            self.dev_ecosystem_filter,
            self.dev_sort_by,
            self.dev_sort_desc,
            lang,
        );
        {
            let cache = self.cleaner_query_cache.inner.borrow();
            if let Some((k, indices)) = &cache.dev_filtered
                && *k == key
            {
                return indices
                    .iter()
                    .filter_map(|&idx| summary.items.get(idx))
                    .collect();
            }
        }
        let base_indices = self.cached_dev_cache_indices(summary);
        let query = self.search_query.trim().to_ascii_lowercase();
        let eco_filter = self.dev_ecosystem_filter;
        let mut indices: Vec<usize> = base_indices
            .into_iter()
            .filter(|&idx| {
                let item = &summary.items[idx];
                if eco_filter != DevEcosystem::All && classify_dev_ecosystem(item) != eco_filter {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                let eco_label = tr(lang, dev_ecosystem_i18n_key(classify_dev_ecosystem(item)));
                let hay = format!(
                    "{} {} {} {}",
                    item.label,
                    item.path.display(),
                    item.cleaner_id,
                    eco_label
                )
                .to_ascii_lowercase();
                hay.contains(&query)
            })
            .collect();

        let desc = self.dev_sort_desc;
        indices.sort_by(|&ia, &ib| {
            let a = &summary.items[ia];
            let b = &summary.items[ib];
            let primary = match self.dev_sort_by {
                DevSortBy::Size => {
                    let o = a.size_bytes.cmp(&b.size_bytes);
                    if desc { o.reverse() } else { o }
                }
                DevSortBy::Name => {
                    let o = cmp_ascii_case_insensitive(&a.label, &b.label)
                        .then_with(|| cmp_path_ascii_case_insensitive(&a.path, &b.path));
                    if desc { o.reverse() } else { o }
                }
                DevSortBy::Risk => {
                    let o = risk_sort_rank(a.risk).cmp(&risk_sort_rank(b.risk));
                    if desc { o.reverse() } else { o }
                }
                DevSortBy::Ecosystem => {
                    let o = dev_ecosystem_slug(classify_dev_ecosystem(a))
                        .cmp(dev_ecosystem_slug(classify_dev_ecosystem(b)));
                    if desc { o.reverse() } else { o }
                }
            };
            let tie = match self.dev_sort_by {
                DevSortBy::Size => cmp_ascii_case_insensitive(&a.label, &b.label)
                    .then_with(|| a.path.cmp(&b.path))
                    .then_with(|| a.id.cmp(&b.id)),
                DevSortBy::Name => b
                    .size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| a.id.cmp(&b.id)),
                DevSortBy::Risk | DevSortBy::Ecosystem => b
                    .size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| cmp_ascii_case_insensitive(&a.label, &b.label))
                    .then_with(|| a.id.cmp(&b.id)),
            };
            primary.then(tie)
        });
        let out: Vec<&CleanItem> = indices
            .iter()
            .filter_map(|&idx| summary.items.get(idx))
            .collect();
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        cache.dev_filtered = Some((key, indices));
        out
    }

    /// Returns filtered Developer Cleanup items grouped according to [`Self::dev_group_by`].
    pub fn grouped_dev_cache_items(&self) -> Vec<DevCacheGroup<'_>> {
        let items = self.filtered_dev_cache_items();
        self.grouped_dev_cache_items_from(&items)
    }

    /// Groups a pre-filtered Developer Cleanup slice according to [`Self::dev_group_by`] without
    /// re-running filtering or sorting.
    pub fn grouped_dev_cache_items_from<'a>(
        &self,
        items: &[&'a CleanItem],
    ) -> Vec<DevCacheGroup<'a>> {
        if items.is_empty() {
            return Vec::new();
        }
        let lang = self.active_lang();

        match self.dev_group_by {
            DevGroupBy::Flat => vec![build_dev_cache_group(
                &self.selected_clean_ids,
                "flat".to_string(),
                tr(lang, "dev.group_by.flat").to_string(),
                None,
                items.to_vec(),
            )],
            DevGroupBy::Scope => {
                let global: Vec<&'a CleanItem> = items
                    .iter()
                    .copied()
                    .filter(|i| i.activity.is_none())
                    .collect();
                let projects: Vec<&'a CleanItem> = items
                    .iter()
                    .copied()
                    .filter(|i| i.activity.is_some())
                    .collect();
                let mut groups = Vec::with_capacity(2);
                if !global.is_empty() {
                    groups.push(build_dev_cache_group(
                        &self.selected_clean_ids,
                        "scope-global".to_string(),
                        tr(lang, "dev.global").to_string(),
                        None,
                        global,
                    ));
                }
                if !projects.is_empty() {
                    groups.push(build_dev_cache_group(
                        &self.selected_clean_ids,
                        "scope-projects".to_string(),
                        tr(lang, "dev.projects").to_string(),
                        None,
                        projects,
                    ));
                }
                groups
            }
            DevGroupBy::Ecosystem => {
                let mut buckets: BTreeMap<String, (DevEcosystem, Vec<&'a CleanItem>)> =
                    BTreeMap::new();
                for &item in items {
                    let eco = classify_dev_ecosystem(item);
                    buckets
                        .entry(dev_ecosystem_slug(eco).to_string())
                        .or_insert_with(|| (eco, Vec::new()))
                        .1
                        .push(item);
                }
                let mut groups: Vec<(DevEcosystem, DevCacheGroup<'a>)> = buckets
                    .into_values()
                    .map(|(eco, bucket)| {
                        let group = build_dev_cache_group(
                            &self.selected_clean_ids,
                            format!("eco-{}", dev_ecosystem_slug(eco)),
                            tr(lang, dev_ecosystem_i18n_key(eco)).to_string(),
                            Some(eco),
                            bucket,
                        );
                        (eco, group)
                    })
                    .collect();
                if self.dev_sort_by == DevSortBy::Ecosystem {
                    let desc = self.dev_sort_desc;
                    groups.sort_by(|(eco_a, ga), (eco_b, gb)| {
                        let o = dev_ecosystem_slug(*eco_a).cmp(dev_ecosystem_slug(*eco_b));
                        (if desc { o.reverse() } else { o })
                            .then_with(|| gb.total_bytes.cmp(&ga.total_bytes))
                    });
                } else {
                    groups.sort_by(|(eco_a, ga), (eco_b, gb)| {
                        gb.total_bytes.cmp(&ga.total_bytes).then_with(|| {
                            dev_ecosystem_slug(*eco_a).cmp(dev_ecosystem_slug(*eco_b))
                        })
                    });
                }
                groups.into_iter().map(|(_, g)| g).collect()
            }
            DevGroupBy::Project => {
                struct ProjectBucket<'a> {
                    label: String,
                    accent_eco: Option<DevEcosystem>,
                    is_global: bool,
                    items: Vec<&'a CleanItem>,
                }
                let mut buckets: BTreeMap<String, ProjectBucket<'a>> = BTreeMap::new();
                for &item in items {
                    let (key, label, is_global) = dev_item_project_group(item, lang);
                    let eco = classify_dev_ecosystem(item);
                    let entry = buckets.entry(key).or_insert_with(|| ProjectBucket {
                        label,
                        accent_eco: Some(eco),
                        is_global,
                        items: Vec::new(),
                    });
                    if entry.accent_eco != Some(eco) {
                        entry.accent_eco = None;
                    }
                    entry.items.push(item);
                }
                let mut groups: Vec<(bool, DevCacheGroup<'a>)> = buckets
                    .into_iter()
                    .map(|(key, b)| {
                        (
                            b.is_global,
                            build_dev_cache_group(
                                &self.selected_clean_ids,
                                key,
                                b.label,
                                b.accent_eco,
                                b.items,
                            ),
                        )
                    })
                    .collect();
                groups.sort_by(|(ga_global, ga), (gb_global, gb)| {
                    gb.total_bytes
                        .cmp(&ga.total_bytes)
                        .then_with(|| ga_global.cmp(gb_global))
                        .then_with(|| cmp_ascii_case_insensitive(&ga.label, &gb.label))
                });
                groups.into_iter().map(|(_, g)| g).collect()
            }
        }
    }

    /// Returns filtered Developer Cleanup items in the exact grouped visual order rendered by
    /// the Developer Cleanup view, skipping items inside collapsed groups so keyboard navigation
    /// aligns 1-to-1 with rendered rows.
    pub fn visual_dev_cache_items(&self) -> Vec<&CleanItem> {
        let groups = self.grouped_dev_cache_items();
        self.visual_dev_cache_items_from(&groups)
    }

    /// Flattens pre-computed [`DevCacheGroup`]s into visible visual row order, skipping collapsed
    /// groups without re-running filtering or grouping.
    pub fn visual_dev_cache_items_from<'a>(
        &self,
        groups: &[DevCacheGroup<'a>],
    ) -> Vec<&'a CleanItem> {
        let mut ordered = Vec::new();
        for group in groups {
            if self.dev_group_by != DevGroupBy::Flat
                && self.collapsed_dev_groups.contains(&group.group_key)
            {
                continue;
            }
            ordered.extend(group.items.iter().copied());
        }
        ordered
    }

    /// Toggles collapse state of a single Developer Cleanup group card.
    pub fn toggle_dev_group_collapsed(&mut self, group_key: &str) {
        if !self.collapsed_dev_groups.remove(group_key) {
            self.collapsed_dev_groups.insert(group_key.to_string());
        }
    }

    /// Expands or collapses all active Developer Cleanup groups.
    pub fn set_all_dev_groups_expanded(&mut self, expanded: bool) {
        if expanded {
            self.collapsed_dev_groups.clear();
        } else {
            self.collapsed_dev_groups = self
                .grouped_dev_cache_items()
                .into_iter()
                .map(|g| g.group_key)
                .collect();
        }
    }

    /// Returns `true` when every selectable item inside `group_key` is selected.
    pub fn are_all_dev_group_items_selected(&self, group: &DevCacheGroup<'_>) -> bool {
        are_all_selectable_selected(&group.items, &self.selected_clean_ids)
    }

    /// Toggles selection of all items belonging to `group_key`, respecting container conflicts.
    pub fn toggle_select_dev_group(&mut self, group_key: &str) {
        let Some(group) = self
            .grouped_dev_cache_items()
            .into_iter()
            .find(|g| g.group_key == group_key)
        else {
            return;
        };
        let ids: Vec<String> = group.items.iter().map(|i| i.id.clone()).collect();
        if self.are_all_dev_group_items_selected(&group) {
            let id_set: BTreeSet<String> = ids.into_iter().collect();
            self.deselect_ids(&id_set);
        } else {
            self.select_ids_respecting_conflicts(ids);
        }
    }

    /// Returns the developer cache item currently focused for the Global Right Inspector,
    /// falling back to the first checked or visible dev cache item.
    pub fn selected_dev_cache_item(&self) -> Option<&CleanItem> {
        let items = self.filtered_dev_cache_items();
        if let Some(id) = self.selected_dev_item_id.as_deref()
            && let Some(found) = items.iter().copied().find(|i| i.id == id)
        {
            return Some(found);
        }
        items
            .iter()
            .copied()
            .find(|i| self.selected_clean_ids.contains(&i.id))
            .or_else(|| items.first().copied())
    }

    /// Returns per-ecosystem item counts and byte totals for all Developer Cleanup items
    /// matching the current search query, sorted by descending byte total.
    pub fn dev_ecosystem_counts(&self) -> Vec<DevEcosystemStat> {
        let query = self.search_query.trim().to_ascii_lowercase();
        let lang = self.active_lang();
        let mut by_eco: BTreeMap<DevEcosystem, (usize, u64)> = BTreeMap::new();
        for item in self.dev_cache_items() {
            let eco = classify_dev_ecosystem(item);
            if !query.is_empty() {
                let eco_label = tr(lang, eco.i18n_key());
                let hay = format!(
                    "{} {} {} {}",
                    item.label,
                    item.path.display(),
                    item.cleaner_id,
                    eco_label
                )
                .to_ascii_lowercase();
                if !hay.contains(&query) {
                    continue;
                }
            }
            let entry = by_eco.entry(eco).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(item.size_bytes);
        }
        let mut stats: Vec<DevEcosystemStat> = by_eco
            .into_iter()
            .map(|(ecosystem, (count, total_bytes))| DevEcosystemStat {
                ecosystem,
                count,
                total_bytes,
            })
            .collect();
        stats.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.ecosystem.cmp(&b.ecosystem))
        });
        stats
    }

    /// Replaces `self.scan_summary` with `incoming`, pruning vanished IDs from
    /// [`Self::selected_clean_ids`] and seeding newly discovered `selected_by_default` items
    /// while respecting Docker/Podman Full-vs-Granular prune mutual exclusion.
    pub fn sync_scan_summary(&mut self, mut incoming: ScanSummary) {
        let prev_ids: BTreeSet<String> = self
            .scan_summary
            .as_ref()
            .map(|scan| scan.items.iter().map(|item| item.id.clone()).collect())
            .unwrap_or_default();
        let present_ids: BTreeSet<String> =
            incoming.items.iter().map(|item| item.id.clone()).collect();

        self.selected_clean_ids
            .retain(|id| present_ids.contains(id));

        for item in &incoming.items {
            if !prev_ids.contains(&item.id)
                && item.selected_by_default
                && !conflicting_prune_ids_for(&item.id)
                    .iter()
                    .any(|conflict| self.selected_clean_ids.contains(conflict))
            {
                self.selected_clean_ids.insert(item.id.clone());
            }
        }

        recompute_scan_bytes(&mut incoming, &self.selected_clean_ids);
        self.scan_summary = Some(incoming);
        self.bump_cleaner_data_version();
        self.rebuild_cleaner_cache();
    }

    /// Toggles selection of `item_id`, enforcing Docker/Podman Full-vs-Granular mutual exclusion.
    pub fn toggle_item_selection(&mut self, item_id: &str) {
        if !self.selected_clean_ids.remove(item_id) {
            for conflict in conflicting_prune_ids_for(item_id) {
                self.selected_clean_ids.remove(&conflict);
            }
            self.selected_clean_ids.insert(item_id.to_string());
        }
        if let Some(scan) = &mut self.scan_summary {
            recompute_scan_bytes(scan, &self.selected_clean_ids);
        }
    }

    fn select_ids_respecting_conflicts(&mut self, ids: Vec<String>) {
        for id in ids {
            if !conflicting_prune_ids_for(&id)
                .iter()
                .any(|c| self.selected_clean_ids.contains(c))
            {
                self.selected_clean_ids.insert(id);
            }
        }
        if let Some(scan) = &mut self.scan_summary {
            recompute_scan_bytes(scan, &self.selected_clean_ids);
        }
    }

    fn deselect_ids(&mut self, ids: &BTreeSet<String>) {
        self.selected_clean_ids.retain(|id| !ids.contains(id));
        if let Some(scan) = &mut self.scan_summary {
            recompute_scan_bytes(scan, &self.selected_clean_ids);
        }
    }

    /// Returns `true` when every selectable item currently visible in Cleaner is selected
    /// (accounting for container-runtime mutual exclusion). Returns `false` when empty.
    pub fn are_all_filtered_cleaner_items_selected(&self) -> bool {
        if self.cleaner_category_filter == CleanerCategoryFilter::ExternalVolume {
            return self.are_all_external_items_selected();
        }
        are_all_selectable_selected(&self.filtered_cleaner_items(), &self.selected_clean_ids)
    }

    /// Returns item counts and deduplicated byte totals for the Cleaner view.
    pub fn cleaner_selection_stats(&self) -> CleanSelectionStats {
        compute_selection_stats(
            &self.cleaner_items(),
            &self.filtered_cleaner_items(),
            &self.selected_clean_ids,
        )
    }

    /// Selects all safe, non-elevated items currently visible in Cleaner and returns the count
    /// of active safe selections.
    pub fn select_safe_cleaner_items_counted(&mut self) -> usize {
        let ids: Vec<String> = self
            .filtered_cleaner_items()
            .into_iter()
            .filter(|item| {
                item.risk == RiskLevel::Safe
                    && item.requires_elevation.is_none()
                    && item.active_pids.is_empty()
                    && !matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
            })
            .map(|item| item.id.clone())
            .collect();
        self.select_ids_respecting_conflicts(ids);
        self.filtered_cleaner_items()
            .into_iter()
            .filter(|item| {
                item.risk == RiskLevel::Safe
                    && item.requires_elevation.is_none()
                    && item.active_pids.is_empty()
                    && !matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
                    && self.selected_clean_ids.contains(&item.id)
            })
            .count()
    }

    /// Selects all safe, non-elevated items currently visible in Cleaner.
    pub fn select_safe_cleaner_items(&mut self) {
        let _ = self.select_safe_cleaner_items_counted();
    }

    /// Returns all safe, non-elevated Cleaner items (respecting container mutual exclusion).
    /// When `ignore_filters` is `false`, respects active Cleaner category/risk/search filters.
    pub fn eligible_safe_cleaner_items(&self, ignore_filters: bool) -> Vec<CleanItem> {
        let source = if ignore_filters {
            self.cleaner_items()
        } else {
            self.filtered_cleaner_items()
        };
        let mut items: Vec<CleanItem> = source
            .into_iter()
            .filter(|item| {
                item.risk == RiskLevel::Safe
                    && item.requires_elevation.is_none()
                    && item.active_pids.is_empty()
                    && !matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
            })
            .cloned()
            .collect();
        deduplicate_overlapping_prune_items(&mut items);
        items
    }

    /// Opens the Smart Care confirmation modal when safe fixes exist, or records immediate toast
    /// and status feedback if blocked by read-only mode, unscanned state, or an empty result set.
    pub fn open_smart_care_confirm_modal_or_feedback(&mut self) -> bool {
        let lang = self.active_lang();
        if self.backend_read_only {
            let msg = tr(lang, "gui.dash.smart_care_readonly").to_string();
            self.status_message = msg.clone();
            self.push_toast(
                GuiToastLevel::Warn,
                tr(lang, "dash.smart_care_label"),
                msg,
                None,
            );
            return false;
        }
        let Some(report) = &self.smart_care_report else {
            let msg = tr(lang, "gui.dash.smart_care_unscanned_hint").to_string();
            self.status_message = msg.clone();
            self.push_toast(
                GuiToastLevel::Info,
                tr(lang, "dash.smart_care_label"),
                msg,
                None,
            );
            return false;
        };
        if report.safe_clean_items.is_empty() {
            let msg = tr(lang, "gui.dash.smart_care_empty_msg").to_string();
            self.status_message = msg.clone();
            self.push_toast(
                GuiToastLevel::Info,
                tr(lang, "dash.smart_care_label"),
                msg,
                None,
            );
            return false;
        }
        let items = report.safe_clean_items.clone();
        let total_bytes = report.safe_reclaimable_bytes;
        let size_str = format_bytes_localized(lang, total_bytes);
        self.status_message = tr_plural_fmt(
            lang,
            "gui_p.clean_review_smart_care",
            items.len(),
            &[("bytes", &size_str)],
        );
        self.confirm_modal = Some(build_smart_care_confirm_modal(
            lang,
            items,
            total_bytes,
            false,
        ));
        true
    }

    /// Opens the Clean Safe Items confirmation modal when eligible safe Cleaner items exist, or
    /// records immediate toast and status feedback when blocked, unscanned, filtered out, or empty.
    pub fn open_clean_safe_confirm_modal_or_feedback(&mut self) -> bool {
        let lang = self.active_lang();
        if self.backend_read_only {
            let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
            self.status_message = msg.clone();
            self.push_toast(
                GuiToastLevel::Warn,
                tr(lang, "nav.section.cleaner"),
                msg,
                None,
            );
            return false;
        }
        if self.scan_summary.is_none() {
            let msg = tr(lang, "gui.cleaner.clean_safe_empty").to_string();
            self.status_message = msg.clone();
            self.push_toast(
                GuiToastLevel::Info,
                tr(lang, "nav.section.cleaner"),
                msg,
                None,
            );
            return false;
        }
        let ignore_filters = self.section != GuiSection::Cleaner;
        let items = self.eligible_safe_cleaner_items(ignore_filters);
        if items.is_empty() {
            let filtered_out =
                !ignore_filters && !self.eligible_safe_cleaner_items(true).is_empty();
            let (level, msg) = if filtered_out {
                (
                    GuiToastLevel::Warn,
                    tr(lang, "gui.cleaner.clean_safe_filtered_empty").to_string(),
                )
            } else {
                (
                    GuiToastLevel::Info,
                    tr(lang, "gui.cleaner.clean_safe_empty").to_string(),
                )
            };
            self.status_message = msg.clone();
            self.push_toast(level, tr(lang, "nav.section.cleaner"), msg, None);
            return false;
        }
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let mode = self.deletion_mode;
        let size_str = format_bytes_localized(lang, total_bytes);
        self.status_message = tr_plural_fmt(
            lang,
            "gui_p.clean_review_safe_before",
            items.len(),
            &[("bytes", &size_str)],
        );
        self.confirm_modal = Some(build_clean_items_confirm_modal(
            lang,
            items.clone(),
            mode,
            GuiConfirmAction::CleanItems {
                section: GuiSection::Cleaner,
                items,
                mode,
            },
            self.profile.privilege,
        ));
        true
    }

    /// Selects all items currently visible in Cleaner (respecting container mutual exclusion).
    pub fn select_all_cleaner_items(&mut self) {
        if self.cleaner_category_filter == CleanerCategoryFilter::ExternalVolume {
            self.select_all_external_items();
            return;
        }
        let ids: Vec<String> = self
            .filtered_cleaner_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.select_ids_respecting_conflicts(ids);
    }

    /// Deselects all items currently visible in Cleaner without disturbing hidden filter selections.
    pub fn deselect_filtered_cleaner_items(&mut self) {
        if self.cleaner_category_filter == CleanerCategoryFilter::ExternalVolume {
            self.clear_external_selection();
            return;
        }
        let visible_ids: BTreeSet<String> = self
            .filtered_cleaner_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.deselect_ids(&visible_ids);
    }

    /// Toggles between selecting all visible Cleaner items and deselecting them.
    pub fn toggle_select_all_cleaner_items(&mut self) {
        if self.are_all_filtered_cleaner_items_selected() {
            self.deselect_filtered_cleaner_items();
        } else {
            self.select_all_cleaner_items();
        }
    }

    /// Clears all selected items across Cleaner (including items hidden by active filters).
    pub fn clear_cleaner_selection(&mut self) {
        let cleaner_ids: BTreeSet<String> = self
            .cleaner_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.deselect_ids(&cleaner_ids);
    }

    /// Returns `true` when every selectable item currently visible in Dev Caches is selected
    /// (accounting for container-runtime mutual exclusion). Returns `false` when empty.
    pub fn are_all_filtered_dev_cache_items_selected(&self) -> bool {
        self.are_all_dev_cache_items_selected(&self.filtered_dev_cache_items())
    }

    /// Returns `true` when every selectable item in a pre-filtered Dev Caches slice is selected.
    pub fn are_all_dev_cache_items_selected(&self, filtered: &[&CleanItem]) -> bool {
        are_all_selectable_selected(filtered, &self.selected_clean_ids)
    }

    /// Returns item counts and deduplicated byte totals for the Dev Caches tab.
    pub fn dev_cache_selection_stats(&self) -> CleanSelectionStats {
        let filtered = self.filtered_dev_cache_items();
        self.dev_cache_selection_stats_from(&filtered)
    }

    /// Returns item counts and deduplicated byte totals reusing a pre-filtered Dev Caches slice.
    pub fn dev_cache_selection_stats_from(&self, filtered: &[&CleanItem]) -> CleanSelectionStats {
        compute_selection_stats(&self.dev_cache_items(), filtered, &self.selected_clean_ids)
    }

    /// Selects safe and stale non-elevated items currently visible in Dev Caches.
    pub fn select_safe_stale_dev_items(&mut self) {
        let ids: Vec<String> = self
            .filtered_dev_cache_items()
            .into_iter()
            .filter(|item| {
                item.risk == RiskLevel::Safe
                    && item.requires_elevation.is_none()
                    && item.active_pids.is_empty()
                    && !matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
            })
            .map(|item| item.id.clone())
            .collect();
        self.select_ids_respecting_conflicts(ids);
    }

    /// Selects all items currently visible in Dev Caches (respecting container mutual exclusion).
    pub fn select_all_dev_cache_items(&mut self) {
        let ids: Vec<String> = self
            .filtered_dev_cache_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.select_ids_respecting_conflicts(ids);
    }

    /// Deselects all items currently visible in Dev Caches.
    pub fn deselect_filtered_dev_cache_items(&mut self) {
        let visible_ids: BTreeSet<String> = self
            .filtered_dev_cache_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.deselect_ids(&visible_ids);
    }

    /// Toggles between selecting all visible Dev Caches items and deselecting them.
    pub fn toggle_select_all_dev_cache_items(&mut self) {
        if self.are_all_filtered_dev_cache_items_selected() {
            self.deselect_filtered_dev_cache_items();
        } else {
            self.select_all_dev_cache_items();
        }
    }

    /// Clears all selected items across Dev Caches (excluding Docker).
    pub fn clear_dev_cache_selection(&mut self) {
        let dev_ids: BTreeSet<String> = self
            .dev_cache_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.deselect_ids(&dev_ids);
    }

    /// Returns item counts and deduplicated byte totals for the Docker & Containers sub-tab.
    pub fn docker_selection_stats(&self) -> CleanSelectionStats {
        compute_selection_stats(
            &self.docker_clean_items(),
            &self.filtered_docker_clean_items(),
            &self.selected_clean_ids,
        )
    }

    /// Returns `true` when every Tier 1 + Tier 2 item visible in Docker & Containers is selected
    /// (never requires Tier 3 Volumes, which are opt-in only).
    pub fn are_all_safe_mod_docker_items_selected(&self) -> bool {
        let safe_mod: Vec<&CleanItem> = self
            .filtered_docker_clean_items()
            .into_iter()
            .filter(|item| !clean_item_is_volume_prune(item))
            .collect();
        are_all_selectable_selected(&safe_mod, &self.selected_clean_ids)
    }

    /// Selects ONLY Tier 1 (Safe) items in Docker & Containers, never Tier 2 or Tier 3 Volumes.
    pub fn select_safe_docker_items(&mut self) {
        let safe_ids: Vec<String> = self
            .filtered_docker_clean_items()
            .into_iter()
            .filter(|item| docker_risk_tier(item) == DockerRiskTier::Safe)
            .map(|item| item.id.clone())
            .collect();
        self.select_ids_respecting_conflicts(safe_ids);
    }

    /// Selects Tier 1 (Safe) + Tier 2 (Moderate) items in Docker & Containers; NEVER selects Tier 3 Volumes.
    pub fn select_all_docker_items(&mut self) {
        let ids: Vec<String> = self
            .filtered_docker_clean_items()
            .into_iter()
            .filter(|item| docker_risk_tier(item) != DockerRiskTier::DangerVolumes)
            .map(|item| item.id.clone())
            .collect();
        self.select_ids_respecting_conflicts(ids);
    }

    /// Toggles Tier 1 + Tier 2 selection in Docker & Containers (never touches Tier 3 Volumes when selecting all).
    pub fn toggle_select_all_docker_items(&mut self) {
        if self.are_all_safe_mod_docker_items_selected() {
            let safe_mod_ids: BTreeSet<String> = self
                .filtered_docker_clean_items()
                .into_iter()
                .filter(|item| docker_risk_tier(item) != DockerRiskTier::DangerVolumes)
                .map(|item| item.id.clone())
                .collect();
            self.deselect_ids(&safe_mod_ids);
        } else {
            self.select_all_docker_items();
        }
    }

    /// Clears all selected items in Docker & Containers (Tier 1, 2, and 3).
    pub fn clear_docker_selection(&mut self) {
        let ids: BTreeSet<String> = self
            .docker_clean_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.deselect_ids(&ids);
    }

    /// Toggles selection of an external volume clean item ID.
    pub fn toggle_external_item_selection(&mut self, item_id: &str) {
        if !self.selected_external_ids.remove(item_id) {
            self.selected_external_ids.insert(item_id.to_string());
        }
    }

    /// Returns external volume items sorted by [`Self::external_sort_by`] and
    /// [`Self::external_sort_desc`].
    pub fn sorted_external_items(&self) -> Vec<&CleanItem> {
        let query = self.search_query.trim().to_ascii_lowercase();
        let mut items: Vec<&CleanItem> = self
            .external_items
            .iter()
            .filter(|item| {
                if query.is_empty() {
                    return true;
                }
                let hay = format!("{} {}", item.label, item.path.display()).to_ascii_lowercase();
                hay.contains(&query)
            })
            .collect();
        let desc = self.external_sort_desc;
        items.sort_by(|a, b| {
            let primary = match self.external_sort_by {
                ExternalSortBy::Size => {
                    let o = a.size_bytes.cmp(&b.size_bytes);
                    if desc { o.reverse() } else { o }
                }
                ExternalSortBy::Name => {
                    let o = a
                        .label
                        .to_ascii_lowercase()
                        .cmp(&b.label.to_ascii_lowercase())
                        .then_with(|| {
                            a.path
                                .to_string_lossy()
                                .to_ascii_lowercase()
                                .cmp(&b.path.to_string_lossy().to_ascii_lowercase())
                        });
                    if desc { o.reverse() } else { o }
                }
                ExternalSortBy::Files => {
                    let o = a.file_count.cmp(&b.file_count);
                    if desc { o.reverse() } else { o }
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

    /// Returns `true` when all discovered external volume items are selected.
    pub fn are_all_external_items_selected(&self) -> bool {
        !self.external_items.is_empty()
            && self
                .external_items
                .iter()
                .all(|item| self.selected_external_ids.contains(&item.id))
    }

    /// Selects all discovered external volume items.
    pub fn select_all_external_items(&mut self) {
        for item in &self.external_items {
            self.selected_external_ids.insert(item.id.clone());
        }
    }

    /// Clears all selected external volume items.
    pub fn clear_external_selection(&mut self) {
        self.selected_external_ids.clear();
    }

    /// Toggles between selecting all and clearing external volume items.
    pub fn toggle_select_all_external_items(&mut self) {
        if self.are_all_external_items_selected() {
            self.clear_external_selection();
        } else {
            self.select_all_external_items();
        }
    }

    /// Returns `(selected_count, total_count, selected_bytes, total_bytes)` for External Volume.
    pub fn external_selection_stats(&self) -> (usize, usize, u64, u64) {
        let total_count = self.external_items.len();
        let mut selected_count = 0usize;
        let mut selected_bytes = 0u64;
        let mut total_bytes = 0u64;
        for item in &self.external_items {
            total_bytes = total_bytes.saturating_add(item.size_bytes);
            if self.selected_external_ids.contains(&item.id) {
                selected_count += 1;
                selected_bytes = selected_bytes.saturating_add(item.size_bytes);
            }
        }
        (selected_count, total_count, selected_bytes, total_bytes)
    }

    /// Returns selected external volume [`CleanItem`]s.
    pub fn selected_external_clean_items(&self) -> Vec<CleanItem> {
        self.external_items
            .iter()
            .filter(|item| self.selected_external_ids.contains(&item.id))
            .cloned()
            .collect()
    }

    /// Returns `true` if `item_id` is currently selected for cleaning.
    pub fn is_item_selected(&self, item_id: &str) -> bool {
        self.selected_clean_ids.contains(item_id)
    }

    /// Returns selected [`CleanItem`]s belonging to `section`, deduplicating overlapping
    /// container-runtime prune items.
    pub fn selected_items_for_section(&self, section: GuiSection) -> Vec<CleanItem> {
        let mut items: Vec<CleanItem> = match section {
            GuiSection::Cleaner => self
                .cleaner_items()
                .into_iter()
                .filter(|item| self.is_item_selected(&item.id))
                .cloned()
                .collect(),
            GuiSection::DevCaches => {
                let items_src = if self.dev_caches_subview == DevCachesSubView::Docker {
                    self.docker_clean_items()
                } else {
                    self.dev_cache_items()
                };
                items_src
                    .into_iter()
                    .filter(|item| self.is_item_selected(&item.id))
                    .cloned()
                    .collect()
            }
            GuiSection::Disk => self.selected_large_file_clean_items(),
            GuiSection::Dashboard
            | GuiSection::Schedules
            | GuiSection::Monitor
            | GuiSection::Agents
            | GuiSection::JunkRadar
            | GuiSection::AppsStartup
            | GuiSection::Optimize
            | GuiSection::Settings
            | GuiSection::Update
            | GuiSection::About
            | GuiSection::Logs
            | GuiSection::Recovery => Vec::new(),
        };
        deduplicate_overlapping_prune_items(&mut items);
        items
    }

    /// Initiates cleaning for `section`, opening [`Self::elevation_prompt`] when non-dry-run
    /// unprivileged execution encounters items requiring elevation.
    pub fn begin_clean_section(
        &mut self,
        section: GuiSection,
        mode: DeletionMode,
    ) -> GuiCleanAction {
        let items = self.selected_items_for_section(section);
        self.resolve_clean_action(items, mode)
    }

    pub(crate) fn resolve_clean_action(
        &mut self,
        items: Vec<CleanItem>,
        mode: DeletionMode,
    ) -> GuiCleanAction {
        if items.is_empty() {
            return GuiCleanAction::NothingSelected;
        }
        let elevated_items: Vec<(CleanItem, ElevationPlan)> = items
            .iter()
            .filter_map(|item| {
                item.requires_elevation
                    .as_ref()
                    .map(|plan| (item.clone(), plan.clone()))
            })
            .collect();
        if mode != DeletionMode::DryRun
            && self.profile.privilege == broomie_core::platform::PrivilegeLevel::User
            && !elevated_items.is_empty()
        {
            self.elevation_prompt = Some(GuiElevationPrompt {
                target: ElevationTarget::CleanBatch {
                    items: items.clone(),
                    elevated_items: elevated_items.clone(),
                    mode,
                    allow_permanent_for_elevated: false,
                },
                items,
                elevated_items,
                optimization: None,
                mode: Some(mode),
                password_supported: self.profile.supports_password_elevation(),
                error: None,
                attempts: 0,
                submitting: false,
            });
            GuiCleanAction::NeedsElevation
        } else {
            GuiCleanAction::Ready(items)
        }
    }

    /// Opens [`Self::elevation_prompt`] for a single `item_id` if present and requiring elevation.
    pub fn request_elevate_item(&mut self, item_id: &str, mode: DeletionMode) -> bool {
        let Some(item) = self
            .scan_summary
            .as_ref()
            .and_then(|summary| summary.items.iter().find(|i| i.id == item_id))
            .cloned()
        else {
            return false;
        };
        let Some(plan) = item.requires_elevation.clone() else {
            return false;
        };
        let items = vec![item.clone()];
        let elevated_items = vec![(item, plan)];
        self.elevation_prompt = Some(GuiElevationPrompt {
            target: ElevationTarget::CleanBatch {
                items: items.clone(),
                elevated_items: elevated_items.clone(),
                mode,
                allow_permanent_for_elevated: false,
            },
            items,
            elevated_items,
            optimization: None,
            mode: Some(mode),
            password_supported: self.profile.supports_password_elevation(),
            error: None,
            attempts: 0,
            submitting: false,
        });
        true
    }

    /// Returns the last [`CleanItemOutcome`] recorded for `item_id` (for remaining/dry-run items).
    pub fn cleaner_item_outcome(&self, item_id: &str) -> Option<&CleanItemOutcome> {
        self.cleaner_item_outcomes.get(item_id)
    }

    /// Returns the last [`CleanItemOutcome`] recorded for `item_id` across Dev & AI Cache
    /// sub-views (surviving automatic post-clean background rescans until dismissed).
    pub fn dev_item_outcome(&self, item_id: &str) -> Option<&CleanItemOutcome> {
        self.dev_item_outcomes
            .get(item_id)
            .or_else(|| self.cleaner_item_outcomes.get(item_id))
    }

    /// Captures item metadata before a clean batch starts so the Post-Clean Result Report can
    /// render descriptive labels, exact CLI commands, and pre-clean sizes even after pruning.
    pub fn record_pending_dev_clean_batch(
        &mut self,
        section: GuiSection,
        subview_override: Option<DevCachesSubView>,
        items: &[CleanItem],
    ) {
        self.pending_dev_clean_meta.clear();
        for item in items {
            self.pending_dev_clean_meta
                .insert(item.id.clone(), DevCleanItemMeta::from_clean_item(item));
        }
        let is_dev_batch =
            section == GuiSection::DevCaches || items.iter().any(is_dev_related_item);
        if is_dev_batch {
            self.pending_dev_clean_subview =
                Some(subview_override.unwrap_or(self.dev_caches_subview));
        } else {
            self.pending_dev_clean_subview = None;
        }
    }

    /// Clears the Dev & AI Cache Clean Result Report and its preserved row outcome badges.
    pub fn clear_dev_clean_report(&mut self) {
        self.dev_clean_report = None;
        self.dev_clean_report_meta.clear();
        self.dev_clean_report_visible = false;
        self.dev_clean_report_expanded = false;
        self.dev_clean_report_subview = None;
        self.dev_item_outcomes.clear();
    }

    fn resolve_dev_clean_meta_for_outcome(&self, outcome: &CleanItemOutcome) -> DevCleanItemMeta {
        if let Some(meta) = self.pending_dev_clean_meta.get(&outcome.item_id) {
            return meta.clone();
        }
        if let Some(item) = self
            .scan_summary
            .as_ref()
            .and_then(|s| s.items.iter().find(|i| i.id == outcome.item_id))
        {
            return DevCleanItemMeta::from_clean_item(item);
        }
        if let Some(entry) = self
            .agent_storage
            .as_ref()
            .and_then(|r| r.entries.iter().find(|e| e.id == outcome.item_id))
        {
            return DevCleanItemMeta {
                label: entry.agent_name.clone(),
                cleaner_id: "ai.agent_storage".to_string(),
                command_display: None,
                is_sqlite_vacuum: entry.can_vacuum,
                pre_clean_bytes: entry.size_bytes,
            };
        }
        if let Some(wt) = self.git_hygiene.as_ref().and_then(|r| {
            r.worktrees
                .iter()
                .find(|w| w.clean_item_id() == outcome.item_id)
        }) && let Some(item) =
            broomie_core::cleaners::git_worktree_to_clean_item(wt, wt.is_dirty)
        {
            return DevCleanItemMeta::from_clean_item(&item);
        }
        if let Some(blob) = self.ai_models.as_ref().and_then(|inv| {
            inv.orphan_blobs.iter().find(|b| {
                make_item_id("dev.ai_models", &b.path.to_string_lossy()) == outcome.item_id
                    || b.path == outcome.path
            })
        }) {
            return DevCleanItemMeta {
                label: format!("Orphaned AI Blob: {}", blob.path.display()),
                cleaner_id: "dev.ai_models".to_string(),
                command_display: None,
                is_sqlite_vacuum: false,
                pre_clean_bytes: blob.size_bytes,
            };
        }
        let fallback_label = outcome
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| outcome.path.display().to_string());
        DevCleanItemMeta {
            label: fallback_label,
            cleaner_id: String::new(),
            command_display: None,
            is_sqlite_vacuum: false,
            pre_clean_bytes: outcome.size_bytes,
        }
    }

    pub(crate) fn apply_clean_completed_event(&mut self, summary: CleanSummary) {
        self.elevation_prompt = None;
        self.cleaner_item_outcomes.clear();

        let mut meta_snapshot: BTreeMap<String, DevCleanItemMeta> = BTreeMap::new();
        for outcome in &summary.outcomes {
            meta_snapshot.insert(
                outcome.item_id.clone(),
                self.resolve_dev_clean_meta_for_outcome(outcome),
            );
        }
        let is_dev_batch = self.pending_dev_clean_subview.is_some()
            || self.section == GuiSection::DevCaches
            || summary.outcomes.iter().any(|o| {
                let is_dev_prefix = o.item_id.starts_with("dev.")
                    || o.item_id.starts_with("ai.")
                    || o.item_id.starts_with("agent.");
                let known_dev_store = self
                    .agent_storage
                    .as_ref()
                    .is_some_and(|r| r.entries.iter().any(|e| e.id == o.item_id))
                    || self.git_hygiene.as_ref().is_some_and(|r| {
                        r.worktrees.iter().any(|w| w.clean_item_id() == o.item_id)
                    })
                    || meta_snapshot.get(&o.item_id).is_some_and(|m| {
                        m.cleaner_id.starts_with("dev.")
                            || m.cleaner_id.starts_with("ai.")
                            || self.scan_summary.as_ref().is_some_and(|s| {
                                s.items
                                    .iter()
                                    .any(|i| i.id == o.item_id && is_dev_category(i.category))
                            })
                    });
                is_dev_prefix || known_dev_store
            });

        if summary.mode != DeletionMode::DryRun {
            if summary.succeeded_count > 0 {
                self.disk_rescan_needed = true;
                self.large_files_scanned_root = None;
                self.large_files_scanned_min_age = None;
            }
            self.prune_cleaned_outcomes(&summary);
        }
        for outcome in &summary.outcomes {
            if summary.mode == DeletionMode::DryRun || !is_cleaned_item_outcome(outcome) {
                self.cleaner_item_outcomes
                    .insert(outcome.item_id.clone(), outcome.clone());
            }
        }
        if is_dev_batch {
            let inferred_subview = self.pending_dev_clean_subview.take().unwrap_or_else(|| {
                infer_dev_subview_from_outcomes(&summary, &meta_snapshot, self.dev_caches_subview)
            });
            self.dev_item_outcomes.clear();
            for outcome in &summary.outcomes {
                let is_vacuum = meta_snapshot
                    .get(&outcome.item_id)
                    .is_some_and(|m| m.is_sqlite_vacuum);
                if summary.mode == DeletionMode::DryRun
                    || !is_cleaned_item_outcome(outcome)
                    || is_vacuum
                {
                    self.dev_item_outcomes
                        .insert(outcome.item_id.clone(), outcome.clone());
                }
            }
            self.dev_clean_report = Some(summary.clone());
            self.dev_clean_report_meta = meta_snapshot;
            self.dev_clean_report_visible = true;
            self.dev_clean_report_expanded = true;
            self.dev_clean_report_subview = Some(inferred_subview);
            self.dev_clean_rescan_needed = if summary.mode != DeletionMode::DryRun {
                Some(inferred_subview)
            } else {
                None
            };
        } else {
            self.pending_dev_clean_subview = None;
        }
        let is_apps_batch = self.section == GuiSection::AppsStartup
            || summary.outcomes.iter().any(|o| {
                (o.item_id.starts_with("app.")
                    && !o.item_id.starts_with("app.official_uninstaller:"))
                    || o.item_id.starts_with("remnant:")
                    || o.item_id.starts_with("orphan:")
            });
        if summary.mode != DeletionMode::DryRun && summary.succeeded_count > 0 {
            self.recovery.loaded_once = false;
        }
        let (trashed_count, trashed_bytes) = summary.trashed_totals();
        if summary.mode == DeletionMode::Trash && trashed_bytes > 0 {
            self.post_clean_trash_pending_bytes = self
                .post_clean_trash_pending_bytes
                .saturating_add(trashed_bytes);
            self.recovery_trash_reload_needed = true;
        }
        if summary.mode != DeletionMode::DryRun && is_apps_batch && summary.succeeded_count > 0 {
            self.apps_reload_needed = true;
        }
        self.pending_dev_clean_meta.clear();
        self.clean_banner_visible = true;
        if summary.mode != DeletionMode::DryRun {
            self.post_clean_impact_dismissed = false;
        }
        if !is_dev_batch && matches!(summary.mode, DeletionMode::Permanent | DeletionMode::Shred) {
            self.deletion_mode = DeletionMode::Trash;
        } else if is_dev_batch
            && matches!(summary.mode, DeletionMode::Permanent | DeletionMode::Shred)
            && self.dev_clean_report_subview == Some(DevCachesSubView::GitHygiene)
        {
            self.git_worktree_deletion_mode = DeletionMode::Trash;
        }
        let lang = self.active_lang();
        if summary.failed_count > 0 {
            let failure_msg =
                tr_plural_fmt(lang, "gui_p.clean_failures", summary.failed_count, &[]);
            self.record_clean_failures("broomie_gui::clean", &failure_msg, &summary);
            self.push_toast(
                GuiToastLevel::Error,
                tr(lang, "nav.section.cleaner"),
                tr_plural_fmt(
                    lang,
                    "gui_p.clean_failed_summary",
                    summary.failed_count,
                    &[("succeeded", &format_number(lang, summary.succeeded_count))],
                ),
                None,
            );
        } else {
            if summary.skipped_count > 0 {
                self.record_clean_failures(
                    "broomie_gui::clean",
                    tr(lang, "gui_m.clean.some_skipped"),
                    &summary,
                );
            }
            let undo_session = if summary.mode == DeletionMode::Trash
                && trashed_count > 0
                && !summary.session_id.is_empty()
            {
                Some(summary.session_id.clone())
            } else {
                None
            };
            let freed_str = format_bytes_localized(lang, summary.freed_bytes);
            if summary.skipped_count > 0 {
                let body = tr_plural_fmt(
                    lang,
                    "gui_p.cleaned_freed_skipped",
                    summary.succeeded_count,
                    &[
                        ("bytes", &freed_str),
                        ("skipped", &format_number(lang, summary.skipped_count)),
                    ],
                );
                self.push_toast_with_undo(
                    GuiToastLevel::Warn,
                    tr(lang, "nav.section.cleaner"),
                    body,
                    None,
                    undo_session,
                );
            } else {
                let body = tr_plural_fmt(
                    lang,
                    "gui_p.cleaned_freed",
                    summary.succeeded_count,
                    &[("bytes", &freed_str)],
                );
                self.push_toast_with_undo(
                    GuiToastLevel::Success,
                    tr(lang, "nav.section.cleaner"),
                    body,
                    None,
                    undo_session,
                );
            }
        }
        self.status_message = tr_fmt(
            lang,
            "gui_m.clean.complete_status",
            &[
                ("mode", format_deletion_mode_localized(lang, summary.mode)),
                ("bytes", &format_bytes_localized(lang, summary.freed_bytes)),
                ("succeeded", &format_number(lang, summary.succeeded_count)),
                ("skipped", &format_number(lang, summary.skipped_count)),
                ("failed", &format_number(lang, summary.failed_count)),
            ],
        );
        self.clean_summary = Some(summary);
        self.busy = false;
    }

    pub(crate) fn prune_cleaned_outcomes(&mut self, summary: &CleanSummary) {
        let pruned_ids: BTreeSet<String> = summary
            .outcomes
            .iter()
            .filter(|outcome| {
                outcome.error.is_none()
                    && matches!(
                        outcome.outcome.as_str(),
                        "Deleted" | "Trashed" | "Dehydrated"
                    )
            })
            .map(|outcome| outcome.item_id.clone())
            .collect();
        if !pruned_ids.is_empty() {
            self.selected_clean_ids
                .retain(|id| !pruned_ids.contains(id));
            self.selected_external_ids
                .retain(|id| !pruned_ids.contains(id));
            self.selected_agent_storage_ids
                .retain(|id| !pruned_ids.contains(id));
            self.selected_worktree_ids
                .retain(|id| !pruned_ids.contains(id));
            self.external_items
                .retain(|item| !pruned_ids.contains(&item.id));
            if let Some(scan) = &mut self.scan_summary {
                scan.items.retain(|item| !pruned_ids.contains(&item.id));
                recompute_scan_bytes(scan, &self.selected_clean_ids);
            }
            self.bump_cleaner_data_version();
            self.rebuild_cleaner_cache();
            if let Some(report) = &mut self.agent_storage {
                let freed_by_id: BTreeMap<&str, u64> = summary
                    .outcomes
                    .iter()
                    .filter(|o| pruned_ids.contains(&o.item_id))
                    .map(|o| (o.item_id.as_str(), o.size_bytes))
                    .collect();
                report.entries.retain_mut(|entry| {
                    let Some(&freed) = freed_by_id.get(entry.id.as_str()) else {
                        return true;
                    };
                    if entry.can_vacuum {
                        entry.size_bytes = entry.size_bytes.saturating_sub(freed);
                        entry.size_bytes > 0
                    } else {
                        false
                    }
                });
                report.total_bytes = report
                    .entries
                    .iter()
                    .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
            }
            if let Some(report) = &mut self.smart_care_report {
                report
                    .safe_clean_items
                    .retain(|item| !pruned_ids.contains(&item.id));
                let mut dedup_safe = report.safe_clean_items.clone();
                deduplicate_overlapping_prune_items(&mut dedup_safe);
                report.safe_reclaimable_bytes = dedup_safe
                    .iter()
                    .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
            }
        }

        let uninstalled_app_ids: BTreeSet<String> = summary
            .outcomes
            .iter()
            .filter(|outcome| {
                outcome.error.is_none()
                    && matches!(
                        outcome.outcome.as_str(),
                        "Deleted" | "Trashed" | "Dehydrated" | "CommandRan"
                    )
            })
            .filter_map(|outcome| {
                if outcome.item_id.starts_with("app.")
                    && !outcome.item_id.starts_with("app.official_uninstaller:")
                {
                    outcome
                        .item_id
                        .split_once(':')
                        .map(|(_, app_id)| app_id.to_string())
                } else {
                    None
                }
            })
            .collect();
        if !uninstalled_app_ids.is_empty() {
            self.installed_apps
                .retain(|app| !uninstalled_app_ids.contains(&app.identifier));
            if self
                .selected_app_id
                .as_ref()
                .is_some_and(|id| uninstalled_app_ids.contains(id))
            {
                self.selected_app_id = self
                    .installed_apps
                    .first()
                    .map(|app| app.identifier.clone());
            }
        }

        let pruned_paths: BTreeSet<PathBuf> = summary
            .outcomes
            .iter()
            .filter(|outcome| {
                outcome.error.is_none()
                    && matches!(
                        outcome.outcome.as_str(),
                        "Deleted" | "Trashed" | "Dehydrated"
                    )
            })
            .map(|outcome| outcome.path.clone())
            .collect();
        if !pruned_paths.is_empty() {
            self.large_files
                .retain(|entry| !pruned_paths.contains(&entry.path));
            self.selected_large_paths
                .retain(|path| !pruned_paths.contains(path));
            if self
                .large_inspect_path
                .as_ref()
                .is_some_and(|p| pruned_paths.contains(p))
            {
                self.large_inspect_path = None;
            }
            self.rebuild_large_files_cache();
            self.selected_media_paths
                .retain(|path| !pruned_paths.contains(path));
            self.selected_dupe_paths
                .retain(|path| !pruned_paths.contains(path));
            self.selected_hygiene_paths
                .retain(|path| !pruned_paths.contains(path));
            self.selected_broken_paths
                .retain(|path| !pruned_paths.contains(path));
            for p in &pruned_paths {
                self.collector_basket.remove(p);
            }
            if let Some(inv) = &mut self.ai_models {
                let mut removed_bytes = 0u64;
                inv.orphan_blobs.retain(|blob| {
                    let blob_id = make_item_id("dev.ai_models", &blob.path.to_string_lossy());
                    let pruned = pruned_ids.contains(&blob_id) || pruned_paths.contains(&blob.path);
                    if pruned {
                        removed_bytes = removed_bytes.saturating_add(blob.size_bytes);
                    }
                    !pruned
                });
                inv.orphan_bytes = inv
                    .orphan_blobs
                    .iter()
                    .fold(0u64, |acc, b| acc.saturating_add(b.size_bytes));
                inv.total_bytes = inv.total_bytes.saturating_sub(removed_bytes);
            }
            if let Some(report) = &mut self.git_hygiene {
                report.worktrees.retain(|wt| {
                    let wt_id = wt.clean_item_id();
                    !(pruned_ids.contains(&wt_id)
                        || pruned_paths.contains(&wt.gitdir_admin_path)
                        || pruned_paths.contains(&wt.worktree_path))
                });
                let remaining_wt_ids: BTreeSet<String> =
                    report.worktrees.iter().map(|w| w.clean_item_id()).collect();
                self.selected_worktree_ids
                    .retain(|id| remaining_wt_ids.contains(id));
                report.total_orphaned_worktree_bytes = report
                    .worktrees
                    .iter()
                    .filter(|w| w.is_orphaned)
                    .fold(0u64, |acc, w| acc.saturating_add(w.size_bytes));
            }
            self.bump_cleaner_data_version();
            if let Some(report) = &mut self.media_duplicates {
                for group in &mut report.groups {
                    group
                        .items
                        .retain(|item| !pruned_paths.contains(&item.path));
                    if !group.items.is_empty()
                        && !group.items.iter().any(|item| item.is_recommended_keep)
                    {
                        group.items[0].is_recommended_keep = true;
                    }
                    group.wasted_bytes = group
                        .items
                        .iter()
                        .filter(|item| !item.is_recommended_keep)
                        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
                }
                report.groups.retain(|group| group.items.len() >= 2);
                report.total_wasted_bytes = report
                    .groups
                    .iter()
                    .fold(0u64, |acc, group| acc.saturating_add(group.wasted_bytes));
            }
            if let Some(dupes) = &mut self.duplicates {
                for group in &mut dupes.groups {
                    group.paths.retain(|p| !pruned_paths.contains(p));
                    group.wasted_bytes = group
                        .file_size
                        .saturating_mul(group.paths.len().saturating_sub(1) as u64);
                }
                dupes.groups.retain(|g| g.paths.len() >= 2);
                dupes.total_wasted_bytes = dupes
                    .groups
                    .iter()
                    .fold(0u64, |acc, g| acc.saturating_add(g.wasted_bytes));
            }
            if let Some(hygiene) = &mut self.hygiene {
                hygiene.empty_dirs.retain(|p| !pruned_paths.contains(p));
                hygiene
                    .broken_symlinks
                    .retain(|p| !pruned_paths.contains(p));
            }
            if let Some(broken) = &mut self.broken_files {
                broken
                    .broken_files
                    .retain(|e| !pruned_paths.contains(&e.path));
                broken
                    .bad_extensions
                    .retain(|e| !pruned_paths.contains(&e.path));
            }
            self.app_remnants
                .retain(|r| !pruned_paths.contains(&r.path));
            self.orphaned_app_data
                .retain(|o| !pruned_paths.contains(&o.path));
            let remaining_orphan_ids: BTreeSet<String> = self
                .orphaned_app_data
                .iter()
                .map(|o| o.id.clone())
                .collect();
            self.selected_orphan_ids
                .retain(|id| remaining_orphan_ids.contains(id));
            if let Some(sel) = &self.selected_orphan_id
                && !remaining_orphan_ids.contains(sel)
            {
                self.selected_orphan_id = None;
            }
            if let Some((_, remnants)) = &mut self.factory_reset_preview {
                remnants.retain(|r| !pruned_paths.contains(&r.path));
            }
            if let Some((_, remnants)) = &mut self.forced_uninstall_preview {
                remnants.retain(|r| !pruned_paths.contains(&r.path));
            }
            if let Some((_, items)) = &mut self.sentinel_leftover_items {
                items.retain(|item| !pruned_paths.contains(&item.path));
            }
            self.prune_media_selection();
            self.prune_dupe_selection();
        }
    }

    /// Returns `true` if `domain` is currently present in `config.whitelist_domains`.
    pub fn is_domain_allowlisted(&self, domain: &str) -> bool {
        let needle = domain.trim();
        self.config
            .whitelist_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(needle))
    }

    /// Returns sorted distinct browser names detected across [`Self::browser_domains`].
    pub fn available_domain_browsers(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for entry in &self.browser_domains {
            for b in &entry.browsers {
                let trimmed = b.trim();
                if !trimmed.is_empty() {
                    set.insert(trimmed.to_string());
                }
            }
        }
        set.into_iter().collect()
    }

    /// Returns browser domain storage entries filtered by [`Self::search_query`],
    /// [`Self::domain_search_query`], [`Self::domain_filter_mode`], and
    /// [`Self::domain_browser_filter`], sorted by [`Self::domain_sort_by`].
    pub fn filtered_browser_domains(&self) -> Vec<&DomainStorageEntry> {
        let sig = browser_domains_sig(self.cleaner_data_version, &self.browser_domains);
        let whitelist_hash = hash_str_slice(&self.config.whitelist_domains);
        let key: BrowserDomainsFilterKey = (
            sig,
            self.search_query.clone(),
            self.domain_search_query.clone(),
            self.domain_filter_mode,
            self.domain_browser_filter.clone(),
            self.domain_sort_by,
            self.domain_sort_desc,
            whitelist_hash,
        );
        {
            let cache = self.cleaner_query_cache.inner.borrow();
            if let Some((k, indices)) = &cache.browser_domains_filtered
                && *k == key
            {
                return indices
                    .iter()
                    .filter_map(|&idx| self.browser_domains.get(idx))
                    .collect();
            }
        }
        let global_q = self.search_query.trim().to_ascii_lowercase();
        let local_q = self.domain_search_query.trim().to_ascii_lowercase();
        let browser_q = self
            .domain_browser_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut indices: Vec<usize> = self
            .browser_domains
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| {
                let allowlisted = entry.is_allowlisted || self.is_domain_allowlisted(&entry.domain);
                let mode_ok = match self.domain_filter_mode {
                    DomainFilterMode::All => true,
                    DomainFilterMode::Protected => allowlisted,
                    DomainFilterMode::Unprotected => !allowlisted,
                    DomainFilterMode::SuggestedLogins => entry.is_suggested_login,
                };
                if !mode_ok {
                    return None;
                }
                if let Some(bf) = browser_q
                    && !entry.browsers.iter().any(|b| b.eq_ignore_ascii_case(bf))
                {
                    return None;
                }
                if !global_q.is_empty() || !local_q.is_empty() {
                    let hay = format!("{} {}", entry.domain, entry.browsers.join(" "))
                        .to_ascii_lowercase();
                    if !global_q.is_empty() && !hay.contains(&global_q) {
                        return None;
                    }
                    if !local_q.is_empty() && !hay.contains(&local_q) {
                        return None;
                    }
                }
                Some(idx)
            })
            .collect();

        let desc = self.domain_sort_desc;
        let browser_keys: Option<Vec<String>> = (self.domain_sort_by == DomainSortBy::Browser)
            .then(|| {
                self.browser_domains
                    .iter()
                    .map(primary_domain_browser_key)
                    .collect()
            });
        indices.sort_by(|&ia, &ib| {
            let a = &self.browser_domains[ia];
            let b = &self.browser_domains[ib];
            let primary = match self.domain_sort_by {
                DomainSortBy::Size => {
                    let o = a.total_bytes.cmp(&b.total_bytes);
                    if desc { o.reverse() } else { o }
                }
                DomainSortBy::Name => {
                    let o = cmp_ascii_case_insensitive(&a.domain, &b.domain);
                    if desc { o.reverse() } else { o }
                }
                DomainSortBy::Cookies => {
                    let o = a.cookie_count.cmp(&b.cookie_count);
                    if desc { o.reverse() } else { o }
                }
                DomainSortBy::Browser => {
                    let keys = browser_keys.as_deref().unwrap_or(&[]);
                    let o = keys[ia].cmp(&keys[ib]);
                    if desc { o.reverse() } else { o }
                }
            };
            let tie = match self.domain_sort_by {
                DomainSortBy::Size => (b.cookie_count + b.history_count)
                    .cmp(&(a.cookie_count + a.history_count))
                    .then_with(|| a.domain.cmp(&b.domain)),
                DomainSortBy::Name => a.domain.cmp(&b.domain),
                DomainSortBy::Cookies | DomainSortBy::Browser => b
                    .total_bytes
                    .cmp(&a.total_bytes)
                    .then_with(|| a.domain.cmp(&b.domain)),
            };
            primary.then(tie)
        });
        let out: Vec<&DomainStorageEntry> = indices
            .iter()
            .filter_map(|&idx| self.browser_domains.get(idx))
            .collect();
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        cache.browser_domains_filtered = Some((key, indices));
        out
    }

    /// Computes overview summary stats for Domain Storage Inspector.
    pub fn domain_storage_stats(&self) -> DomainStorageStats {
        let mut stats = DomainStorageStats {
            total_domains: self.browser_domains.len(),
            visible_domains: self.filtered_browser_domains().len(),
            ..DomainStorageStats::default()
        };
        for entry in &self.browser_domains {
            let allowlisted = entry.is_allowlisted || self.is_domain_allowlisted(&entry.domain);
            stats.total_bytes = stats.total_bytes.saturating_add(entry.total_bytes);
            stats.total_cookies = stats.total_cookies.saturating_add(entry.cookie_count);
            stats.total_history = stats.total_history.saturating_add(entry.history_count);
            stats.max_domain_bytes = stats.max_domain_bytes.max(entry.total_bytes);
            if allowlisted {
                stats.protected_count += 1;
                stats.protected_bytes = stats.protected_bytes.saturating_add(entry.total_bytes);
            } else {
                stats.unprotected_count += 1;
                stats.unprotected_bytes = stats.unprotected_bytes.saturating_add(entry.total_bytes);
                if entry.is_suggested_login {
                    stats.suggested_unprotected_count += 1;
                }
            }
            if self.selected_browser_domains.contains(&entry.domain) {
                stats.selected_count += 1;
                stats.selected_bytes = stats.selected_bytes.saturating_add(entry.total_bytes);
            }
        }
        stats
    }

    /// Returns the currently focused [`DomainStorageEntry`] for the right-hand Inspector.
    pub fn selected_browser_domain_entry(&self) -> Option<&DomainStorageEntry> {
        let target = self.selected_browser_domain.as_deref()?;
        self.browser_domains
            .iter()
            .find(|e| e.domain.eq_ignore_ascii_case(target))
    }

    /// Toggles selection of a single domain in Domain Storage Inspector.
    pub fn toggle_domain_selection(&mut self, domain: &str) {
        if !self.selected_browser_domains.remove(domain) {
            self.selected_browser_domains.insert(domain.to_string());
        }
    }

    /// Returns `true` when every currently filtered domain is selected.
    pub fn are_all_filtered_domains_selected(&self) -> bool {
        let filtered = self.filtered_browser_domains();
        !filtered.is_empty()
            && filtered
                .iter()
                .all(|e| self.selected_browser_domains.contains(&e.domain))
    }

    /// Toggles selecting all currently filtered domains vs deselecting them.
    pub fn toggle_select_all_filtered_domains(&mut self) {
        let visible: Vec<String> = self
            .filtered_browser_domains()
            .into_iter()
            .map(|e| e.domain.clone())
            .collect();
        if visible.is_empty() {
            return;
        }
        if visible
            .iter()
            .all(|d| self.selected_browser_domains.contains(d))
        {
            for d in &visible {
                self.selected_browser_domains.remove(d);
            }
        } else {
            for d in visible {
                self.selected_browser_domains.insert(d);
            }
        }
    }

    /// Clears all selected domains in Domain Storage Inspector.
    pub fn clear_domain_selection(&mut self) {
        self.selected_browser_domains.clear();
    }

    /// Prunes domain selections that disappeared after a rescan.
    pub fn prune_domain_selection(&mut self) {
        let present: BTreeSet<String> = self
            .browser_domains
            .iter()
            .map(|e| e.domain.clone())
            .collect();
        self.selected_browser_domains
            .retain(|d| present.contains(d));
        if let Some(sel) = &self.selected_browser_domain
            && !self
                .browser_domains
                .iter()
                .any(|e| e.domain.eq_ignore_ascii_case(sel))
        {
            self.selected_browser_domain = None;
        }
    }

    /// Protects or unprotects a batch of domains in `whitelist_domains`, returning count changed.
    pub fn set_allowlist_for_domains(&mut self, domains: &[String], protect: bool) -> usize {
        let mut changed = 0usize;
        for raw in domains {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let exists = self
                .config
                .whitelist_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(trimmed));
            if protect && !exists {
                self.config.whitelist_domains.push(trimmed.to_string());
                if !self
                    .settings_draft
                    .whitelist_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(trimmed))
                {
                    self.settings_draft
                        .whitelist_domains
                        .push(trimmed.to_string());
                }
                changed += 1;
            } else if !protect && exists {
                self.config
                    .whitelist_domains
                    .retain(|d| !d.eq_ignore_ascii_case(trimmed));
                self.settings_draft
                    .whitelist_domains
                    .retain(|d| !d.eq_ignore_ascii_case(trimmed));
                changed += 1;
            }
        }
        for entry in &mut self.browser_domains {
            entry.is_allowlisted = self
                .config
                .whitelist_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&entry.domain));
        }
        self.bump_cleaner_data_version();
        changed
    }

    /// Returns `privacy.browser` [`CleanItem`]s from the active scan summary with `whitelist_domains`
    /// synchronized to the current [`Self::config`].
    pub fn browser_privacy_clean_items(&self) -> Vec<CleanItem> {
        let Some(scan) = &self.scan_summary else {
            return Vec::new();
        };
        scan.items
            .iter()
            .filter(|item| item.cleaner_id == "privacy.browser")
            .cloned()
            .map(|mut item| {
                if let CleanMethod::SqliteDomainPrune {
                    ref mut whitelist_domains,
                    ..
                } = item.method
                {
                    *whitelist_domains = self.config.whitelist_domains.clone();
                }
                item
            })
            .collect()
    }

    /// Returns `true` if `item` belongs to Cloud Storage dehydration or internal cloud sync caches.
    pub fn is_cloud_clean_item(item: &CleanItem) -> bool {
        item.cleaner_id == "system.cloud_dehydrate"
            || item.cleaner_id == "cloud.dehydrate"
            || matches!(item.method, CleanMethod::CloudDehydrate)
    }

    /// Resolves the [`CloudProvider`] associated with a cloud storage [`CleanItem`].
    pub fn cloud_item_provider(item: &CleanItem) -> CloudProvider {
        if let Some(prov) = detect_cloud_provider_for_path(&item.path) {
            return prov;
        }
        let hay = format!("{} {}", item.label, item.id).to_ascii_lowercase();
        if hay.contains("icloud") || hay.contains("clouddocs") {
            CloudProvider::ICloud
        } else if hay.contains("onedrive") {
            CloudProvider::OneDrive
        } else if hay.contains("dropbox") {
            CloudProvider::Dropbox
        } else if hay.contains("google") || hay.contains("drivefs") {
            CloudProvider::GoogleDrive
        } else {
            CloudProvider::Other
        }
    }

    fn cached_cloud_base_indices(&self, summary: &ScanSummary) -> Vec<usize> {
        let sig = scan_summary_sig(self.cleaner_data_version, summary);
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        if let Some((k, v)) = &cache.cloud_base
            && *k == sig
        {
            return v.clone();
        }
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        let indices: Vec<usize> = summary
            .items
            .iter()
            .enumerate()
            .filter_map(|(idx, item)| Self::is_cloud_clean_item(item).then_some(idx))
            .collect();
        cache.cloud_base = Some((sig, indices.clone()));
        indices
    }

    /// Returns count of cloud dehydration / local cache [`CleanItem`]s without building a `Vec`.
    pub fn cloud_clean_items_len(&self) -> usize {
        let Some(summary) = &self.scan_summary else {
            return 0;
        };
        let sig = scan_summary_sig(self.cleaner_data_version, summary);
        {
            let cache = self.cleaner_query_cache.inner.borrow();
            if let Some((k, v)) = &cache.cloud_base
                && *k == sig
            {
                return v.len();
            }
        }
        self.cached_cloud_base_indices(summary).len()
    }

    /// Returns all cloud dehydration / local cache [`CleanItem`]s from the active scan summary.
    pub fn cloud_clean_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        self.cached_cloud_base_indices(summary)
            .into_iter()
            .filter_map(|idx| summary.items.get(idx))
            .collect()
    }

    /// Returns filtered cloud storage [`CleanItem`]s matching search and provider filter,
    /// sorted by [`Self::cloud_sort_by`] and [`Self::cloud_sort_desc`].
    pub fn filtered_cloud_clean_items(&self) -> Vec<&CleanItem> {
        let Some(summary) = &self.scan_summary else {
            return Vec::new();
        };
        let sig = scan_summary_sig(self.cleaner_data_version, summary);
        let key: CloudFilterKey = (
            sig,
            self.search_query.clone(),
            self.cloud_search_query.clone(),
            self.cloud_provider_filter,
            self.cloud_sort_by,
            self.cloud_sort_desc,
        );
        {
            let cache = self.cleaner_query_cache.inner.borrow();
            if let Some((k, indices)) = &cache.cloud_filtered
                && *k == key
            {
                return indices
                    .iter()
                    .filter_map(|&idx| summary.items.get(idx))
                    .collect();
            }
        }
        let base_indices = self.cached_cloud_base_indices(summary);
        let global_q = self.search_query.trim().to_ascii_lowercase();
        let local_q = self.cloud_search_query.trim().to_ascii_lowercase();
        let mut indices: Vec<usize> = base_indices
            .into_iter()
            .filter(|&idx| {
                let item = &summary.items[idx];
                if let Some(filter_prov) = self.cloud_provider_filter
                    && Self::cloud_item_provider(item) != filter_prov
                {
                    return false;
                }
                if !global_q.is_empty() || !local_q.is_empty() {
                    let hay = format!("{} {} {}", item.label, item.path.display(), item.cleaner_id)
                        .to_ascii_lowercase();
                    if !global_q.is_empty() && !hay.contains(&global_q) {
                        return false;
                    }
                    if !local_q.is_empty() && !hay.contains(&local_q) {
                        return false;
                    }
                }
                true
            })
            .collect();

        let desc = self.cloud_sort_desc;
        indices.sort_by(|&ia, &ib| {
            let a = &summary.items[ia];
            let b = &summary.items[ib];
            let primary = match self.cloud_sort_by {
                CloudSortBy::Size => {
                    let o = a.size_bytes.cmp(&b.size_bytes);
                    if desc { o.reverse() } else { o }
                }
                CloudSortBy::Name => {
                    let o = cmp_ascii_case_insensitive(&a.label, &b.label)
                        .then_with(|| cmp_path_ascii_case_insensitive(&a.path, &b.path));
                    if desc { o.reverse() } else { o }
                }
                CloudSortBy::Provider => {
                    let o = cmp_ascii_case_insensitive(
                        Self::cloud_item_provider(a).display_name(),
                        Self::cloud_item_provider(b).display_name(),
                    );
                    if desc { o.reverse() } else { o }
                }
                CloudSortBy::Status => {
                    let o = cloud_status_sort_rank(a).cmp(&cloud_status_sort_rank(b));
                    if desc { o.reverse() } else { o }
                }
            };
            let tie = match self.cloud_sort_by {
                CloudSortBy::Size => {
                    cmp_ascii_case_insensitive(&a.label, &b.label).then_with(|| a.id.cmp(&b.id))
                }
                CloudSortBy::Name => b
                    .size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| a.id.cmp(&b.id)),
                CloudSortBy::Provider | CloudSortBy::Status => b
                    .size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| cmp_ascii_case_insensitive(&a.label, &b.label))
                    .then_with(|| a.id.cmp(&b.id)),
            };
            primary.then(tie)
        });
        let out: Vec<&CleanItem> = indices
            .iter()
            .filter_map(|&idx| summary.items.get(idx))
            .collect();
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        cache.cloud_filtered = Some((key, indices));
        out
    }

    /// Returns selection stats for cloud dehydration / cache [`CleanItem`]s.
    pub fn cloud_selection_stats(&self) -> CleanSelectionStats {
        compute_selection_stats(
            &self.cloud_clean_items(),
            &self.filtered_cloud_clean_items(),
            &self.selected_clean_ids,
        )
    }

    /// Returns `true` when every visible cloud cache [`CleanItem`] is selected.
    pub fn are_all_filtered_cloud_items_selected(&self) -> bool {
        are_all_selectable_selected(&self.filtered_cloud_clean_items(), &self.selected_clean_ids)
    }

    /// Toggles selection of all visible cloud cache [`CleanItem`]s.
    pub fn toggle_select_all_cloud_items(&mut self) {
        if self.are_all_filtered_cloud_items_selected() {
            let visible_ids: BTreeSet<String> = self
                .filtered_cloud_clean_items()
                .into_iter()
                .map(|item| item.id.clone())
                .collect();
            self.deselect_ids(&visible_ids);
        } else {
            let ids: Vec<String> = self
                .filtered_cloud_clean_items()
                .into_iter()
                .map(|item| item.id.clone())
                .collect();
            self.select_ids_respecting_conflicts(ids);
        }
    }

    /// Returns selected cloud dehydration / cache [`CleanItem`]s for confirmation.
    pub fn selected_cloud_clean_items(&self) -> Vec<CleanItem> {
        self.cloud_clean_items()
            .into_iter()
            .filter(|item| self.is_item_selected(&item.id))
            .cloned()
            .collect()
    }

    pub(crate) fn record_clean_failures(
        &mut self,
        source: &str,
        fallback_message: &str,
        summary: &CleanSummary,
    ) {
        let mut recorded_any = false;
        for outcome in &summary.outcomes {
            if outcome.outcome.eq_ignore_ascii_case("failed") {
                recorded_any = true;
                let err_text = outcome.error.as_deref().unwrap_or("Unknown clean failure");
                let mut entry = self.make_diagnostic(
                    DiagnosticLevel::Error,
                    source,
                    format!("Failed to clean {}: {err_text}", outcome.path.display()),
                    Some(format!(
                        "item_id={}\noutcome={}\nerror={err_text}",
                        outcome.item_id, outcome.outcome
                    )),
                );
                let (category, error_code) = broomie_core::classify_clean_outcome_error(err_text);
                if entry.category == broomie_core::DiagnosticCategory::General {
                    entry.category = category;
                }
                entry.error_code = Some(error_code.to_string());
                self.push_diagnostic(entry, false);
            } else if outcome.outcome.eq_ignore_ascii_case("skipped") {
                let reason = outcome.error.as_deref().unwrap_or("Skipped");
                let is_cloud_skip = reason.contains("Cloud-only dataless placeholder skipped");
                let is_benign_skip = is_cloud_skip || reason.contains("Target already removed");
                let level = if is_benign_skip {
                    DiagnosticLevel::Info
                } else {
                    DiagnosticLevel::Warn
                };
                let mut entry = self.make_diagnostic(
                    level,
                    source,
                    format!("Skipped cleaning {}: {reason}", outcome.path.display()),
                    Some(format!(
                        "item_id={}\noutcome={}\nreason={reason}",
                        outcome.item_id, outcome.outcome
                    )),
                );
                entry.category = if is_cloud_skip {
                    broomie_core::DiagnosticCategory::CloudPlaceholder
                } else if entry.category == broomie_core::DiagnosticCategory::General {
                    broomie_core::DiagnosticCategory::Cleaner
                } else {
                    entry.category
                };
                self.push_diagnostic(entry, false);
            }
        }
        if !recorded_any && summary.failed_count > 0 {
            let entry = self.make_diagnostic(
                DiagnosticLevel::Error,
                source,
                fallback_message.to_string(),
                None,
            );
            self.push_diagnostic(entry, false);
        }
    }

    /// Converts orphaned AI/LLM model blobs into Trash-safe [`CleanItem`]s.
    pub fn ai_model_orphan_clean_items(&self) -> Vec<CleanItem> {
        let Some(inv) = &self.ai_models else {
            return Vec::new();
        };
        inv.orphan_blobs
            .iter()
            .map(|entry| CleanItem {
                id: entry.id.clone(),
                cleaner_id: "dev.ai_models.orphan".to_string(),
                label: format!(
                    "{} orphan: {}",
                    entry.runtime.display_name(),
                    entry.model_name
                ),
                path: entry.path.clone(),
                allowed_root: entry.path.parent().map(std::path::Path::to_path_buf),
                size_bytes: entry.size_bytes,
                file_count: 1,
                category: CleanerCategory::AiAgent,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some("Unreferenced AI model blob / partial download".to_string()),
            })
            .collect()
    }

    /// Toggles selection of an Agent Storage entry ID.
    pub fn toggle_agent_storage_selection(&mut self, id: &str) {
        if !self.selected_agent_storage_ids.remove(id) {
            self.selected_agent_storage_ids.insert(id.to_string());
        }
    }

    /// Returns `true` when all visible (filtered) Agent Storage entries are selected.
    pub fn are_all_agent_storage_selected(&self) -> bool {
        let visible = self.sorted_agent_storage_entries();
        !visible.is_empty()
            && visible
                .iter()
                .all(|e| self.selected_agent_storage_ids.contains(&e.id))
    }

    /// Toggles selection across all currently filtered Agent Storage entries.
    pub fn toggle_select_all_agent_storage(&mut self) {
        let visible_ids: Vec<String> = self
            .sorted_agent_storage_entries()
            .into_iter()
            .map(|e| e.id.clone())
            .collect();
        if visible_ids.is_empty() {
            return;
        }
        if self.are_all_agent_storage_selected() {
            for id in &visible_ids {
                self.selected_agent_storage_ids.remove(id);
            }
        } else {
            for id in visible_ids {
                self.selected_agent_storage_ids.insert(id);
            }
        }
    }

    /// Returns `(selected_count, total_count, selected_bytes, total_bytes)` for Agent Storage.
    pub fn agent_storage_selection_stats(&self) -> (usize, usize, u64, u64) {
        let Some(report) = &self.agent_storage else {
            return (0, 0, 0, 0);
        };
        let total_count = report.entries.len();
        let mut selected_count = 0usize;
        let mut selected_bytes = 0u64;
        for entry in &report.entries {
            if self.selected_agent_storage_ids.contains(&entry.id) {
                selected_count += 1;
                selected_bytes = selected_bytes.saturating_add(entry.size_bytes);
            }
        }
        (
            selected_count,
            total_count,
            selected_bytes,
            report.total_bytes,
        )
    }

    /// Converts selected Agent Storage entries into [`CleanItem`]s via `agent_storage_to_clean_items`.
    pub fn selected_agent_storage_clean_items(&self) -> Vec<CleanItem> {
        let Some(report) = &self.agent_storage else {
            return Vec::new();
        };
        agent_storage_to_clean_items(report)
            .into_iter()
            .filter(|item| self.selected_agent_storage_ids.contains(&item.id))
            .collect()
    }

    /// Converts orphaned Git worktree admin directories into Trash-safe [`CleanItem`]s.
    ///
    /// Dirty worktrees are never included (`git_worktrees_to_clean_items` emits only orphaned ones).
    pub fn orphaned_worktree_clean_items(&self) -> Vec<CleanItem> {
        let Some(report) = &self.git_hygiene else {
            return Vec::new();
        };
        git_worktrees_to_clean_items(report)
    }

    /// Toggles selection of a removable linked Git worktree ID (never selects primary or locked
    /// worktrees).
    pub fn toggle_worktree_selection(&mut self, id: &str) {
        let removable = self.git_hygiene.as_ref().is_some_and(|report| {
            report
                .worktrees
                .iter()
                .any(|wt| wt.clean_item_id() == id && wt.is_removable())
        });
        if !self.selected_worktree_ids.remove(id) && removable {
            self.selected_worktree_ids.insert(id.to_string());
        }
    }

    /// Returns `true` when all safe/removable worktrees (excluding primary, locked, dirty, and
    /// unmerged worktrees) are selected.
    pub fn are_all_safe_worktrees_selected(&self) -> bool {
        self.git_hygiene.as_ref().is_some_and(|report| {
            let mut safe_count = 0usize;
            for wt in &report.worktrees {
                if wt.is_safe_for_select_all() {
                    safe_count += 1;
                    if !self.selected_worktree_ids.contains(&wt.clean_item_id()) {
                        return false;
                    }
                }
            }
            safe_count > 0
        })
    }

    /// Toggles between selecting all safe/removable worktrees (never primary/dirty/locked) and
    /// clearing the worktree selection.
    pub fn toggle_select_all_worktrees(&mut self) {
        if self.are_all_safe_worktrees_selected() {
            self.selected_worktree_ids.clear();
        } else if let Some(report) = &self.git_hygiene {
            for wt in &report.worktrees {
                if wt.is_safe_for_select_all() {
                    self.selected_worktree_ids.insert(wt.clean_item_id());
                }
            }
        }
    }

    /// Returns `(selected_count, removable_count, safe_count, selected_bytes, total_bytes)` for
    /// discovered Git worktrees.
    pub fn worktree_selection_stats(&self) -> (usize, usize, usize, u64, u64) {
        let Some(report) = &self.git_hygiene else {
            return (0, 0, 0, 0, 0);
        };
        let mut selected_count = 0usize;
        let mut removable_count = 0usize;
        let mut safe_count = 0usize;
        let mut selected_bytes = 0u64;
        let mut total_bytes = 0u64;
        for wt in &report.worktrees {
            total_bytes = total_bytes.saturating_add(wt.size_bytes);
            if wt.is_removable() {
                removable_count += 1;
                if wt.is_safe_for_select_all() {
                    safe_count += 1;
                }
                if self.selected_worktree_ids.contains(&wt.clean_item_id()) {
                    selected_count += 1;
                    selected_bytes = selected_bytes.saturating_add(wt.size_bytes);
                }
            }
        }
        (
            selected_count,
            removable_count,
            safe_count,
            selected_bytes,
            total_bytes,
        )
    }

    /// Converts user-selected removable Git worktrees into validated [`CleanItem`]s alongside lists
    /// of selected dirty and unmerged worktree names for explicit confirmation warnings.
    pub fn selected_worktrees_for_clean(&self) -> (Vec<CleanItem>, Vec<String>, Vec<String>) {
        let Some(report) = &self.git_hygiene else {
            return (Vec::new(), Vec::new(), Vec::new());
        };
        let items = git_worktrees_to_selected_clean_items(report, &self.selected_worktree_ids);
        let mut dirty_names = Vec::new();
        let mut unmerged_names = Vec::new();
        for wt in &report.worktrees {
            let id = wt.clean_item_id();
            if wt.is_removable() && self.selected_worktree_ids.contains(&id) {
                if wt.is_dirty {
                    dirty_names.push(wt.worktree_name.clone());
                } else if wt.is_unmerged && !wt.is_orphaned {
                    unmerged_names.push(wt.worktree_name.clone());
                }
            }
        }
        (items, dirty_names, unmerged_names)
    }

    /// Returns names of selected removable worktrees that carry untracked files.
    pub fn selected_worktrees_untracked_names(&self) -> Vec<String> {
        let Some(report) = &self.git_hygiene else {
            return Vec::new();
        };
        report
            .worktrees
            .iter()
            .filter(|wt| {
                wt.is_removable()
                    && self.selected_worktree_ids.contains(&wt.clean_item_id())
                    && wt.untracked_count > 0
            })
            .map(|wt| wt.worktree_name.clone())
            .collect()
    }

    /// Builds single-worktree removal payload + modal warning lists for `wt_id`.
    pub fn single_worktree_for_clean(&self, wt_id: &str) -> Option<WorktreeCleanPayload> {
        let report = self.git_hygiene.as_ref()?;
        let wt = report
            .worktrees
            .iter()
            .find(|w| w.clean_item_id() == wt_id && w.is_removable())?;
        let item = git_worktree_to_clean_item(wt, wt.is_dirty)?;
        let dirty_names = if wt.is_dirty {
            vec![wt.worktree_name.clone()]
        } else {
            Vec::new()
        };
        let unmerged_names = if !wt.is_dirty && wt.is_unmerged && !wt.is_orphaned {
            vec![wt.worktree_name.clone()]
        } else {
            Vec::new()
        };
        let untracked_names = if wt.untracked_count > 0 {
            vec![wt.worktree_name.clone()]
        } else {
            Vec::new()
        };
        Some(WorktreeCleanPayload {
            items: vec![item],
            dirty_names,
            unmerged_names,
            untracked_names,
        })
    }

    /// Toggles selection of a Git repository for safe `.git` optimization.
    pub fn toggle_git_repo_selection(&mut self, repo_root: &Path) {
        let Some(report) = &self.git_hygiene else {
            return;
        };
        let allowed = report
            .repos
            .iter()
            .any(|r| r.repo_root == repo_root && r.is_safe_to_optimize());
        if !allowed {
            return;
        }
        if !self.selected_git_repo_paths.remove(repo_root) {
            self.selected_git_repo_paths.insert(repo_root.to_path_buf());
        }
    }

    /// Returns `(selected_count, optimizable_count, bloated_count, selected_git_bytes, total_git_bytes)`.
    pub fn git_repo_selection_stats(&self) -> (usize, usize, usize, u64, u64) {
        let Some(report) = &self.git_hygiene else {
            return (0, 0, 0, 0, 0);
        };
        let mut selected = 0usize;
        let mut optimizable = 0usize;
        let mut bloated = 0usize;
        let mut selected_bytes = 0u64;
        let mut total_bytes = 0u64;
        for repo in &report.repos {
            total_bytes = total_bytes.saturating_add(repo.git_dir_bytes);
            if repo.is_bloated() {
                bloated += 1;
            }
            if repo.is_safe_to_optimize() {
                optimizable += 1;
                if self.selected_git_repo_paths.contains(&repo.repo_root) {
                    selected += 1;
                    selected_bytes = selected_bytes.saturating_add(repo.git_dir_bytes);
                }
            }
        }
        (selected, optimizable, bloated, selected_bytes, total_bytes)
    }

    /// Returns `true` when every bloated, safe-to-optimize repository is currently selected.
    pub fn are_all_bloated_git_repos_selected(&self) -> bool {
        let bloated_safe: Vec<&GitRepoBloatInfo> = self
            .sorted_git_repos()
            .into_iter()
            .filter(|r| r.is_bloated() && r.is_safe_to_optimize())
            .collect();
        !bloated_safe.is_empty()
            && bloated_safe
                .iter()
                .all(|r| self.selected_git_repo_paths.contains(&r.repo_root))
    }

    /// Selects all bloated, safe-to-optimize Git repositories (or deselects them if all selected).
    pub fn toggle_select_bloated_git_repos(&mut self) {
        let bloated_paths: Vec<PathBuf> = self
            .sorted_git_repos()
            .into_iter()
            .filter(|r| r.is_bloated() && r.is_safe_to_optimize())
            .map(|r| r.repo_root.clone())
            .collect();
        if bloated_paths.is_empty() {
            return;
        }
        if self.are_all_bloated_git_repos_selected() {
            for p in &bloated_paths {
                self.selected_git_repo_paths.remove(p);
            }
        } else {
            for p in bloated_paths {
                self.selected_git_repo_paths.insert(p);
            }
        }
    }

    /// Returns the active [`GitRepoOptimizePreset`] for `repo_root`, defaulting cleanly based
    /// on repository characteristics (`LfsPrune` if >= 100 MiB LFS, else `StandardSafe`).
    pub fn git_repo_preset(&self, repo_root: &Path) -> GitRepoOptimizePreset {
        if let Some(preset) = self.git_repo_optimize_presets.get(repo_root) {
            return *preset;
        }
        if let Some(report) = &self.git_hygiene
            && let Some(repo) = report.repos.iter().find(|r| r.repo_root == repo_root)
            && repo.lfs_bytes >= 100 * 1024 * 1024
        {
            return GitRepoOptimizePreset::LfsPrune;
        }
        GitRepoOptimizePreset::StandardSafe
    }

    /// Sets the optimization preset for `repo_root`.
    pub fn set_git_repo_preset(&mut self, repo_root: PathBuf, preset: GitRepoOptimizePreset) {
        self.git_repo_optimize_presets.insert(repo_root, preset);
    }

    /// Builds validated [`GitRepoOptimizeRequest`] entries and total `.git` bytes for either
    /// explicit `repo_roots` or all currently selected repositories.
    pub fn git_repo_optimize_requests_for(
        &self,
        repo_roots: Option<&[PathBuf]>,
    ) -> (Vec<GitRepoOptimizeRequest>, u64) {
        let Some(report) = &self.git_hygiene else {
            return (Vec::new(), 0);
        };
        let mut requests = Vec::new();
        let mut total_bytes = 0u64;
        for repo in self.sorted_git_repos() {
            if !repo.is_safe_to_optimize() {
                continue;
            }
            let include = match repo_roots {
                Some(roots) => roots.contains(&repo.repo_root),
                None => self.selected_git_repo_paths.contains(&repo.repo_root),
            };
            if include {
                total_bytes = total_bytes.saturating_add(repo.git_dir_bytes);
                requests.push(GitRepoOptimizeRequest {
                    repo_root: repo.repo_root.clone(),
                    preset: self.git_repo_preset(&repo.repo_root),
                });
            }
        }
        let _ = report;
        (requests, total_bytes)
    }

    /// Returns AI model entries filtered by global search and sorted by
    /// [`Self::ai_model_sort_by`] and [`Self::ai_model_sort_desc`].
    pub fn sorted_ai_models(&self) -> Vec<&AiModelEntry> {
        let Some(inv) = &self.ai_models else {
            return Vec::new();
        };
        let sig = ai_models_slice_sig(self.cleaner_data_version, inv.total_bytes, &inv.models);
        let key: AiModelsFilterKey = (
            sig,
            self.search_query.clone(),
            self.ai_model_sort_by,
            self.ai_model_sort_desc,
        );
        {
            let cache = self.cleaner_query_cache.inner.borrow();
            if let Some((k, indices)) = &cache.ai_models_sorted
                && *k == key
            {
                return indices
                    .iter()
                    .filter_map(|&idx| inv.models.get(idx))
                    .collect();
            }
        }
        let indices = compute_sorted_ai_model_indices(
            &inv.models,
            &self.search_query,
            self.ai_model_sort_by,
            self.ai_model_sort_desc,
        );
        let out: Vec<&AiModelEntry> = indices
            .iter()
            .filter_map(|&idx| inv.models.get(idx))
            .collect();
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        cache.ai_models_sorted = Some((key, indices));
        out
    }

    /// Returns orphaned AI model blobs filtered by global search and sorted by
    /// [`Self::ai_model_sort_by`] and [`Self::ai_model_sort_desc`].
    pub fn sorted_ai_orphan_blobs(&self) -> Vec<&AiModelEntry> {
        let Some(inv) = &self.ai_models else {
            return Vec::new();
        };
        let sig = ai_models_slice_sig(
            self.cleaner_data_version,
            inv.orphan_bytes,
            &inv.orphan_blobs,
        );
        let key: AiModelsFilterKey = (
            sig,
            self.search_query.clone(),
            self.ai_model_sort_by,
            self.ai_model_sort_desc,
        );
        {
            let cache = self.cleaner_query_cache.inner.borrow();
            if let Some((k, indices)) = &cache.ai_orphans_sorted
                && *k == key
            {
                return indices
                    .iter()
                    .filter_map(|&idx| inv.orphan_blobs.get(idx))
                    .collect();
            }
        }
        let indices = compute_sorted_ai_model_indices(
            &inv.orphan_blobs,
            &self.search_query,
            self.ai_model_sort_by,
            self.ai_model_sort_desc,
        );
        let out: Vec<&AiModelEntry> = indices
            .iter()
            .filter_map(|&idx| inv.orphan_blobs.get(idx))
            .collect();
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        cache.ai_orphans_sorted = Some((key, indices));
        out
    }

    /// Returns Coding Agent storage entries filtered by [`Self::agent_storage_age_filter`]
    /// and global search, sorted by [`Self::agent_storage_sort_by`] and
    /// [`Self::agent_storage_sort_desc`].
    pub fn sorted_agent_storage_entries(&self) -> Vec<&AgentStorageEntry> {
        let Some(report) = &self.agent_storage else {
            return Vec::new();
        };
        let sig = agent_storage_sig(
            self.cleaner_data_version,
            report.total_bytes,
            &report.entries,
        );
        let key: AgentStorageFilterKey = (
            sig,
            self.search_query.clone(),
            self.agent_storage_age_filter,
            self.agent_storage_sort_by,
            self.agent_storage_sort_desc,
        );
        {
            let cache = self.cleaner_query_cache.inner.borrow();
            if let Some((k, indices)) = &cache.agent_storage_sorted
                && *k == key
            {
                return indices
                    .iter()
                    .filter_map(|&idx| report.entries.get(idx))
                    .collect();
            }
        }
        let query = self.search_query.trim().to_ascii_lowercase();
        let min_days = self.agent_storage_age_filter.min_days();
        let mut indices: Vec<usize> = report
            .entries
            .iter()
            .enumerate()
            .filter_map(|(idx, e)| {
                if !min_days.is_none_or(|d| e.age_days >= d) {
                    return None;
                }
                if query.is_empty() {
                    return Some(idx);
                }
                let hay = format!(
                    "{} {} {}",
                    e.agent_name,
                    e.path.display(),
                    e.safe_action_hint
                )
                .to_ascii_lowercase();
                hay.contains(&query).then_some(idx)
            })
            .collect();
        let desc = self.agent_storage_sort_desc;
        indices.sort_by(|&ia, &ib| {
            let a = &report.entries[ia];
            let b = &report.entries[ib];
            let primary = match self.agent_storage_sort_by {
                AgentStorageSortBy::Size => {
                    let o = a.size_bytes.cmp(&b.size_bytes);
                    if desc { o.reverse() } else { o }
                }
                AgentStorageSortBy::Name => {
                    let o = cmp_ascii_case_insensitive(&a.agent_name, &b.agent_name)
                        .then_with(|| a.path.cmp(&b.path));
                    if desc { o.reverse() } else { o }
                }
                AgentStorageSortBy::Age => {
                    let o = a.age_days.cmp(&b.age_days);
                    if desc { o.reverse() } else { o }
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| cmp_ascii_case_insensitive(&a.agent_name, &b.agent_name))
                .then_with(|| a.id.cmp(&b.id))
        });
        let out: Vec<&AgentStorageEntry> = indices
            .iter()
            .filter_map(|&idx| report.entries.get(idx))
            .collect();
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        cache.agent_storage_sorted = Some((key, indices));
        out
    }

    /// Returns Git worktree entries filtered by global search and sorted by
    /// [`Self::git_hygiene_sort_by`] and [`Self::git_hygiene_sort_desc`].
    pub fn sorted_git_worktrees(&self) -> Vec<&GitWorktreeInfo> {
        let Some(report) = &self.git_hygiene else {
            return Vec::new();
        };
        let sig = git_worktrees_sig(
            self.cleaner_data_version,
            report.total_orphaned_worktree_bytes,
            &report.worktrees,
        );
        let key: GitHygieneFilterKey = (
            sig,
            self.search_query.clone(),
            self.git_hygiene_sort_by,
            self.git_hygiene_sort_desc,
        );
        {
            let cache = self.cleaner_query_cache.inner.borrow();
            if let Some((k, indices)) = &cache.git_worktrees_sorted
                && *k == key
            {
                return indices
                    .iter()
                    .filter_map(|&idx| report.worktrees.get(idx))
                    .collect();
            }
        }
        let query = self.search_query.trim().to_ascii_lowercase();
        let mut indices: Vec<usize> = report
            .worktrees
            .iter()
            .enumerate()
            .filter_map(|(idx, wt)| {
                if query.is_empty() {
                    return Some(idx);
                }
                let hay = format!(
                    "{} {} {}",
                    wt.worktree_name,
                    wt.worktree_path.display(),
                    wt.branch.as_deref().unwrap_or("")
                )
                .to_ascii_lowercase();
                hay.contains(&query).then_some(idx)
            })
            .collect();
        let desc = self.git_hygiene_sort_desc;
        indices.sort_by(|&ia, &ib| {
            let a = &report.worktrees[ia];
            let b = &report.worktrees[ib];
            let primary = match self.git_hygiene_sort_by {
                GitHygieneSortBy::Size => {
                    let o = a.size_bytes.cmp(&b.size_bytes);
                    if desc { o.reverse() } else { o }
                }
                GitHygieneSortBy::Name => {
                    let o = cmp_ascii_case_insensitive(&a.worktree_name, &b.worktree_name)
                        .then_with(|| a.worktree_path.cmp(&b.worktree_path));
                    if desc { o.reverse() } else { o }
                }
                GitHygieneSortBy::Status => {
                    let o = worktree_status_sort_rank(a).cmp(&worktree_status_sort_rank(b));
                    if desc { o.reverse() } else { o }
                }
            };
            primary
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| cmp_ascii_case_insensitive(&a.worktree_name, &b.worktree_name))
                .then_with(|| a.worktree_path.cmp(&b.worktree_path))
        });
        let out: Vec<&GitWorktreeInfo> = indices
            .iter()
            .filter_map(|&idx| report.worktrees.get(idx))
            .collect();
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        cache.git_worktrees_sorted = Some((key, indices));
        out
    }

    /// Returns Git repository bloat entries filtered by global search and sorted by
    /// [`Self::git_hygiene_sort_by`] and [`Self::git_hygiene_sort_desc`].
    pub fn sorted_git_repos(&self) -> Vec<&GitRepoBloatInfo> {
        let Some(report) = &self.git_hygiene else {
            return Vec::new();
        };
        let sig = git_repos_sig(self.cleaner_data_version, &report.repos);
        let key: GitHygieneFilterKey = (
            sig,
            self.search_query.clone(),
            self.git_hygiene_sort_by,
            self.git_hygiene_sort_desc,
        );
        {
            let cache = self.cleaner_query_cache.inner.borrow();
            if let Some((k, indices)) = &cache.git_repos_sorted
                && *k == key
            {
                return indices
                    .iter()
                    .filter_map(|&idx| report.repos.get(idx))
                    .collect();
            }
        }
        let query = self.search_query.trim().to_ascii_lowercase();
        let mut indices: Vec<usize> = report
            .repos
            .iter()
            .enumerate()
            .filter_map(|(idx, r)| {
                if query.is_empty() {
                    return Some(idx);
                }
                let hay = format!(
                    "{} {}",
                    r.repo_root.display(),
                    r.branch.as_deref().unwrap_or("")
                )
                .to_ascii_lowercase();
                hay.contains(&query).then_some(idx)
            })
            .collect();
        let desc = self.git_hygiene_sort_desc;
        indices.sort_by(|&ia, &ib| {
            let a = &report.repos[ia];
            let b = &report.repos[ib];
            let primary = match self.git_hygiene_sort_by {
                GitHygieneSortBy::Size => {
                    let o = a.git_dir_bytes.cmp(&b.git_dir_bytes);
                    if desc { o.reverse() } else { o }
                }
                GitHygieneSortBy::Name => {
                    let o = cmp_path_ascii_case_insensitive(&a.repo_root, &b.repo_root);
                    if desc { o.reverse() } else { o }
                }
                GitHygieneSortBy::Status => {
                    let o = u8::from(a.is_dirty).cmp(&u8::from(b.is_dirty));
                    if desc { o.reverse() } else { o }
                }
            };
            primary
                .then_with(|| b.git_dir_bytes.cmp(&a.git_dir_bytes))
                .then_with(|| a.repo_root.cmp(&b.repo_root))
        });
        let out: Vec<&GitRepoBloatInfo> = indices
            .iter()
            .filter_map(|&idx| report.repos.get(idx))
            .collect();
        let mut cache = self.cleaner_query_cache.inner.borrow_mut();
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        cache.git_repos_sorted = Some((key, indices));
        out
    }

    /// Converts safe-to-clean OS activity trace entries into [`CleanItem`]s.
    pub fn os_trace_clean_items(&self) -> Vec<CleanItem> {
        os_traces_to_clean_items(&self.os_traces)
    }
}

fn build_dev_cache_group<'a>(
    selected_ids: &BTreeSet<String>,
    group_key: String,
    label: String,
    accent_ecosystem: Option<DevEcosystem>,
    items: Vec<&'a CleanItem>,
) -> DevCacheGroup<'a> {
    let mut total_bytes = 0u64;
    let mut selected_count = 0usize;
    let mut selected_bytes = 0u64;
    for item in &items {
        total_bytes = total_bytes.saturating_add(item.size_bytes);
        if selected_ids.contains(&item.id) {
            selected_count += 1;
            selected_bytes = selected_bytes.saturating_add(item.size_bytes);
        }
    }
    DevCacheGroup {
        group_key,
        label,
        accent_ecosystem,
        items,
        total_bytes,
        selected_count,
        selected_bytes,
    }
}

fn dev_item_project_group(item: &CleanItem, lang: Language) -> (String, String, bool) {
    if item.activity.is_none() {
        return (
            "project:global".to_string(),
            tr(lang, "dev.global").to_string(),
            true,
        );
    }
    let name = item
        .label
        .split_once(": ")
        .map(|(prefix, _)| prefix.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            item.allowed_root
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
        })
        .or_else(|| {
            item.path
                .parent()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| tr(lang, "dev.projects").to_string());
    (
        format!("project:{}", name.to_ascii_lowercase()),
        name,
        false,
    )
}

fn compute_sorted_ai_model_indices(
    models: &[AiModelEntry],
    search_query: &str,
    sort_by: AiModelSortBy,
    desc: bool,
) -> Vec<usize> {
    let query = search_query.trim().to_ascii_lowercase();
    let mut indices: Vec<usize> = models
        .iter()
        .enumerate()
        .filter_map(|(idx, m)| {
            if query.is_empty() {
                return Some(idx);
            }
            let hay = format!(
                "{} {} {}",
                m.model_name,
                m.runtime.display_name(),
                m.path.display()
            )
            .to_ascii_lowercase();
            hay.contains(&query).then_some(idx)
        })
        .collect();
    indices.sort_by(|&ia, &ib| {
        let a = &models[ia];
        let b = &models[ib];
        let primary = match sort_by {
            AiModelSortBy::Size => {
                let o = a.size_bytes.cmp(&b.size_bytes);
                if desc { o.reverse() } else { o }
            }
            AiModelSortBy::Name => {
                let o = cmp_ascii_case_insensitive(&a.model_name, &b.model_name)
                    .then_with(|| a.path.cmp(&b.path));
                if desc { o.reverse() } else { o }
            }
            AiModelSortBy::Runtime => {
                let o =
                    cmp_ascii_case_insensitive(a.runtime.display_name(), b.runtime.display_name());
                if desc { o.reverse() } else { o }
            }
        };
        primary
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| cmp_ascii_case_insensitive(&a.model_name, &b.model_name))
            .then_with(|| a.id.cmp(&b.id))
    });
    indices
}

fn are_all_selectable_selected(items: &[&CleanItem], selected_ids: &BTreeSet<String>) -> bool {
    !items.is_empty()
        && items.iter().all(|item| {
            selected_ids.contains(&item.id)
                || conflicting_prune_ids_for(&item.id)
                    .iter()
                    .any(|conflict| selected_ids.contains(conflict))
        })
}

fn deduplicated_bytes(items: &[&CleanItem]) -> u64 {
    let mut owned: Vec<CleanItem> = items.iter().map(|item| (*item).clone()).collect();
    deduplicate_overlapping_prune_items(&mut owned);
    owned
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes))
}

fn compute_selection_stats(
    section_items: &[&CleanItem],
    visible_items: &[&CleanItem],
    selected_ids: &BTreeSet<String>,
) -> CleanSelectionStats {
    let visible_selected: Vec<&CleanItem> = visible_items
        .iter()
        .copied()
        .filter(|item| selected_ids.contains(&item.id))
        .collect();
    let section_selected: Vec<&CleanItem> = section_items
        .iter()
        .copied()
        .filter(|item| selected_ids.contains(&item.id))
        .collect();
    CleanSelectionStats {
        visible_count: visible_items.len(),
        visible_selected_count: visible_selected.len(),
        visible_total_bytes: deduplicated_bytes(visible_items),
        visible_selected_bytes: deduplicated_bytes(&visible_selected),
        section_count: section_items.len(),
        section_selected_count: section_selected.len(),
        section_total_bytes: deduplicated_bytes(section_items),
        section_selected_bytes: deduplicated_bytes(&section_selected),
    }
}

/// Formats localized selected count and deduplicated reclaimable byte totals for Cleanup views.
pub fn format_selection_summary(
    lang: Language,
    scanned: bool,
    stats: CleanSelectionStats,
) -> String {
    if !scanned {
        return tr(lang, "gui.cleaner.not_scanned_yet").to_string();
    }
    let vis_sel_cnt = format_number(lang, stats.visible_selected_count);
    let vis_cnt = format_number(lang, stats.visible_count);
    let vis_sel_bytes = format_bytes_localized(lang, stats.visible_selected_bytes);
    if stats.visible_count == stats.section_count {
        let vis_tot_bytes = format_bytes_localized(lang, stats.visible_total_bytes);
        broomie_i18n::tr_args(
            lang,
            "gui.cleaner.selected_reclaimable",
            &[&vis_sel_cnt, &vis_cnt, &vis_sel_bytes, &vis_tot_bytes],
        )
    } else {
        let sec_sel_cnt = format_number(lang, stats.section_selected_count);
        let sec_sel_bytes = format_bytes_localized(lang, stats.section_selected_bytes);
        broomie_i18n::tr_args(
            lang,
            "gui.cleaner.shown_selected_total_selected",
            &[
                &vis_sel_cnt,
                &vis_cnt,
                &vis_sel_bytes,
                &sec_sel_cnt,
                &sec_sel_bytes,
            ],
        )
    }
}

pub(crate) fn recompute_scan_bytes(scan: &mut ScanSummary, selected_ids: &BTreeSet<String>) {
    let mut dedup_all = scan.items.clone();
    deduplicate_overlapping_prune_items(&mut dedup_all);
    scan.total_bytes = dedup_all
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let mut dedup_selected: Vec<CleanItem> = scan
        .items
        .iter()
        .filter(|item| selected_ids.contains(&item.id))
        .cloned()
        .collect();
    deduplicate_overlapping_prune_items(&mut dedup_selected);
    scan.selected_bytes = dedup_selected
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
}

pub(crate) fn merge_scan_summary(
    existing: Option<ScanSummary>,
    incoming: ScanSummary,
) -> ScanSummary {
    let Some(prev) = existing else {
        return incoming;
    };

    let mut merged_items = match incoming.profile {
        ScanProfile::Deep => return incoming,
        ScanProfile::Quick => {
            let mut kept: Vec<CleanItem> = prev
                .items
                .into_iter()
                .filter(|item| is_dev_category(item.category))
                .collect();
            kept.extend(incoming.items);
            kept
        }
        ScanProfile::Dev => {
            let mut kept: Vec<CleanItem> = prev
                .items
                .into_iter()
                .filter(|item| !is_dev_category(item.category))
                .collect();
            kept.extend(incoming.items);
            kept
        }
    };

    let mut dedup_all = merged_items.clone();
    deduplicate_overlapping_prune_items(&mut dedup_all);
    let total_bytes = dedup_all
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let mut dedup_selected: Vec<CleanItem> = merged_items
        .iter()
        .filter(|item| item.selected_by_default)
        .cloned()
        .collect();
    deduplicate_overlapping_prune_items(&mut dedup_selected);
    let selected_bytes = dedup_selected
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    merged_items.sort_by(|a, b| a.id.cmp(&b.id));

    ScanSummary {
        profile: incoming.profile,
        items: merged_items,
        total_bytes,
        selected_bytes,
        duration_ms: incoming.duration_ms,
    }
}

pub(crate) fn is_cleaned_item_outcome(outcome: &CleanItemOutcome) -> bool {
    outcome.error.is_none()
        && matches!(
            outcome.outcome.as_str(),
            "Deleted" | "Trashed" | "Dehydrated"
        )
}

pub(crate) fn is_dev_category(category: CleanerCategory) -> bool {
    matches!(
        category,
        CleanerCategory::DevGlobal | CleanerCategory::DevProject | CleanerCategory::AiAgent
    )
}

pub(crate) fn is_docker_clean_item(item: &CleanItem) -> bool {
    item.cleaner_id == "dev.docker" || item.id.starts_with("dev.docker:")
}

fn is_dev_related_item(item: &CleanItem) -> bool {
    is_dev_category(item.category)
        || item.cleaner_id.starts_with("dev.")
        || item.cleaner_id.starts_with("ai.")
        || item.id.starts_with("dev.")
        || item.id.starts_with("ai.")
        || item.id.starts_with("agent.")
}

fn infer_dev_subview_from_outcomes(
    summary: &CleanSummary,
    meta: &BTreeMap<String, DevCleanItemMeta>,
    fallback: DevCachesSubView,
) -> DevCachesSubView {
    if summary.outcomes.iter().any(|o| {
        meta.get(&o.item_id)
            .is_some_and(|m| m.cleaner_id == "ai.agent_storage")
            || o.item_id.starts_with("agent.")
    }) {
        return DevCachesSubView::AgentStorage;
    }
    if summary.outcomes.iter().any(|o| {
        meta.get(&o.item_id)
            .is_some_and(|m| m.cleaner_id == "dev.git_hygiene")
            || o.item_id.starts_with("dev.git_hygiene:")
    }) {
        return DevCachesSubView::GitHygiene;
    }
    if summary.outcomes.iter().any(|o| {
        meta.get(&o.item_id)
            .is_some_and(|m| m.cleaner_id == "dev.docker")
            || o.item_id.starts_with("dev.docker:")
    }) {
        return DevCachesSubView::Docker;
    }
    if summary.outcomes.iter().any(|o| {
        meta.get(&o.item_id)
            .is_some_and(|m| m.cleaner_id == "dev.ai_models")
            || o.item_id.starts_with("dev.ai_models:")
    }) {
        return DevCachesSubView::AiModels;
    }
    fallback
}

#[cfg(test)]
mod tests {
    use broomie_core::cleaners::{CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::platform::PlatformProfile;
    use broomie_core::{BroomieConfig, CoreEvent};

    use super::*;

    fn test_item(id: &str, label: &str) -> CleanItem {
        CleanItem {
            id: id.to_string(),
            cleaner_id: "system.cache".to_string(),
            label: label.to_string(),
            path: PathBuf::from(format!("/tmp/{id}")),
            allowed_root: Some(PathBuf::from("/tmp")),
            size_bytes: 2048,
            file_count: 3,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }
    }

    #[test]
    fn live_clean_prunes_cleaned_items_and_preserves_skipped_failed_outcomes() {
        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![
                test_item("ok-1", "Cleaned Cache"),
                test_item("skip-1", "Locked Cache"),
                test_item("fail-1", "Permission Cache"),
            ],
            total_bytes: 6144,
            selected_bytes: 6144,
            duration_ms: 5,
        }));
        assert_eq!(state.cleaner_items().len(), 3);

        state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "s-1".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 2048,
            succeeded_count: 1,
            failed_count: 1,
            skipped_count: 1,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: "ok-1".to_string(),
                    path: PathBuf::from("/tmp/ok-1"),
                    size_bytes: 2048,
                    outcome: "Trashed".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: "skip-1".to_string(),
                    path: PathBuf::from("/tmp/skip-1"),
                    size_bytes: 2048,
                    outcome: "Skipped".to_string(),
                    error: Some("Locked by running process".to_string()),
                },
                CleanItemOutcome {
                    item_id: "fail-1".to_string(),
                    path: PathBuf::from("/tmp/fail-1"),
                    size_bytes: 2048,
                    outcome: "Failed".to_string(),
                    error: Some("Permission denied".to_string()),
                },
            ],
        }));

        assert!(state.clean_banner_visible);
        assert!(!state.is_item_selected("ok-1"));
        let remaining_ids: Vec<&str> = state
            .cleaner_items()
            .iter()
            .map(|i| i.id.as_str())
            .collect();
        assert_eq!(remaining_ids, vec!["skip-1", "fail-1"]);
        assert!(state.cleaner_item_outcome("ok-1").is_none());
        assert_eq!(
            state
                .cleaner_item_outcome("skip-1")
                .map(|o| o.outcome.as_str()),
            Some("Skipped")
        );
        assert_eq!(
            state
                .cleaner_item_outcome("fail-1")
                .and_then(|o| o.error.as_deref()),
            Some("Permission denied")
        );

        // Fresh scan clears stale post-clean outcomes and banner.
        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![test_item("skip-1", "Locked Cache")],
            total_bytes: 2048,
            selected_bytes: 2048,
            duration_ms: 4,
        }));
        assert!(!state.clean_banner_visible);
        assert!(state.cleaner_item_outcome("skip-1").is_none());
        assert!(state.cleaner_item_outcome("fail-1").is_none());
    }

    #[test]
    fn dry_run_clean_preserves_all_items_and_records_preview_outcomes() {
        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![test_item("dry-1", "Preview Cache")],
            total_bytes: 2048,
            selected_bytes: 2048,
            duration_ms: 2,
        }));
        state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "dry-s".to_string(),
            mode: DeletionMode::DryRun,
            freed_bytes: 2048,
            succeeded_count: 1,
            failed_count: 0,
            skipped_count: 0,
            outcomes: vec![CleanItemOutcome {
                item_id: "dry-1".to_string(),
                path: PathBuf::from("/tmp/dry-1"),
                size_bytes: 2048,
                outcome: "DryRun".to_string(),
                error: None,
            }],
        }));

        assert!(state.clean_banner_visible);
        assert_eq!(state.cleaner_items().len(), 1);
        assert_eq!(
            state
                .cleaner_item_outcome("dry-1")
                .map(|o| o.outcome.as_str()),
            Some("DryRun")
        );
    }

    #[test]
    fn dev_caches_live_clean_prunes_agent_storage_ai_orphans_and_git_worktrees_and_persists_report()
    {
        use broomie_core::cleaners::{
            AgentStorageEntry, AgentStorageKind, AgentStorageReport, AiModelEntry,
            AiModelInventory, AiModelRuntime, GitHygieneReport, GitWorktreeInfo,
        };

        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        state.section = GuiSection::DevCaches;
        state.dev_caches_subview = DevCachesSubView::AgentStorage;

        state.apply_event(CoreEvent::AgentStorageReady(Box::new(AgentStorageReport {
            entries: vec![
                AgentStorageEntry {
                    id: "agent.cursor:state".to_string(),
                    agent_name: "Cursor".to_string(),
                    kind: AgentStorageKind::CursorStateDb,
                    path: PathBuf::from("/tmp/.config/Cursor/state.vscdb"),
                    size_bytes: 200_000,
                    item_count: 1,
                    age_days: 0,
                    safe_action_hint: "VACUUM".to_string(),
                    can_vacuum: true,
                    is_selected_by_default: false,
                    active_pids: Vec::new(),
                    guard_process_names: Vec::new(),
                },
                AgentStorageEntry {
                    id: "agent.opencode:cache".to_string(),
                    agent_name: "OpenCode".to_string(),
                    kind: AgentStorageKind::Other,
                    path: PathBuf::from("/tmp/.cache/opencode"),
                    size_bytes: 50_000,
                    item_count: 10,
                    age_days: 3,
                    safe_action_hint: "Trash cache".to_string(),
                    can_vacuum: false,
                    is_selected_by_default: true,
                    active_pids: Vec::new(),
                    guard_process_names: Vec::new(),
                },
                AgentStorageEntry {
                    id: "agent.codex:logs".to_string(),
                    agent_name: "Codex".to_string(),
                    kind: AgentStorageKind::CodexLogs,
                    path: PathBuf::from("/tmp/.codex/log"),
                    size_bytes: 12_000,
                    item_count: 2,
                    age_days: 15,
                    safe_action_hint: "Trash logs".to_string(),
                    can_vacuum: false,
                    is_selected_by_default: true,
                    active_pids: Vec::new(),
                    guard_process_names: Vec::new(),
                },
            ],
            total_bytes: 262_000,
            advisories: Vec::new(),
        })));
        state.toggle_agent_storage_selection("agent.cursor:state");

        state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "ag-1".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 130_000,
            succeeded_count: 2,
            failed_count: 1,
            skipped_count: 0,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: "agent.cursor:state".to_string(),
                    path: PathBuf::from("/tmp/.config/Cursor/state.vscdb"),
                    size_bytes: 80_000,
                    outcome: "Deleted".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: "agent.opencode:cache".to_string(),
                    path: PathBuf::from("/tmp/.cache/opencode"),
                    size_bytes: 50_000,
                    outcome: "Trashed".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: "agent.codex:logs".to_string(),
                    path: PathBuf::from("/tmp/.codex/log"),
                    size_bytes: 12_000,
                    outcome: "Failed".to_string(),
                    error: Some("Permission denied".to_string()),
                },
            ],
        }));

        let ag = state.agent_storage.as_ref().expect("agent storage remains");
        assert_eq!(ag.entries.len(), 2);
        assert_eq!(ag.entries[0].id, "agent.cursor:state");
        assert_eq!(ag.entries[0].size_bytes, 120_000);
        assert_eq!(ag.entries[1].id, "agent.codex:logs");
        assert_eq!(ag.total_bytes, 132_000);
        assert!(
            !state
                .selected_agent_storage_ids
                .contains("agent.opencode:cache")
        );
        assert!(state.dev_clean_report_visible);
        assert_eq!(
            state.dev_clean_rescan_needed,
            Some(DevCachesSubView::AgentStorage)
        );

        // Automatic ScanCompleted (for DevCaches) must NOT wipe dev_clean_report_visible
        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Dev,
            items: vec![test_item("dev.keep:1", "Remaining Dev Cache")],
            total_bytes: 2048,
            selected_bytes: 0,
            duration_ms: 1,
        }));
        assert!(!state.clean_banner_visible);
        assert!(state.dev_clean_report_visible);
        assert_eq!(
            state
                .dev_item_outcome("agent.codex:logs")
                .and_then(|o| o.error.as_deref()),
            Some("Permission denied")
        );

        // AI orphan & Git worktree pruning
        let orphan_path = PathBuf::from("/tmp/.ollama/models/blobs/sha256-dead");
        state.apply_event(CoreEvent::AiModelsReady(Box::new(AiModelInventory {
            models: Vec::new(),
            orphan_blobs: vec![AiModelEntry {
                id: "orphan-1".to_string(),
                runtime: AiModelRuntime::Ollama,
                model_name: "dead-blob".to_string(),
                quant: None,
                size_bytes: 4096,
                last_used: None,
                path: orphan_path.clone(),
                blob_paths: Vec::new(),
                sha256: None,
                is_orphan: true,
            }],
            duplicate_clusters: Vec::new(),
            total_bytes: 10_000,
            orphan_bytes: 4096,
            duplicate_reclaimable_bytes: 0,
        })));
        let wt = GitWorktreeInfo {
            repo_root: PathBuf::from("/tmp/repo"),
            worktree_name: "wt-1".to_string(),
            worktree_path: PathBuf::from("/tmp/wt-1"),
            gitdir_admin_path: PathBuf::from("/tmp/repo/.git/worktrees/wt-1"),
            is_orphaned: true,
            is_prunable: true,
            size_bytes: 8192,
            ..Default::default()
        };
        let wt_id = wt.clean_item_id();
        state.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
            repos: Vec::new(),
            worktrees: vec![wt],
            total_orphaned_worktree_bytes: 8192,
            total_bloated_git_bytes: 0,
        })));
        assert!(state.selected_worktree_ids.contains(&wt_id));

        state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "mix-1".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 12_288,
            succeeded_count: 2,
            failed_count: 0,
            skipped_count: 0,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: make_item_id("dev.ai_models", &orphan_path.to_string_lossy()),
                    path: orphan_path,
                    size_bytes: 4096,
                    outcome: "Trashed".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: wt_id.clone(),
                    path: PathBuf::from("/tmp/repo/.git/worktrees/wt-1"),
                    size_bytes: 8192,
                    outcome: "Deleted".to_string(),
                    error: None,
                },
            ],
        }));
        let inv = state.ai_models.as_ref().expect("ai models");
        assert!(inv.orphan_blobs.is_empty());
        assert_eq!(inv.orphan_bytes, 0);
        assert_eq!(inv.total_bytes, 5904);

        let gh = state.git_hygiene.as_ref().expect("git hygiene");
        assert!(gh.worktrees.is_empty());
        assert_eq!(gh.total_orphaned_worktree_bytes, 0);
        assert!(!state.selected_worktree_ids.contains(&wt_id));
    }

    #[test]
    fn git_worktree_selection_never_selects_primary_or_dirty_on_select_all_and_warns_dirty() {
        use broomie_core::cleaners::{GitHygieneReport, GitWorktreeInfo};

        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        let primary = GitWorktreeInfo {
            repo_root: PathBuf::from("/tmp/main-repo"),
            worktree_name: "main".to_string(),
            worktree_path: PathBuf::from("/tmp/main-repo"),
            gitdir_admin_path: PathBuf::from("/tmp/main-repo/.git/worktrees/main"),
            is_primary: true,
            size_bytes: 50_000,
            ..Default::default()
        };
        let safe_wt = GitWorktreeInfo {
            repo_root: PathBuf::from("/tmp/main-repo"),
            worktree_name: "feat-safe".to_string(),
            worktree_path: PathBuf::from("/tmp/wt-safe"),
            gitdir_admin_path: PathBuf::from("/tmp/main-repo/.git/worktrees/feat-safe"),
            size_bytes: 4_000,
            ..Default::default()
        };
        let dirty_wt = GitWorktreeInfo {
            repo_root: PathBuf::from("/tmp/main-repo"),
            worktree_name: "feat-dirty".to_string(),
            worktree_path: PathBuf::from("/tmp/wt-dirty"),
            gitdir_admin_path: PathBuf::from("/tmp/main-repo/.git/worktrees/feat-dirty"),
            is_dirty: true,
            dirty_count: 3,
            size_bytes: 8_000,
            ..Default::default()
        };
        let p_id = primary.clean_item_id();
        let s_id = safe_wt.clean_item_id();
        let d_id = dirty_wt.clean_item_id();

        state.apply_event(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
            repos: Vec::new(),
            worktrees: vec![primary, safe_wt, dirty_wt],
            total_orphaned_worktree_bytes: 0,
            total_bloated_git_bytes: 0,
        })));

        // Cannot toggle primary even directly
        state.toggle_worktree_selection(&p_id);
        assert!(!state.selected_worktree_ids.contains(&p_id));

        // Select All picks safe_wt only, never primary and never dirty
        state.toggle_select_all_worktrees();
        assert!(!state.selected_worktree_ids.contains(&p_id));
        assert!(state.selected_worktree_ids.contains(&s_id));
        assert!(!state.selected_worktree_ids.contains(&d_id));

        // Manual toggle of dirty worktree populates dirty_names warning
        state.toggle_worktree_selection(&d_id);
        let (items, dirty_names, _) = state.selected_worktrees_for_clean();
        assert_eq!(items.len(), 2);
        assert_eq!(dirty_names, vec!["feat-dirty".to_string()]);
    }

    #[test]
    fn safe_fix_and_clean_safe_state_auto_prompt_and_feedback_never_silent() {
        use broomie_core::{MockCoreBackend, OptimizationReport, SmartCareReport};

        // 1. Read-only backend sets backend_read_only and blocks both flows with immediate Warn toast.
        let ro_backend = MockCoreBackend::new().with_read_only(true);
        let mut ro_state = GuiState::from_backend(&ro_backend);
        assert!(ro_state.backend_read_only);
        assert!(!ro_state.open_smart_care_confirm_modal_or_feedback());
        assert!(ro_state.confirm_modal.is_none());
        assert!(ro_state.status_message.contains("Smart Care"));
        assert!(
            ro_state
                .toasts
                .iter()
                .any(|t| t.level == GuiToastLevel::Warn)
        );
        ro_state.toasts.clear();
        assert!(!ro_state.open_clean_safe_confirm_modal_or_feedback());
        assert!(ro_state.confirm_modal.is_none());
        assert!(
            ro_state
                .toasts
                .iter()
                .any(|t| t.level == GuiToastLevel::Warn)
        );

        // 2. Unscanned state yields clear feedback + toast instead of silent drop.
        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        assert!(!state.open_smart_care_confirm_modal_or_feedback());
        assert!(state.status_message.contains("Smart Care"));
        assert!(!state.toasts.is_empty());
        state.toasts.clear();
        assert!(!state.open_clean_safe_confirm_modal_or_feedback());
        assert!(!state.toasts.is_empty());

        // 3. Pending clean_safe_auto_prompt_after_scan opens CleanItems modal for safe non-dev,
        // non-elevated items once ScanCompleted arrives.
        state.section = GuiSection::Cleaner;
        state.clean_safe_auto_prompt_after_scan = true;
        let safe_sys = test_item("sys:safe", "Safe System Cache");
        let mut mod_sys = test_item("sys:mod", "Moderate Log");
        mod_sys.risk = RiskLevel::Moderate;
        let mut dev_safe = test_item("dev:safe", "Cargo Cache");
        dev_safe.category = CleanerCategory::DevGlobal;

        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![safe_sys.clone(), mod_sys.clone(), dev_safe],
            total_bytes: 6144,
            selected_bytes: 2048,
            duration_ms: 5,
        }));
        assert!(!state.clean_safe_auto_prompt_after_scan);
        let modal = state
            .confirm_modal
            .take()
            .expect("auto-prompt should open Clean Safe Items confirm modal");
        assert!(matches!(
            modal.action,
            GuiConfirmAction::CleanItems {
                section: GuiSection::Cleaner,
                ref items,
                ..
            } if items.len() == 1 && items[0].id == "sys:safe"
        ));

        // 4. Filter hiding safe items informs user explicitly instead of saying zero items exist.
        state.toasts.clear();
        state.cleaner_risk_filter = RiskFilter::Moderate;
        assert!(!state.open_clean_safe_confirm_modal_or_feedback());
        assert!(
            state
                .toasts
                .iter()
                .any(|t| t.level == GuiToastLevel::Warn && t.message.contains("filter"))
        );

        // 5. Pending smart_care_auto_prompt_after_scan opens SmartCareApply modal on SmartCareReady,
        // and empty safe items after apply yields an Info toast + "Smart Care" status.
        state.smart_care_scanning = true;
        state.smart_care_auto_prompt_after_scan = true;
        state.apply_event(CoreEvent::SmartCareReady(Box::new(SmartCareReport {
            pre_health: None,
            safe_clean_items: vec![safe_sys],
            safe_reclaimable_bytes: 2048,
            skipped_non_safe_count: 1,
            optimizations: OptimizationReport {
                recommendations: Vec::new(),
                scanned_rules: 0,
                duration_ms: 1,
            },
            agent_anomalies: 0,
            hygiene_count: 0,
            duration_ms: 4,
        })));
        assert!(!state.smart_care_scanning);
        assert!(!state.smart_care_auto_prompt_after_scan);
        let sc_modal = state
            .confirm_modal
            .take()
            .expect("auto-prompt should open Smart Care confirm modal");
        assert!(matches!(
            sc_modal.action,
            GuiConfirmAction::SmartCareApply { ref items, dry_run: false } if items.len() == 1
        ));

        state.smart_care_applying = true;
        state.apply_event(CoreEvent::SmartCareApplied(Box::new(
            broomie_core::SmartCareApplyResult {
                clean_summary: CleanSummary {
                    session_id: "sc-1".to_string(),
                    mode: DeletionMode::Trash,
                    freed_bytes: 2048,
                    succeeded_count: 1,
                    failed_count: 0,
                    skipped_count: 0,
                    outcomes: vec![CleanItemOutcome {
                        item_id: "sys:safe".to_string(),
                        path: PathBuf::from("/tmp/sys:safe"),
                        size_bytes: 2048,
                        outcome: "Trashed".to_string(),
                        error: None,
                    }],
                },
                skipped_non_safe_or_elevated: 0,
                post_health: None,
                dry_run: false,
            },
        )));
        assert!(!state.smart_care_applying);
        state.toasts.clear();
        assert!(!state.open_smart_care_confirm_modal_or_feedback());
        assert!(state.confirm_modal.is_none());
        assert!(state.status_message.contains("Smart Care"));
        assert!(!state.toasts.is_empty());
    }

    #[test]
    fn classify_dev_ecosystem_and_filter_respects_selected_stats() {
        use broomie_core::cleaners::CleanMethod;

        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        let samples = vec![
            (
                "rust1",
                "dev.rust",
                "Cargo Registry Cache",
                "/h/.cargo/registry/cache",
                400,
            ),
            (
                "rust2",
                "dev.rust",
                "sccache Compiler Cache",
                "/h/.cache/sccache",
                100,
            ),
            (
                "go1",
                "dev.go",
                "Go Build Cache (GOCACHE)",
                "/h/.cache/go-build",
                300,
            ),
            (
                "node1",
                "dev.nodejs",
                "Bun Install Cache",
                "/h/.bun/install/cache",
                250,
            ),
            ("py1", "dev.python", "uv Package Cache", "/h/.cache/uv", 200),
            (
                "ruby1",
                "dev.other_langs",
                "RubyGems Cache",
                "/h/.gem/cache",
                150,
            ),
            (
                "swift1",
                "dev.jvm_mobile",
                "Xcode DerivedData",
                "/h/Library/Developer/Xcode/DerivedData",
                500,
            ),
            (
                "java1",
                "dev.jvm_mobile",
                "Gradle Global Caches",
                "/h/.gradle/caches",
                180,
            ),
            (
                "brew1",
                "dev.mise",
                "mise Downloads Cache",
                "/h/.local/share/mise/downloads",
                90,
            ),
            (
                "docker1",
                "dev.vm_compact",
                "Lima & OrbStack Disk Cache",
                "/h/.orbstack/disk.img",
                600,
            ),
            (
                "ai1",
                "dev.ai_dev",
                "HuggingFace Hub Cache",
                "/h/.cache/huggingface",
                700,
            ),
            (
                "cpp1",
                "dev.other_langs",
                "Zig Global Cache",
                "/h/.cache/zig",
                120,
            ),
            (
                "dart1",
                "dev.other_langs",
                "Dart / Flutter Pub Cache",
                "/h/.pub-cache",
                110,
            ),
            (
                "other1",
                "dev.other_langs",
                "Terraform Plugin Cache",
                "/h/.terraform.d/plugin-cache",
                80,
            ),
        ];

        let items: Vec<CleanItem> = samples
            .into_iter()
            .map(|(id, cleaner_id, label, path, size_bytes)| CleanItem {
                id: id.to_string(),
                cleaner_id: cleaner_id.to_string(),
                label: label.to_string(),
                path: PathBuf::from(path),
                allowed_root: None,
                size_bytes,
                file_count: 2,
                category: CleanerCategory::DevGlobal,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            })
            .collect();

        assert_eq!(classify_dev_ecosystem(&items[0]), DevEcosystem::Rust);
        assert_eq!(classify_dev_ecosystem(&items[1]), DevEcosystem::Rust);
        assert_eq!(classify_dev_ecosystem(&items[2]), DevEcosystem::Go);
        assert_eq!(classify_dev_ecosystem(&items[3]), DevEcosystem::NodeJs);
        assert_eq!(classify_dev_ecosystem(&items[4]), DevEcosystem::Python);
        assert_eq!(classify_dev_ecosystem(&items[5]), DevEcosystem::Ruby);
        assert_eq!(classify_dev_ecosystem(&items[6]), DevEcosystem::SwiftXcode);
        assert_eq!(classify_dev_ecosystem(&items[7]), DevEcosystem::JavaJvm);
        assert_eq!(
            classify_dev_ecosystem(&items[8]),
            DevEcosystem::BrewToolchains
        );
        assert_eq!(classify_dev_ecosystem(&items[9]), DevEcosystem::DockerVm);
        assert_eq!(classify_dev_ecosystem(&items[10]), DevEcosystem::AiAgents);
        assert_eq!(classify_dev_ecosystem(&items[11]), DevEcosystem::CppZig);
        assert_eq!(classify_dev_ecosystem(&items[12]), DevEcosystem::OtherLangs);
        assert_eq!(classify_dev_ecosystem(&items[13]), DevEcosystem::Other);

        state.sync_scan_summary(ScanSummary {
            profile: ScanProfile::Dev,
            items,
            total_bytes: 3780,
            selected_bytes: 3780,
            duration_ms: 10,
        });

        let counts = state.dev_ecosystem_counts();
        assert_eq!(counts.len(), 13);
        assert_eq!(counts[0].ecosystem, DevEcosystem::AiAgents);
        assert_eq!(counts[0].total_bytes, 700);
        let rust_stat = counts
            .iter()
            .find(|s| s.ecosystem == DevEcosystem::Rust)
            .expect("rust stat");
        assert_eq!(rust_stat.count, 2);
        assert_eq!(rust_stat.total_bytes, 500);

        state.dev_ecosystem_filter = DevEcosystem::Rust;
        let filtered = state.filtered_dev_cache_items();
        assert_eq!(filtered.len(), 2);

        state.deselect_filtered_dev_cache_items();
        let stats_after_deselect = state.dev_cache_selection_stats();
        assert_eq!(stats_after_deselect.visible_selected_count, 0);
        assert_eq!(stats_after_deselect.section_selected_count, 12);

        state.toggle_select_all_dev_cache_items();
        let stats_after_reselect = state.dev_cache_selection_stats();
        assert_eq!(stats_after_reselect.visible_selected_count, 2);
        assert_eq!(stats_after_reselect.visible_selected_bytes, 500);
    }

    #[test]
    fn cleanup_sort_orders_standard_items_by_size_name_risk_and_category_asc_and_desc() {
        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        assert_eq!(state.cleaner_sort_by, CleanerSortBy::Size);
        assert!(state.cleaner_sort_desc);

        let make = |id: &str,
                    cleaner_id: &str,
                    label: &str,
                    path: &str,
                    size_bytes: u64,
                    category: CleanerCategory,
                    risk: RiskLevel| CleanItem {
            id: id.to_string(),
            cleaner_id: cleaner_id.to_string(),
            label: label.to_string(),
            path: PathBuf::from(path),
            allowed_root: None,
            size_bytes,
            file_count: 10,
            category,
            risk,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };

        let items = vec![
            make(
                "sys:logs",
                "system.linux",
                "zeta system logs",
                "/var/log/zeta",
                500,
                CleanerCategory::System,
                RiskLevel::Caution,
            ),
            make(
                "browser:chrome",
                "browser.chrome",
                "Chrome Cache",
                "/home/u/.cache/google-chrome",
                2_000,
                CleanerCategory::Browser,
                RiskLevel::Safe,
            ),
            make(
                "app:slack",
                "app.slack",
                "alpha Slack Cache",
                "/home/u/.cache/slack",
                2_000,
                CleanerCategory::App,
                RiskLevel::Moderate,
            ),
            make(
                "user:thumbs",
                "system.common",
                "Thumbnail Cache",
                "/home/u/.cache/thumbnails",
                100,
                CleanerCategory::System,
                RiskLevel::Safe,
            ),
        ];

        state.sync_scan_summary(ScanSummary {
            profile: ScanProfile::Quick,
            items,
            total_bytes: 4_600,
            selected_bytes: 0,
            duration_ms: 5,
        });

        // 1. Default: Size Desc (tie-break by lowercase label -> alpha Slack before Chrome)
        let ids = |st: &GuiState| -> Vec<String> {
            st.filtered_cleaner_items()
                .into_iter()
                .map(|i| i.id.clone())
                .collect()
        };
        assert_eq!(
            ids(&state),
            vec!["app:slack", "browser:chrome", "sys:logs", "user:thumbs"]
        );

        // 2. Size Asc
        state.cleaner_sort_desc = false;
        assert_eq!(
            ids(&state),
            vec!["user:thumbs", "sys:logs", "app:slack", "browser:chrome"]
        );

        // 3. Name Asc (case-insensitive) & Name Desc
        state.cleaner_sort_by = CleanerSortBy::Name;
        state.cleaner_sort_desc = false;
        assert_eq!(
            ids(&state),
            vec!["app:slack", "browser:chrome", "user:thumbs", "sys:logs"]
        );
        state.cleaner_sort_desc = true;
        assert_eq!(
            ids(&state),
            vec!["sys:logs", "user:thumbs", "browser:chrome", "app:slack"]
        );

        // 4. Risk Asc (Safe -> Moderate -> Caution, tie-break by Size Desc) & Desc
        state.cleaner_sort_by = CleanerSortBy::Risk;
        state.cleaner_sort_desc = false;
        assert_eq!(
            ids(&state),
            vec!["browser:chrome", "user:thumbs", "app:slack", "sys:logs"]
        );
        state.cleaner_sort_desc = true;
        assert_eq!(
            ids(&state),
            vec!["sys:logs", "app:slack", "browser:chrome", "user:thumbs"]
        );

        // 5. Category Asc (App -> Browser -> System, tie-break by Size Desc) & Desc
        state.cleaner_sort_by = CleanerSortBy::Category;
        state.cleaner_sort_desc = false;
        assert_eq!(
            ids(&state),
            vec!["app:slack", "browser:chrome", "sys:logs", "user:thumbs"]
        );
        state.cleaner_sort_desc = true;
        assert_eq!(
            ids(&state),
            vec!["sys:logs", "user:thumbs", "browser:chrome", "app:slack"]
        );

        // 6. UserCache subview enforces user cache items while honoring active sort
        state.cleaner_subview = CleanerSubView::UserCache;
        state.cleaner_sort_by = CleanerSortBy::Size;
        state.cleaner_sort_desc = false;
        assert_eq!(ids(&state), vec!["user:thumbs", "app:slack"]);
        state.cleaner_sort_desc = true;
        assert_eq!(ids(&state), vec!["app:slack", "user:thumbs"]);
    }

    #[test]
    fn cleanup_sort_orders_domains_cloud_external_and_dev_subtabs_accurately() {
        use broomie_core::cleaners::{
            AgentStorageEntry, AgentStorageKind, AgentStorageReport, AiModelEntry,
            AiModelInventory, AiModelRuntime, GitHygieneReport, GitRepoBloatInfo, GitWorktreeInfo,
        };

        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());

        // Domains
        state.browser_domains = vec![
            DomainStorageEntry {
                domain: "zeta.example".to_string(),
                browsers: vec!["Safari".to_string()],
                cookie_count: 50,
                history_count: 5,
                local_storage_bytes: 0,
                indexed_db_bytes: 0,
                service_worker_bytes: 0,
                total_bytes: 1_000,
                is_allowlisted: false,
                is_suggested_login: false,
                has_long_lived_auth_cookie: false,
            },
            DomainStorageEntry {
                domain: "alpha.example".to_string(),
                browsers: vec!["Chrome".to_string()],
                cookie_count: 10,
                history_count: 2,
                local_storage_bytes: 0,
                indexed_db_bytes: 0,
                service_worker_bytes: 0,
                total_bytes: 5_000,
                is_allowlisted: false,
                is_suggested_login: false,
                has_long_lived_auth_cookie: false,
            },
            DomainStorageEntry {
                domain: "mid.example".to_string(),
                browsers: vec!["Brave".to_string()],
                cookie_count: 90,
                history_count: 1,
                local_storage_bytes: 0,
                indexed_db_bytes: 0,
                service_worker_bytes: 0,
                total_bytes: 3_000,
                is_allowlisted: false,
                is_suggested_login: false,
                has_long_lived_auth_cookie: false,
            },
        ];
        let doms = |st: &GuiState| -> Vec<String> {
            st.filtered_browser_domains()
                .into_iter()
                .map(|d| d.domain.clone())
                .collect()
        };
        assert_eq!(
            doms(&state),
            vec!["alpha.example", "mid.example", "zeta.example"]
        );
        state.domain_sort_desc = false;
        assert_eq!(
            doms(&state),
            vec!["zeta.example", "mid.example", "alpha.example"]
        );
        state.domain_sort_by = DomainSortBy::Cookies;
        state.domain_sort_desc = true;
        assert_eq!(
            doms(&state),
            vec!["mid.example", "zeta.example", "alpha.example"]
        );
        state.domain_sort_by = DomainSortBy::Browser;
        state.domain_sort_desc = false;
        assert_eq!(
            doms(&state),
            vec!["mid.example", "alpha.example", "zeta.example"]
        );
        state.domain_sort_by = DomainSortBy::Name;
        state.domain_sort_desc = true;
        assert_eq!(
            doms(&state),
            vec!["zeta.example", "mid.example", "alpha.example"]
        );

        // Cloud + Dev items in scan_summary
        let mk_item = |id: &str,
                       cleaner_id: &str,
                       label: &str,
                       path: &str,
                       size_bytes: u64,
                       file_count: u64,
                       category: CleanerCategory,
                       risk: RiskLevel,
                       method: CleanMethod| CleanItem {
            id: id.to_string(),
            cleaner_id: cleaner_id.to_string(),
            label: label.to_string(),
            path: PathBuf::from(path),
            allowed_root: None,
            size_bytes,
            file_count,
            category,
            risk,
            method,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };
        state.sync_scan_summary(ScanSummary {
            profile: ScanProfile::Dev,
            items: vec![
                mk_item(
                    "cloud:dropbox",
                    "system.cloud_dehydrate",
                    "Dropbox cache",
                    "/home/u/Dropbox/.dropbox.cache",
                    200,
                    50,
                    CleanerCategory::System,
                    RiskLevel::Safe,
                    CleanMethod::FileDelete,
                ),
                mk_item(
                    "cloud:icloud",
                    "system.cloud_dehydrate",
                    "iCloud archive",
                    "/Users/u/Library/Mobile Documents/com~apple~CloudDocs/a.dmg",
                    900,
                    1,
                    CleanerCategory::System,
                    RiskLevel::Moderate,
                    CleanMethod::CloudDehydrate,
                ),
                mk_item(
                    "cloud:onedrive",
                    "system.cloud_dehydrate",
                    "OneDrive backup",
                    "/Users/u/Library/CloudStorage/OneDrive/b.zip",
                    500,
                    1,
                    CleanerCategory::System,
                    RiskLevel::Safe,
                    CleanMethod::CloudDehydrate,
                ),
                mk_item(
                    "dev:rust",
                    "dev.rust",
                    "Cargo Registry",
                    "/home/u/.cargo/registry",
                    300,
                    40,
                    CleanerCategory::DevGlobal,
                    RiskLevel::Safe,
                    CleanMethod::FileDelete,
                ),
                mk_item(
                    "dev:docker",
                    "dev.vm_compact",
                    "Docker VM Disk",
                    "/var/lib/docker",
                    800,
                    12,
                    CleanerCategory::DevGlobal,
                    RiskLevel::Caution,
                    CleanMethod::FileDelete,
                ),
                mk_item(
                    "dev:go",
                    "dev.go",
                    "Go Module Cache",
                    "/home/u/go/pkg/mod",
                    500,
                    99,
                    CleanerCategory::DevGlobal,
                    RiskLevel::Moderate,
                    CleanMethod::FileDelete,
                ),
            ],
            total_bytes: 3_200,
            selected_bytes: 0,
            duration_ms: 4,
        });

        let clouds = |st: &GuiState| -> Vec<String> {
            st.filtered_cloud_clean_items()
                .into_iter()
                .map(|i| i.id.clone())
                .collect()
        };
        assert_eq!(
            clouds(&state),
            vec!["cloud:icloud", "cloud:onedrive", "cloud:dropbox"]
        );
        state.cloud_sort_by = CloudSortBy::Provider;
        state.cloud_sort_desc = false;
        assert_eq!(
            clouds(&state),
            vec!["cloud:dropbox", "cloud:icloud", "cloud:onedrive"]
        );
        state.cloud_sort_by = CloudSortBy::Status;
        state.cloud_sort_desc = true;
        assert_eq!(
            clouds(&state),
            vec!["cloud:dropbox", "cloud:icloud", "cloud:onedrive"]
        );

        let devs = |st: &GuiState| -> Vec<String> {
            st.filtered_dev_cache_items()
                .into_iter()
                .map(|i| i.id.clone())
                .collect()
        };
        assert_eq!(devs(&state), vec!["dev:docker", "dev:go", "dev:rust"]);
        state.dev_sort_desc = false;
        assert_eq!(devs(&state), vec!["dev:rust", "dev:go", "dev:docker"]);
        state.dev_sort_by = DevSortBy::Risk;
        state.dev_sort_desc = false;
        assert_eq!(devs(&state), vec!["dev:rust", "dev:go", "dev:docker"]);
        state.dev_sort_by = DevSortBy::Ecosystem;
        state.dev_sort_desc = false;
        assert_eq!(devs(&state), vec!["dev:docker", "dev:go", "dev:rust"]);

        // External Volume
        state.external_items = vec![
            mk_item(
                "ext:ds",
                "system.external",
                ".DS_Store",
                "/mnt/usb/.DS_Store",
                128,
                15,
                CleanerCategory::System,
                RiskLevel::Safe,
                CleanMethod::FileDelete,
            ),
            mk_item(
                "ext:spot",
                "system.external",
                ".Spotlight-V100",
                "/mnt/usb/.Spotlight-V100",
                4_096,
                4,
                CleanerCategory::System,
                RiskLevel::Safe,
                CleanMethod::FileDelete,
            ),
        ];
        assert_eq!(state.sorted_external_items()[0].id, "ext:spot");
        state.external_sort_by = ExternalSortBy::Files;
        state.external_sort_desc = true;
        assert_eq!(state.sorted_external_items()[0].id, "ext:ds");

        // AI Models, Agent Storage, Git Hygiene
        state.ai_models = Some(AiModelInventory {
            models: vec![
                AiModelEntry {
                    id: "m:small".to_string(),
                    runtime: AiModelRuntime::Ollama,
                    model_name: "zeta-model".to_string(),
                    quant: None,
                    size_bytes: 100,
                    last_used: None,
                    path: PathBuf::from("/tmp/m1"),
                    blob_paths: Vec::new(),
                    sha256: None,
                    is_orphan: false,
                },
                AiModelEntry {
                    id: "m:big".to_string(),
                    runtime: AiModelRuntime::LmStudio,
                    model_name: "alpha-model".to_string(),
                    quant: None,
                    size_bytes: 900,
                    last_used: None,
                    path: PathBuf::from("/tmp/m2"),
                    blob_paths: Vec::new(),
                    sha256: None,
                    is_orphan: false,
                },
            ],
            orphan_blobs: Vec::new(),
            duplicate_clusters: Vec::new(),
            total_bytes: 1_000,
            orphan_bytes: 0,
            duplicate_reclaimable_bytes: 0,
        });
        assert_eq!(state.sorted_ai_models()[0].id, "m:big");
        state.ai_model_sort_by = AiModelSortBy::Runtime;
        state.ai_model_sort_desc = true;
        assert_eq!(state.sorted_ai_models()[0].id, "m:small");

        state.agent_storage = Some(AgentStorageReport {
            entries: vec![
                AgentStorageEntry {
                    id: "a:old".to_string(),
                    agent_name: "Codex".to_string(),
                    kind: AgentStorageKind::CodexLogs,
                    path: PathBuf::from("/tmp/a1"),
                    size_bytes: 100,
                    item_count: 5,
                    age_days: 60,
                    safe_action_hint: "clean".to_string(),
                    can_vacuum: false,
                    is_selected_by_default: false,
                    active_pids: Vec::new(),
                    guard_process_names: Vec::new(),
                },
                AgentStorageEntry {
                    id: "a:big".to_string(),
                    agent_name: "Claude".to_string(),
                    kind: AgentStorageKind::ClaudeTranscripts,
                    path: PathBuf::from("/tmp/a2"),
                    size_bytes: 900,
                    item_count: 20,
                    age_days: 5,
                    safe_action_hint: "clean".to_string(),
                    can_vacuum: false,
                    is_selected_by_default: false,
                    active_pids: Vec::new(),
                    guard_process_names: Vec::new(),
                },
            ],
            total_bytes: 1_000,
            advisories: Vec::new(),
        });
        assert_eq!(state.sorted_agent_storage_entries()[0].id, "a:big");
        state.agent_storage_sort_by = AgentStorageSortBy::Age;
        state.agent_storage_sort_desc = true;
        assert_eq!(state.sorted_agent_storage_entries()[0].id, "a:old");

        state.git_hygiene = Some(GitHygieneReport {
            repos: vec![
                GitRepoBloatInfo {
                    repo_root: PathBuf::from("/tmp/repo-b"),
                    git_dir_bytes: 100,
                    objects_bytes: 80,
                    lfs_bytes: 0,
                    loose_objects_estimate: 2,
                    is_dirty: false,
                    untracked_count: 0,
                    stash_count: 0,
                    branch: Some("main".to_string()),
                    recommendations: Vec::new(),
                    ..Default::default()
                },
                GitRepoBloatInfo {
                    repo_root: PathBuf::from("/tmp/repo-a"),
                    git_dir_bytes: 900,
                    objects_bytes: 800,
                    lfs_bytes: 0,
                    loose_objects_estimate: 50,
                    is_dirty: true,
                    untracked_count: 1,
                    stash_count: 0,
                    branch: Some("main".to_string()),
                    recommendations: Vec::new(),
                    ..Default::default()
                },
            ],
            worktrees: vec![
                GitWorktreeInfo {
                    repo_root: PathBuf::from("/tmp/repo"),
                    worktree_name: "wt-clean-small".to_string(),
                    worktree_path: PathBuf::from("/tmp/wt-small"),
                    gitdir_admin_path: PathBuf::from("/tmp/repo/.git/worktrees/small"),
                    size_bytes: 200,
                    ..Default::default()
                },
                GitWorktreeInfo {
                    repo_root: PathBuf::from("/tmp/repo"),
                    worktree_name: "wt-dirty-big".to_string(),
                    worktree_path: PathBuf::from("/tmp/wt-big"),
                    gitdir_admin_path: PathBuf::from("/tmp/repo/.git/worktrees/big"),
                    size_bytes: 800,
                    is_dirty: true,
                    ..Default::default()
                },
            ],
            total_bloated_git_bytes: 1_000,
            total_orphaned_worktree_bytes: 0,
        });
        assert_eq!(
            state.sorted_git_worktrees()[0].worktree_name,
            "wt-dirty-big"
        );
        assert_eq!(state.sorted_git_repos()[0].git_dir_bytes, 900);
        state.git_hygiene_sort_by = GitHygieneSortBy::Status;
        state.git_hygiene_sort_desc = false;
        assert_eq!(
            state.sorted_git_worktrees()[0].worktree_name,
            "wt-clean-small"
        );
        assert!(!state.sorted_git_repos()[0].is_dirty);
    }

    #[test]
    fn safe_selection_helpers_exclude_items_with_active_pids() {
        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());

        let sys_idle = test_item("sys-safe-idle", "Idle System Cache");
        let mut sys_busy = test_item("sys-safe-busy", "Busy System Cache");
        sys_busy.active_pids = vec![4242];
        sys_busy.guard_process_names = vec!["opencode".to_string()];

        let mut dev_idle = test_item("dev-safe-idle", "Idle Dev Cache");
        dev_idle.category = CleanerCategory::DevGlobal;
        dev_idle.cleaner_id = "dev.nodejs".to_string();

        let mut dev_busy = test_item("dev-safe-busy", "Busy Devin Cache");
        dev_busy.category = CleanerCategory::AiAgent;
        dev_busy.cleaner_id = "agent.storage".to_string();
        dev_busy.active_pids = vec![18299];
        dev_busy.guard_process_names = vec!["devin".to_string()];

        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![sys_idle, sys_busy, dev_idle, dev_busy],
            total_bytes: 8192,
            selected_bytes: 8192,
            duration_ms: 5,
        }));
        state.selected_clean_ids.clear();

        let selected_count = state.select_safe_cleaner_items_counted();
        assert_eq!(selected_count, 1);
        assert!(state.is_item_selected("sys-safe-idle"));
        assert!(!state.is_item_selected("sys-safe-busy"));

        let eligible_ids: Vec<String> = state
            .eligible_safe_cleaner_items(false)
            .into_iter()
            .map(|i| i.id)
            .collect();
        assert_eq!(eligible_ids, vec!["sys-safe-idle".to_string()]);

        state.select_safe_stale_dev_items();
        assert!(state.is_item_selected("dev-safe-idle"));
        assert!(!state.is_item_selected("dev-safe-busy"));
    }

    #[test]
    fn skipped_clean_outcomes_log_warnings_without_error_and_surface_skipped_toast() {
        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![
                test_item("ok-1", "Cleaned Cache"),
                test_item("skip-1", "Running Devin Version"),
                test_item("fail-1", "Denied Cache"),
            ],
            total_bytes: 6144,
            selected_bytes: 6144,
            duration_ms: 5,
        }));
        state.diagnostic_logs.clear();
        state.unread_error_count = 0;
        state.toasts.clear();

        state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "s-skip-only".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 2048,
            succeeded_count: 1,
            failed_count: 0,
            skipped_count: 1,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: "ok-1".to_string(),
                    path: PathBuf::from("/tmp/ok-1"),
                    size_bytes: 2048,
                    outcome: "Trashed".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: "skip-1".to_string(),
                    path: PathBuf::from("/tmp/skip-1"),
                    size_bytes: 2048,
                    outcome: "Skipped".to_string(),
                    error: Some("Active process running (PIDs: [18299])".to_string()),
                },
            ],
        }));

        assert_eq!(state.unread_error_count, 0);
        assert_eq!(state.diagnostic_logs.len(), 1);
        assert_eq!(
            state.diagnostic_logs[0].level,
            broomie_core::DiagnosticLevel::Warn
        );
        assert!(
            state.diagnostic_logs[0]
                .message
                .contains("Skipped cleaning")
        );
        assert!(state.toasts.last().is_some_and(
            |t| t.level == crate::state::GuiToastLevel::Warn && t.message.contains("1 skipped")
        ));

        state.diagnostic_logs.clear();
        state.toasts.clear();
        state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "s-mixed".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 0,
            succeeded_count: 0,
            failed_count: 1,
            skipped_count: 1,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: "fail-1".to_string(),
                    path: PathBuf::from("/tmp/fail-1"),
                    size_bytes: 2048,
                    outcome: "Failed".to_string(),
                    error: Some("Permission denied".to_string()),
                },
                CleanItemOutcome {
                    item_id: "skip-1".to_string(),
                    path: PathBuf::from("/tmp/skip-1"),
                    size_bytes: 2048,
                    outcome: "Skipped".to_string(),
                    error: Some("Active process running (PIDs: [18299])".to_string()),
                },
            ],
        }));

        assert!(state.diagnostic_logs.iter().any(|e| {
            e.level == broomie_core::DiagnosticLevel::Error && e.message.contains("Failed to clean")
        }));
        assert!(state.diagnostic_logs.iter().any(|e| {
            e.level == broomie_core::DiagnosticLevel::Warn && e.message.contains("Skipped cleaning")
        }));
        assert!(
            state
                .toasts
                .last()
                .is_some_and(|t| t.level == crate::state::GuiToastLevel::Error)
        );
    }

    #[test]
    fn benign_skip_reasons_record_at_info_level_while_actionable_skips_stay_warn() {
        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        state.section = crate::state::GuiSection::Logs;

        state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "s-benign".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 0,
            succeeded_count: 0,
            failed_count: 0,
            skipped_count: 3,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: "auto:1".to_string(),
                    path: PathBuf::from("/Users/alice/OneDrive/invoice.zip"),
                    size_bytes: 0,
                    outcome: "Skipped".to_string(),
                    error: Some(
                        "Cloud-only dataless placeholder skipped (0 local bytes)".to_string(),
                    ),
                },
                CleanItemOutcome {
                    item_id: "auto:2".to_string(),
                    path: PathBuf::from("/tmp/vanished.tmp"),
                    size_bytes: 0,
                    outcome: "Skipped".to_string(),
                    error: Some("Target already removed (no longer exists)".to_string()),
                },
                CleanItemOutcome {
                    item_id: "auto:3".to_string(),
                    path: PathBuf::from("/tmp/locked.db"),
                    size_bytes: 4096,
                    outcome: "Skipped".to_string(),
                    error: Some("Active process running (PIDs: [42])".to_string()),
                },
            ],
        }));

        assert_eq!(state.diagnostic_logs.len(), 3);
        let cloud_log = state
            .diagnostic_logs
            .iter()
            .find(|e| e.message.contains("invoice.zip"))
            .expect("cloud skip log");
        assert_eq!(cloud_log.level, broomie_core::DiagnosticLevel::Info);

        let vanished_log = state
            .diagnostic_logs
            .iter()
            .find(|e| e.message.contains("vanished.tmp"))
            .expect("vanished skip log");
        assert_eq!(vanished_log.level, broomie_core::DiagnosticLevel::Info);

        let locked_log = state
            .diagnostic_logs
            .iter()
            .find(|e| e.message.contains("locked.db"))
            .expect("locked skip log");
        assert_eq!(locked_log.level, broomie_core::DiagnosticLevel::Warn);
    }

    #[test]
    fn cleaner_and_dev_query_caches_hit_and_invalidate_on_all_mutations() {
        use broomie_core::cleaners::{
            AgentStorageKind, AgentStorageReport, AiModelInventory, AiModelRuntime,
            GitHygieneReport,
        };
        use broomie_core::{CoreBackend, MockCoreBackend};

        let backend = MockCoreBackend::new();
        let mut state = GuiState::new(backend.profile(), backend.config());

        let mk_item = |id: &str, cleaner_id: &str, label: &str, path: &str, cat, size| CleanItem {
            id: id.to_string(),
            cleaner_id: cleaner_id.to_string(),
            label: label.to_string(),
            category: cat,
            path: PathBuf::from(path),
            allowed_root: None,
            size_bytes: size,
            file_count: 1,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };

        state.apply_event(broomie_core::CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Dev,
            items: vec![
                mk_item(
                    "dev:b",
                    "dev.cargo",
                    "Beta target",
                    "/work/beta/target",
                    CleanerCategory::DevGlobal,
                    100,
                ),
                mk_item(
                    "dev:a",
                    "dev.npm",
                    "alpha cache",
                    "/work/alpha/.npm",
                    CleanerCategory::DevGlobal,
                    300,
                ),
                mk_item(
                    "docker:1",
                    "dev.docker",
                    "Docker build cache",
                    "/var/lib/docker/buildkit",
                    CleanerCategory::DevGlobal,
                    500,
                ),
                mk_item(
                    "cloud:1",
                    "system.cloud_dehydrate",
                    "OneDrive Cache",
                    "/Users/u/Library/CloudStorage/OneDrive/doc.zip",
                    CleanerCategory::App,
                    400,
                ),
            ],
            total_bytes: 1300,
            selected_bytes: 0,
            duration_ms: 10,
        }));

        // 1. Dev caches: warm hit + slice-reusing helpers + case-insensitive Name sort.
        state.dev_sort_by = DevSortBy::Name;
        state.dev_sort_desc = false;
        let first = state.filtered_dev_cache_items();
        let ids_first: Vec<&str> = first.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids_first, vec!["dev:a", "dev:b"]);
        let recomputes_after_warm = state.cleaner_query_cache.recompute_count();
        let second = state.filtered_dev_cache_items();
        assert_eq!(second.len(), 2);
        assert_eq!(
            state.cleaner_query_cache.recompute_count(),
            recomputes_after_warm,
            "repeated filtered_dev_cache_items call must hit cache"
        );

        let groups_direct = state.grouped_dev_cache_items();
        let groups_from = state.grouped_dev_cache_items_from(&second);
        assert_eq!(groups_direct.len(), groups_from.len());
        assert_eq!(
            state.visual_dev_cache_items().len(),
            state.visual_dev_cache_items_from(&groups_from).len()
        );
        assert_eq!(
            state.are_all_filtered_dev_cache_items_selected(),
            state.are_all_dev_cache_items_selected(&second)
        );
        assert_eq!(
            state.dev_cache_selection_stats(),
            state.dev_cache_selection_stats_from(&second)
        );

        // Mutating sort direction invalidates cache immediately.
        state.dev_sort_desc = true;
        let reversed = state.filtered_dev_cache_items();
        assert_eq!(reversed[0].id, "dev:b");
        assert!(state.cleaner_query_cache.recompute_count() > recomputes_after_warm);

        // 2. Docker & Cloud caches hit on repeat and invalidate on filter/query change.
        let docker1 = state.filtered_docker_clean_items();
        assert_eq!(docker1.len(), 1);
        let c_before = state.cleaner_query_cache.recompute_count();
        assert_eq!(state.filtered_docker_clean_items().len(), 1);
        assert_eq!(state.cleaner_query_cache.recompute_count(), c_before);

        assert_eq!(state.cloud_clean_items_len(), 1);
        let cloud1 = state.filtered_cloud_clean_items();
        assert_eq!(cloud1.len(), 1);
        let c_cloud = state.cleaner_query_cache.recompute_count();
        assert_eq!(state.filtered_cloud_clean_items().len(), 1);
        assert_eq!(state.cloud_clean_items_len(), 1);
        assert_eq!(state.cleaner_query_cache.recompute_count(), c_cloud);

        // 3. Browser domains cache invalidates when config.whitelist_domains changes OR when
        //    in-place `is_allowlisted` sync runs on a middle entry via ConfigReady!
        let mk_dom = |domain: &str, is_allowlisted: bool| DomainStorageEntry {
            domain: domain.to_string(),
            browsers: vec!["Chrome".to_string()],
            cookie_count: 2,
            history_count: 1,
            local_storage_bytes: 0,
            indexed_db_bytes: 0,
            service_worker_bytes: 0,
            total_bytes: 100,
            is_allowlisted,
            is_suggested_login: false,
            has_long_lived_auth_cookie: false,
        };
        state.browser_domains = vec![
            mk_dom("first.example", false),
            mk_dom("middle.example", true),
            mk_dom("last.example", false),
        ];
        state.domain_filter_mode = DomainFilterMode::Protected;
        assert_eq!(state.filtered_browser_domains().len(), 1);
        let c_dom = state.cleaner_query_cache.recompute_count();
        assert_eq!(state.filtered_browser_domains().len(), 1);
        assert_eq!(state.cleaner_query_cache.recompute_count(), c_dom);

        // Syncing ConfigUpdated with empty whitelist_domains flips middle.example.is_allowlisted
        // in place -> must bump cleaner_data_version and invalidate the cached domain list.
        let cfg_empty = state.config.clone();
        state.apply_event(broomie_core::CoreEvent::ConfigUpdated(Box::new(cfg_empty)));
        assert!(
            state.filtered_browser_domains().is_empty(),
            "ConfigUpdated in-place browser_domains sync must invalidate domain cache"
        );

        state
            .config
            .whitelist_domains
            .push("first.example".to_string());
        assert_eq!(
            state.filtered_browser_domains().len(),
            1,
            "whitelist_domains mutation must invalidate browser domain cache"
        );

        // 4. AI models, agent storage, and git hygiene caches hit & invalidate on sort/search.
        state.ai_models = Some(AiModelInventory {
            models: vec![
                AiModelEntry {
                    id: "m1".to_string(),
                    runtime: AiModelRuntime::Ollama,
                    model_name: "zeta".to_string(),
                    quant: None,
                    path: PathBuf::from("/tmp/m1"),
                    size_bytes: 100,
                    last_used: None,
                    blob_paths: Vec::new(),
                    sha256: None,
                    is_orphan: false,
                },
                AiModelEntry {
                    id: "m2".to_string(),
                    runtime: AiModelRuntime::Ollama,
                    model_name: "Alpha".to_string(),
                    quant: None,
                    path: PathBuf::from("/tmp/m2"),
                    size_bytes: 200,
                    last_used: None,
                    blob_paths: Vec::new(),
                    sha256: None,
                    is_orphan: false,
                },
            ],
            orphan_blobs: Vec::new(),
            duplicate_clusters: Vec::new(),
            total_bytes: 300,
            orphan_bytes: 0,
            duplicate_reclaimable_bytes: 0,
        });
        state.ai_model_sort_by = AiModelSortBy::Name;
        state.ai_model_sort_desc = false;
        assert_eq!(state.sorted_ai_models()[0].id, "m2");
        let c_ai = state.cleaner_query_cache.recompute_count();
        assert_eq!(state.sorted_ai_models()[0].id, "m2");
        assert_eq!(state.cleaner_query_cache.recompute_count(), c_ai);

        state.agent_storage = Some(AgentStorageReport {
            entries: vec![AgentStorageEntry {
                id: "ag1".to_string(),
                agent_name: "Claude".to_string(),
                kind: AgentStorageKind::ClaudeTranscripts,
                path: PathBuf::from("/tmp/claude"),
                size_bytes: 512,
                item_count: 10,
                age_days: 5,
                can_vacuum: false,
                is_selected_by_default: false,
                safe_action_hint: "clean".to_string(),
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            }],
            total_bytes: 512,
            advisories: Vec::new(),
        });
        assert_eq!(state.sorted_agent_storage_entries().len(), 1);
        let c_ag = state.cleaner_query_cache.recompute_count();
        assert_eq!(state.sorted_agent_storage_entries().len(), 1);
        assert_eq!(state.cleaner_query_cache.recompute_count(), c_ag);

        state.git_hygiene = Some(GitHygieneReport {
            repos: vec![GitRepoBloatInfo {
                repo_root: PathBuf::from("/work/repo-a"),
                git_dir_bytes: 1024,
                objects_bytes: 512,
                lfs_bytes: 0,
                loose_objects_estimate: 0,
                is_dirty: false,
                untracked_count: 0,
                stash_count: 0,
                branch: Some("main".to_string()),
                recommendations: Vec::new(),
                ..Default::default()
            }],
            worktrees: Vec::new(),
            total_bloated_git_bytes: 1024,
            total_orphaned_worktree_bytes: 0,
        });
        assert_eq!(state.sorted_git_repos().len(), 1);
        let c_git = state.cleaner_query_cache.recompute_count();
        assert_eq!(state.sorted_git_repos().len(), 1);
        assert_eq!(state.cleaner_query_cache.recompute_count(), c_git);
        state.search_query = "nonexistent".to_string();
        assert!(state.sorted_git_repos().is_empty());
    }

    #[test]
    fn cleaner_explainer_cache_keys_on_language_and_live_preview() {
        use broomie_core::{CoreBackend, MockCoreBackend};

        let backend = MockCoreBackend::new();
        let mut state = GuiState::new(backend.profile(), backend.config());
        state.config.lang = Language::En;
        state.settings_dirty = false;

        let en_first = state.cleaner_explainer_summary("dev.cargo", "Cargo Target");
        assert!(!en_first.is_empty());
        assert_eq!(state.cleaner_explainer_cache.miss_count(), 1);

        // Repeat lookup with same (cleaner_id, lang) hits cache with zero recomputation.
        let en_second = state.cleaner_explainer_summary("dev.cargo", "Cargo Target");
        assert_eq!(en_first, en_second);
        assert_eq!(state.cleaner_explainer_cache.miss_count(), 1);

        // Switching config.lang to Vietnamese misses and caches separately under Language::Vi.
        state.config.lang = Language::Vi;
        let vi_first = state.cleaner_explainer_summary("dev.cargo", "Cargo Target");
        assert!(!vi_first.is_empty());
        assert_eq!(state.cleaner_explainer_cache.miss_count(), 2);
        let vi_second = state.cleaner_explainer_summary("dev.cargo", "Cargo Target");
        assert_eq!(vi_first, vi_second);
        assert_eq!(state.cleaner_explainer_cache.miss_count(), 2);

        // Live preview via settings_dirty + settings_draft.lang hits the English bucket again.
        state.settings_dirty = true;
        state.settings_draft.lang = Language::En;
        let preview_en = state.cleaner_explainer_summary("dev.cargo", "Cargo Target");
        assert_eq!(preview_en, en_first);
        assert_eq!(state.cleaner_explainer_cache.miss_count(), 2);
    }

    #[test]
    fn agent_storage_age_filter_cache_invalidation_and_select_all_scoping() {
        use broomie_core::cleaners::{AgentStorageEntry, AgentStorageKind, AgentStorageReport};
        use broomie_core::{CoreBackend, MockCoreBackend};

        let backend = MockCoreBackend::new();
        let mut state = GuiState::new(backend.profile(), backend.config());
        state.agent_storage = Some(AgentStorageReport {
            entries: vec![
                AgentStorageEntry {
                    id: "ag:5d".to_string(),
                    agent_name: "Codex".to_string(),
                    kind: AgentStorageKind::CodexLogs,
                    path: PathBuf::from("/tmp/codex-5d"),
                    size_bytes: 100,
                    item_count: 1,
                    age_days: 5,
                    safe_action_hint: "Trash".to_string(),
                    can_vacuum: false,
                    is_selected_by_default: true,
                    active_pids: Vec::new(),
                    guard_process_names: Vec::new(),
                },
                AgentStorageEntry {
                    id: "ag:15d".to_string(),
                    agent_name: "Cline".to_string(),
                    kind: AgentStorageKind::ClineCheckpoints,
                    path: PathBuf::from("/tmp/cline-15d"),
                    size_bytes: 200,
                    item_count: 2,
                    age_days: 15,
                    safe_action_hint: "Trash".to_string(),
                    can_vacuum: false,
                    is_selected_by_default: false,
                    active_pids: Vec::new(),
                    guard_process_names: Vec::new(),
                },
                AgentStorageEntry {
                    id: "ag:45d".to_string(),
                    agent_name: "Claude".to_string(),
                    kind: AgentStorageKind::ClaudeFileHistory,
                    path: PathBuf::from("/tmp/claude-45d"),
                    size_bytes: 400,
                    item_count: 3,
                    age_days: 45,
                    safe_action_hint: "Trash".to_string(),
                    can_vacuum: false,
                    is_selected_by_default: true,
                    active_pids: Vec::new(),
                    guard_process_names: Vec::new(),
                },
            ],
            total_bytes: 700,
            advisories: Vec::new(),
        });

        assert_eq!(state.sorted_agent_storage_entries().len(), 3);
        let c0 = state.cleaner_query_cache.recompute_count();
        assert_eq!(state.sorted_agent_storage_entries().len(), 3);
        assert_eq!(
            state.cleaner_query_cache.recompute_count(),
            c0,
            "repeat call with unchanged age filter must hit CleanerQueryCache"
        );

        state.agent_storage_age_filter = AgentStorageAgeFilter::Custom(15);
        let filtered_15 = state.sorted_agent_storage_entries();
        assert_eq!(filtered_15.len(), 2);
        assert_eq!(
            state.cleaner_query_cache.recompute_count(),
            c0 + 1,
            "changing agent_storage_age_filter must invalidate AgentStorageFilterKey"
        );
        assert!(filtered_15.iter().all(|e| e.age_days >= 15));

        state.agent_storage_age_filter = AgentStorageAgeFilter::Days30;
        let filtered_30 = state.sorted_agent_storage_entries();
        assert_eq!(filtered_30.len(), 1);
        assert_eq!(filtered_30[0].id, "ag:45d");

        // Pre-select ag:5d (outside >30d filter), then toggle_select_all_agent_storage
        // only selects/deselects ag:45d within the active filter.
        state.selected_agent_storage_ids.insert("ag:5d".to_string());
        assert!(!state.are_all_agent_storage_selected());
        state.toggle_select_all_agent_storage();
        assert!(state.are_all_agent_storage_selected());
        assert!(state.selected_agent_storage_ids.contains("ag:45d"));
        assert!(!state.selected_agent_storage_ids.contains("ag:15d"));
        assert!(state.selected_agent_storage_ids.contains("ag:5d"));

        state.toggle_select_all_agent_storage();
        assert!(!state.are_all_agent_storage_selected());
        assert!(!state.selected_agent_storage_ids.contains("ag:45d"));
        assert!(state.selected_agent_storage_ids.contains("ag:5d"));
    }

    #[test]
    fn rebuild_cleaner_cache_computes_max_bytes_for_filtered_items() {
        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        let mut i1 = test_item("c1", "Sys Small");
        i1.size_bytes = 500;
        let mut i2 = test_item("c2", "Browser Big");
        i2.category = CleanerCategory::Browser;
        i2.size_bytes = 4_096;
        let mut i3 = test_item("c3", "Sys Mid");
        i3.size_bytes = 1_024;
        state.scan_summary = Some(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![i1, i2, i3],
            total_bytes: 5_620,
            selected_bytes: 5_620,
            duration_ms: 1,
        });
        state.rebuild_cleaner_cache();
        assert_eq!(state.cached_cleaner_max_bytes, 4_096);

        state.cleaner_category_filter = CleanerCategoryFilter::System;
        state.rebuild_cleaner_cache();
        assert_eq!(state.cached_cleaner_max_bytes, 1_024);

        state.cleaner_category_filter = CleanerCategoryFilter::All;
        state.search_query = "no-such-item".to_string();
        state.rebuild_cleaner_cache();
        assert_eq!(state.cached_cleaner_max_bytes, 1);
    }
}
