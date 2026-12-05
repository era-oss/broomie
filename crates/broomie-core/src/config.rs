use broomie_cleaners::CleanerCategory;
pub use broomie_i18n::Language;
use broomie_platform::StandardPaths;
use serde::{Deserialize, Serialize};

use crate::error::BroomieError;

/// Scheduled opt-in auto-hygiene profile restricting automated runs to safe items within
/// specific categories and optional byte budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneProfile {
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub interval_hours: u64,
    pub categories: Vec<CleanerCategory>,
    pub max_bytes_per_run: Option<u64>,
    pub dry_run_only: bool,
}

/// Built-in opt-in auto-hygiene presets (all disabled by default until explicitly enabled).
pub fn default_hygiene_profiles() -> Vec<HygieneProfile> {
    vec![
        HygieneProfile {
            name: "daily-safe".to_string(),
            description: "Daily safe cleanup for system, browser, and app caches".to_string(),
            enabled: false,
            interval_hours: 24,
            categories: vec![
                CleanerCategory::System,
                CleanerCategory::Browser,
                CleanerCategory::App,
            ],
            max_bytes_per_run: None,
            dry_run_only: false,
        },
        HygieneProfile {
            name: "weekly-dev".to_string(),
            description:
                "Weekly safe cleanup for global dev toolchains, stale projects, and AI agent caches"
                    .to_string(),
            enabled: false,
            interval_hours: 168,
            categories: vec![
                CleanerCategory::DevGlobal,
                CleanerCategory::DevProject,
                CleanerCategory::AiAgent,
            ],
            max_bytes_per_run: None,
            dry_run_only: false,
        },
        HygieneProfile {
            name: "privacy-safe".to_string(),
            description: "Weekly safe cleanup for privacy and browser cache artifacts".to_string(),
            enabled: false,
            interval_hours: 168,
            categories: vec![CleanerCategory::Privacy, CleanerCategory::Browser],
            max_bytes_per_run: None,
            dry_run_only: false,
        },
    ]
}

/// Preset scan scope for cleaner discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanProfile {
    /// Fast scan covering system, browser, app, and privacy caches.
    Quick,
    /// Developer-focused scan covering global toolchains, AI agents, and `$HOME` project artifacts.
    Dev,
    /// Full scan across all cleaner categories and `$HOME` project artifacts.
    Deep,
}

/// Strategy used by [`crate::SafetyGuard`] to clean items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeletionMode {
    /// Simulate cleaning without mutating any files or running destructive commands.
    DryRun,
    /// Move files/directories to the OS Trash (default).
    Trash,
    /// Permanently unlink files/directories without using the OS Trash.
    Permanent,
    /// Overwrite regular file contents before unlinking.
    Shred,
}

/// Color theme preference for the TUI and GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeKind {
    Adaptive,
    #[serde(alias = "Light", alias = "light", alias = "studio_light")]
    StudioLight,
    Catppuccin,
    TokyoNight,
    Gruvbox,
    Dracula,
    Nord,
    HighContrast,
}

/// Icon rendering set for the TUI chrome, lists, and indicators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum IconSet {
    #[default]
    NerdFont,
    UnicodeSafe,
    Ascii,
}

/// Persistent user configuration loaded from `~/.config/broomie/config.toml`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BroomieConfig {
    /// Idle days threshold before a dev project artifact directory is classified as `[Stale]`.
    pub idle_days: u64,
    /// Glob patterns or path prefixes excluded from scans.
    pub excludes: Vec<String>,
    /// Domains preserved during domain-whitelisted browser privacy pruning.
    pub whitelist_domains: Vec<String>,
    /// UI color theme.
    pub theme: ThemeKind,
    /// UI language.
    pub lang: Language,
    /// TUI icon rendering set (`NerdFont`, `UnicodeSafe`, or `Ascii`).
    #[serde(default)]
    pub icon_set: IconSet,
    /// Default scan profile when none is specified.
    pub default_profile: ScanProfile,
    /// CPU threshold (%) above which a coding agent is classified as `Runaway`.
    pub runaway_cpu_percent: f32,
    /// Resident memory threshold (MiB) above which a coding agent is classified as `Runaway`.
    pub runaway_rss_mb: u64,
    /// Default interval (minutes) for the opt-in Junk Radar background timer.
    pub radar_interval_minutes: u64,
    /// Opt-in scheduled auto-hygiene profiles (all disabled by default).
    #[serde(default = "default_hygiene_profiles")]
    pub hygiene_profiles: Vec<HygieneProfile>,
    /// Whether Broomie is configured to start automatically with the OS user session.
    pub start_with_system: bool,
    /// Whether CLI/TUI/GUI frontends automatically start and attach to the on-demand daemon.
    pub daemon_auto_start: bool,
    /// Idle timeout (seconds) after which an on-demand daemon exits when no clients/jobs remain.
    pub daemon_idle_timeout_secs: u64,
    /// Whether the persistent daemon also embeds the read-only Sentinel watcher.
    pub daemon_embed_sentinel: bool,
    /// Whether closing the desktop GUI window minimizes to the system tray instead of quitting.
    #[serde(default)]
    pub minimize_to_tray: bool,
    /// Opt-in VirusTotal API v3 key for manual SHA-256 hash lookups (never logged in diagnostics).
    #[serde(default)]
    pub virustotal_api_key: Option<String>,
    /// Package names (`"ripgrep"`) or scoped specs (`"brew:ripgrep"`) pinned from universal upgrades.
    #[serde(default)]
    pub pinned_packages: Vec<String>,
    /// Minimum release age in days required by supply-chain cooldown policy (`0` disables cooldown).
    #[serde(default)]
    pub min_release_age_days: u32,
    /// Whether universal upgrades attempt a best-effort CoW snapshot before applying updates.
    #[serde(default)]
    pub pre_upgrade_snapshot: bool,
    /// Whether live per-process bandwidth sampling attempts optional packet probing (e.g. `CAP_NET_RAW`).
    #[serde(default)]
    pub enable_packet_bandwidth_probe: bool,
    /// Opt-in zero-copy Copy-on-Write recovery vault configuration (disabled by default).
    #[serde(default)]
    pub vault_config: broomie_recovery::VaultConfig,
    /// Context-aware scheduled Smart Care policy (disabled by default).
    #[serde(default)]
    pub smart_care_schedule: broomie_monitor::SmartCareSchedulePolicy,
    /// Whether the user has completed or skipped the GUI first-run onboarding wizard.
    #[serde(default)]
    pub onboarding_completed: bool,
}

impl std::fmt::Debug for BroomieConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_vt = self
            .virustotal_api_key
            .as_deref()
            .filter(|k| !k.trim().is_empty())
            .map(|_| "[REDACTED]");
        f.debug_struct("BroomieConfig")
            .field("idle_days", &self.idle_days)
            .field("excludes", &self.excludes)
            .field("whitelist_domains", &self.whitelist_domains)
            .field("theme", &self.theme)
            .field("lang", &self.lang)
            .field("icon_set", &self.icon_set)
            .field("default_profile", &self.default_profile)
            .field("runaway_cpu_percent", &self.runaway_cpu_percent)
            .field("runaway_rss_mb", &self.runaway_rss_mb)
            .field("radar_interval_minutes", &self.radar_interval_minutes)
            .field("hygiene_profiles", &self.hygiene_profiles)
            .field("start_with_system", &self.start_with_system)
            .field("daemon_auto_start", &self.daemon_auto_start)
            .field("daemon_idle_timeout_secs", &self.daemon_idle_timeout_secs)
            .field("daemon_embed_sentinel", &self.daemon_embed_sentinel)
            .field("minimize_to_tray", &self.minimize_to_tray)
            .field("virustotal_api_key", &redacted_vt)
            .field("pinned_packages", &self.pinned_packages)
            .field("min_release_age_days", &self.min_release_age_days)
            .field("pre_upgrade_snapshot", &self.pre_upgrade_snapshot)
            .field(
                "enable_packet_bandwidth_probe",
                &self.enable_packet_bandwidth_probe,
            )
            .field("vault_config", &self.vault_config)
            .field("smart_care_schedule", &self.smart_care_schedule)
            .field("onboarding_completed", &self.onboarding_completed)
            .finish()
    }
}

impl Default for BroomieConfig {
    fn default() -> Self {
        Self {
            idle_days: 14,
            excludes: Vec::new(),
            whitelist_domains: Vec::new(),
            theme: ThemeKind::Adaptive,
            lang: Language::En,
            icon_set: IconSet::NerdFont,
            default_profile: ScanProfile::Quick,
            runaway_cpu_percent: 90.0,
            runaway_rss_mb: 2048,
            radar_interval_minutes: 60,
            hygiene_profiles: default_hygiene_profiles(),
            start_with_system: false,
            daemon_auto_start: true,
            daemon_idle_timeout_secs: 300,
            daemon_embed_sentinel: false,
            minimize_to_tray: false,
            virustotal_api_key: None,
            pinned_packages: Vec::new(),
            min_release_age_days: 0,
            pre_upgrade_snapshot: false,
            enable_packet_bandwidth_probe: false,
            vault_config: broomie_recovery::VaultConfig::default(),
            smart_care_schedule: broomie_monitor::SmartCareSchedulePolicy::default(),
            onboarding_completed: false,
        }
    }
}

impl BroomieConfig {
    /// Loads configuration from `path`, returning defaults ONLY when `path` does not exist.
    ///
    /// Fails closed if `path` exists on disk (including unreadable files, directories, broken
    /// symlinks, or invalid TOML) so a corrupt configuration never silently drops user `excludes`
    /// or `whitelist_domains`.
    pub fn load_from(path: &std::path::Path) -> Result<Self, BroomieError> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(BroomieError::Io(err)),
        }
        let content = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&content)?)
    }

    /// Loads configuration from `paths.broomie_config_path()`, or returns defaults if absent.
    pub fn load_or_default(paths: &StandardPaths) -> Result<Self, BroomieError> {
        Self::load_from(&paths.broomie_config_path())
    }

    /// Persists this configuration to `paths.broomie_config_path()` atomically via temp file + rename.
    pub fn save(&self, paths: &StandardPaths) -> Result<(), BroomieError> {
        use std::io::Write;

        let cfg_path = paths.broomie_config_path();
        let parent = cfg_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;
        let serialized = toml::to_string_pretty(self)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(serialized.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&cfg_path).map_err(|e| e.error)?;
        Ok(())
    }
}
