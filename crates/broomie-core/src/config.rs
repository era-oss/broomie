use std::collections::BTreeMap;
use std::path::PathBuf;

use broomie_cleaners::CleanerCategory;
pub use broomie_i18n::Language;
use broomie_platform::StandardPaths;
use serde::{Deserialize, Serialize};

use crate::error::BroomieError;

fn default_true() -> bool {
    true
}

/// Built-in profile name for scheduled permanent developer cache hygiene sweeps.
pub const DEV_CACHE_SWEEP_PROFILE_NAME: &str = "dev-cache-sweep";

/// Default cadence (hours) for the opt-in Dev Cache Sweep schedule (Every 3 days).
pub const DEFAULT_DEV_CACHE_SWEEP_INTERVAL_HOURS: u64 = 72;

/// Default staleness threshold (days) for project build cache sweeps (`cargo sweep`, `.zig-cache`,
/// `.moon/cache`).
pub const DEFAULT_DEV_CACHE_SWEEP_STALE_DAYS: u64 = 7;

/// Standard schedule cadence presets (hours): Daily (`24h`), Every 3 days (`72h`), Weekly (`168h`).
pub const HYGIENE_CADENCE_HOURS: [u64; 3] = [24, 72, 168];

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
    /// When true, live execution permanently unlinks regenerable caches instead of moving them
    /// into the OS Trash (always enforced for `dev-cache-sweep`).
    #[serde(default)]
    pub permanent_delete: bool,
    /// Optional age threshold (in days) for stale project build sweeps (`cargo sweep`,
    /// `.zig-cache`, `.moon/cache`). Defaults to `7` days for `dev-cache-sweep`.
    #[serde(default)]
    pub stale_days: Option<u64>,
}

impl HygieneProfile {
    /// Returns `true` when this profile is the built-in Dev Cache Sweep preset.
    pub fn is_dev_cache_sweep(&self) -> bool {
        self.name == DEV_CACHE_SWEEP_PROFILE_NAME
    }

    /// Returns `true` when live runs permanently unlink caches rather than moving them to Trash.
    pub fn uses_permanent_delete(&self) -> bool {
        self.permanent_delete || self.is_dev_cache_sweep()
    }

    /// Resolves the [`DeletionMode`] enforced when executing this profile.
    pub fn effective_deletion_mode(&self, dry_run: bool) -> DeletionMode {
        if dry_run || self.dry_run_only {
            DeletionMode::DryRun
        } else if self.uses_permanent_delete() {
            DeletionMode::Permanent
        } else {
            DeletionMode::Trash
        }
    }

    /// Resolves the stale-project age threshold (days) for this profile.
    pub fn effective_stale_days(&self, fallback_idle_days: u64) -> u64 {
        self.stale_days
            .unwrap_or_else(|| {
                if self.is_dev_cache_sweep() {
                    DEFAULT_DEV_CACHE_SWEEP_STALE_DAYS
                } else {
                    fallback_idle_days
                }
            })
            .max(1)
    }
}

/// Returns the default `dev-cache-sweep` scheduled developer hygiene preset (disabled by default).
pub fn default_dev_cache_sweep_profile() -> HygieneProfile {
    HygieneProfile {
        name: DEV_CACHE_SWEEP_PROFILE_NAME.to_string(),
        description: "Periodic permanent sweep for mise prune, Go build cache, Rust incremental/cargo sweep, Zig/Moon caches & stale agent scratch (>24h)".to_string(),
        enabled: false,
        interval_hours: DEFAULT_DEV_CACHE_SWEEP_INTERVAL_HOURS,
        categories: vec![
            CleanerCategory::DevGlobal,
            CleanerCategory::DevProject,
            CleanerCategory::AiAgent,
        ],
        max_bytes_per_run: None,
        dry_run_only: false,
        permanent_delete: true,
        stale_days: Some(DEFAULT_DEV_CACHE_SWEEP_STALE_DAYS),
    }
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
            permanent_delete: false,
            stale_days: None,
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
            permanent_delete: false,
            stale_days: None,
        },
        HygieneProfile {
            name: "privacy-safe".to_string(),
            description: "Weekly safe cleanup for privacy and browser cache artifacts".to_string(),
            enabled: false,
            interval_hours: 168,
            categories: vec![CleanerCategory::Privacy, CleanerCategory::Browser],
            max_bytes_per_run: None,
            dry_run_only: false,
            permanent_delete: false,
            stale_days: None,
        },
        default_dev_cache_sweep_profile(),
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

/// Preferred authentication UX for privileged (elevated) operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ElevationPreference {
    /// Auto-skip prompts when an active `sudo -n` session exists; otherwise use the in-app masked
    /// password prompt when password elevation is supported, or native OS authentication.
    #[default]
    #[serde(alias = "auto")]
    Auto,
    /// Prefer Broomie's in-app masked password prompt (`sudo -S`) on Unix while still honoring an
    /// active `sudo -n` session; falls back to native OS prompt (UAC) on Windows.
    #[serde(alias = "in_app_password", alias = "password")]
    InAppPassword,
    /// Prefer the OS-native authentication dialog (`osascript` / Touch ID `pam_tid.so` on macOS,
    /// Polkit `pkexec` on Linux, Windows UAC).
    #[serde(alias = "native_prompt", alias = "native")]
    NativePrompt,
}

impl ElevationPreference {
    /// Returns `true` when this preference permits auto-skipping the prompt via an active `sudo -n` session.
    pub const fn allows_passwordless_sudo(self) -> bool {
        matches!(self, Self::Auto | Self::InAppPassword)
    }

    /// Cycles to the next preference variant.
    pub const fn next(self) -> Self {
        match self {
            Self::Auto => Self::InAppPassword,
            Self::InAppPassword => Self::NativePrompt,
            Self::NativePrompt => Self::Auto,
        }
    }

    /// Returns the short stable display identifier used in CLI/tests.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::InAppPassword => "in_app_password",
            Self::NativePrompt => "native_prompt",
        }
    }
}

/// Progressive disclosure mode controlling UI depth and advanced tooling visibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UiMode {
    /// Clean, approachable default focused on core cleaning, storage, and safe recovery.
    #[default]
    #[serde(alias = "standard")]
    Standard,
    /// Full expert mode unlocking deep forensics, shred, scripting, network/daemon tuning.
    #[serde(alias = "power")]
    Power,
}

impl UiMode {
    /// Returns `true` when Power mode is active.
    #[must_use]
    pub const fn is_power(self) -> bool {
        matches!(self, Self::Power)
    }

    /// Toggles between [`UiMode::Standard`] and [`UiMode::Power`].
    #[must_use]
    pub const fn toggle(self) -> Self {
        match self {
            Self::Standard => Self::Power,
            Self::Power => Self::Standard,
        }
    }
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
    /// Progressive disclosure mode (`Standard` or `Power`).
    #[serde(default)]
    pub ui_mode: UiMode,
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
    /// Preferred authentication flow for elevated operations (`Auto`, `InAppPassword`, `NativePrompt`).
    #[serde(default)]
    pub elevation_preference: ElevationPreference,
    /// Whether GUI and TUI automatically check GitHub Releases for updates on startup.
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    /// Normalized release version (e.g. `"0.10.0"`) explicitly skipped by the user in update popups.
    #[serde(default)]
    pub skipped_update_version: Option<String>,
    /// User-configured shell-free custom disk action hooks (`%p`, `%f`, `%d` placeholders).
    #[serde(default)]
    pub custom_disk_hooks: Vec<CustomDiskActionHook>,
    /// Adaptive learning preferences for Media Dupes 2.0 smart selection.
    #[serde(default)]
    pub media_selection_learning: MediaSelectionLearningConfig,
    /// Opt-in flag enabling privileged `broomie-helper` system service IPC.
    #[serde(default)]
    pub helper_opt_in_enabled: bool,
    /// Enable automatic Agent Flight Recorder CoW checkpoints for high-autonomy agents.
    #[serde(default)]
    pub agent_flight_recorder_enabled: bool,
    /// Enable MCP Runtime Firewall behavioral monitoring.
    #[serde(default = "default_true")]
    pub mcp_firewall_enabled: bool,
    /// Number of latest SDK versions retained per provider by SDK Retention cleaner.
    #[serde(default = "default_keep_latest_sdk_count")]
    pub keep_latest_sdk_count: usize,
    /// Enable the compact system-tray popover overview.
    #[serde(default = "default_true")]
    pub tray_popover_enabled: bool,
    /// Enable the optional floating mini telemetry widget.
    #[serde(default)]
    pub tray_floating_widget_enabled: bool,
    /// Suppress non-critical network anomaly notifications during silent/focus mode.
    #[serde(default)]
    pub network_silent_mode: bool,
    /// Enable Network Time Machine 60-second SQLite flow rollups.
    #[serde(default = "default_true")]
    pub network_time_machine_enabled: bool,
    /// Optional local MaxMind MMDB path for offline ASN/Country lookups.
    #[serde(default)]
    pub geoip_mmdb_path: Option<PathBuf>,
    /// Optional local Winapp2.ini community cleaner pack path.
    #[serde(default)]
    pub winapp2_ini_path: Option<PathBuf>,
    /// ProBalance adaptive CPU/nice restraint policy.
    #[serde(default)]
    pub probalance_policy: broomie_monitor::ProBalancePolicy,
    /// Opt-in flag allowing public IP change trigger rules (disabled/zero-network by default).
    #[serde(default)]
    pub public_ip_trigger_opt_in: bool,
    /// Opt-in flag allowing ExplainEntity AI fallback via local Ollama or BYOK API.
    #[serde(default)]
    pub explainer_ai_opt_in: bool,
    /// Optional local Ollama HTTP endpoint for plain-English AI fallback.
    #[serde(default)]
    pub explainer_ollama_endpoint: Option<String>,
    /// Optional BYOK OpenAI-compatible API key for plain-English AI fallback.
    #[serde(default)]
    pub explainer_byok_api_key: Option<String>,
    /// Optional local NSRL `BNSRLB01` Bloom filter path for skipping known-good files in recovery.
    #[serde(default)]
    pub nsrl_bloom_path: Option<PathBuf>,
    /// Optional drive temperature threshold (`°C`) pausing `ddrescue` imaging (default `55°C`).
    #[serde(default)]
    pub ddrescue_thermal_pause_celsius: Option<i32>,
    /// Optional opt-in Prometheus `/metrics` HTTP bind address (e.g. `":9100"` -> `127.0.0.1:9100`).
    #[serde(default)]
    pub prometheus_bind: Option<String>,
}

fn default_keep_latest_sdk_count() -> usize {
    2
}

/// User-configured shell-free custom action hook for Space Lens targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomDiskActionHook {
    pub id: String,
    pub label: String,
    pub command_template: String,
    #[serde(default)]
    pub dry_run_supported: bool,
}

/// Persisted adaptive learning state for Media Dupes 2.0 smart selection rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaSelectionLearningConfig {
    #[serde(default)]
    pub override_counts: BTreeMap<String, u32>,
    #[serde(default)]
    pub preferred_strategy: Option<String>,
    #[serde(default)]
    pub path_priority: Vec<String>,
}

impl std::fmt::Debug for BroomieConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_vt = self
            .virustotal_api_key
            .as_deref()
            .filter(|k| !k.trim().is_empty())
            .map(|_| "[REDACTED]");
        let redacted_byok = self
            .explainer_byok_api_key
            .as_deref()
            .filter(|k| !k.trim().is_empty())
            .map(|_| "[REDACTED]");
        f.debug_struct("BroomieConfig")
            .field("idle_days", &self.idle_days)
            .field("excludes", &self.excludes)
            .field("whitelist_domains", &self.whitelist_domains)
            .field("theme", &self.theme)
            .field("lang", &self.lang)
            .field("ui_mode", &self.ui_mode)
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
            .field("elevation_preference", &self.elevation_preference)
            .field("auto_check_updates", &self.auto_check_updates)
            .field("skipped_update_version", &self.skipped_update_version)
            .field("custom_disk_hooks", &self.custom_disk_hooks)
            .field("media_selection_learning", &self.media_selection_learning)
            .field("helper_opt_in_enabled", &self.helper_opt_in_enabled)
            .field(
                "agent_flight_recorder_enabled",
                &self.agent_flight_recorder_enabled,
            )
            .field("mcp_firewall_enabled", &self.mcp_firewall_enabled)
            .field("keep_latest_sdk_count", &self.keep_latest_sdk_count)
            .field("tray_popover_enabled", &self.tray_popover_enabled)
            .field(
                "tray_floating_widget_enabled",
                &self.tray_floating_widget_enabled,
            )
            .field("network_silent_mode", &self.network_silent_mode)
            .field(
                "network_time_machine_enabled",
                &self.network_time_machine_enabled,
            )
            .field("geoip_mmdb_path", &self.geoip_mmdb_path)
            .field("winapp2_ini_path", &self.winapp2_ini_path)
            .field("probalance_policy", &self.probalance_policy)
            .field("public_ip_trigger_opt_in", &self.public_ip_trigger_opt_in)
            .field("explainer_ai_opt_in", &self.explainer_ai_opt_in)
            .field("explainer_ollama_endpoint", &self.explainer_ollama_endpoint)
            .field("explainer_byok_api_key", &redacted_byok)
            .field("nsrl_bloom_path", &self.nsrl_bloom_path)
            .field(
                "ddrescue_thermal_pause_celsius",
                &self.ddrescue_thermal_pause_celsius,
            )
            .field("prometheus_bind", &self.prometheus_bind)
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
            ui_mode: UiMode::default(),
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
            elevation_preference: ElevationPreference::default(),
            auto_check_updates: true,
            skipped_update_version: None,
            custom_disk_hooks: Vec::new(),
            media_selection_learning: MediaSelectionLearningConfig::default(),
            helper_opt_in_enabled: false,
            agent_flight_recorder_enabled: false,
            mcp_firewall_enabled: true,
            keep_latest_sdk_count: default_keep_latest_sdk_count(),
            tray_popover_enabled: true,
            tray_floating_widget_enabled: false,
            network_silent_mode: false,
            network_time_machine_enabled: true,
            geoip_mmdb_path: None,
            winapp2_ini_path: None,
            probalance_policy: broomie_monitor::ProBalancePolicy::default(),
            public_ip_trigger_opt_in: false,
            explainer_ai_opt_in: false,
            explainer_ollama_endpoint: None,
            explainer_byok_api_key: None,
            nsrl_bloom_path: None,
            ddrescue_thermal_pause_celsius: None,
            prometheus_bind: None,
        }
    }
}

impl BroomieConfig {
    /// Ensures newly introduced built-in hygiene presets (such as `dev-cache-sweep`) are present
    /// in legacy configs loaded from older Broomie versions without altering custom test lists.
    pub fn ensure_builtin_hygiene_profiles(&mut self) {
        if self.hygiene_profiles.is_empty() {
            self.hygiene_profiles = default_hygiene_profiles();
            return;
        }
        let has_legacy_builtin = self.hygiene_profiles.iter().any(|p| {
            matches!(
                p.name.as_str(),
                "daily-safe" | "weekly-dev" | "privacy-safe"
            )
        });
        if has_legacy_builtin
            && !self
                .hygiene_profiles
                .iter()
                .any(|p| p.name == DEV_CACHE_SWEEP_PROFILE_NAME)
        {
            self.hygiene_profiles
                .push(default_dev_cache_sweep_profile());
        }
        for profile in &mut self.hygiene_profiles {
            if profile.is_dev_cache_sweep() {
                profile.permanent_delete = true;
                if profile.stale_days.is_none() {
                    profile.stale_days = Some(DEFAULT_DEV_CACHE_SWEEP_STALE_DAYS);
                }
            }
        }
    }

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
        let mut cfg: Self = toml::from_str(&content)?;
        cfg.ensure_builtin_hygiene_profiles();
        Ok(cfg)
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

    /// Returns `true` when `version` matches [`Self::skipped_update_version`] (ignoring leading `v`).
    #[must_use]
    pub fn is_update_version_skipped(&self, version: &str) -> bool {
        let norm = crate::update::strip_v_prefix(version);
        !norm.is_empty()
            && self
                .skipped_update_version
                .as_deref()
                .is_some_and(|s| crate::update::strip_v_prefix(s).eq_ignore_ascii_case(norm))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_mode_defaults_to_standard_for_legacy_toml_and_roundtrips_power() {
        let legacy: BroomieConfig =
            toml::from_str("idle_days = 21\ntheme = \"Nord\"\n").expect("parse legacy config");
        assert_eq!(legacy.ui_mode, UiMode::Standard);
        assert!(!legacy.ui_mode.is_power());
        assert_eq!(legacy.ui_mode.toggle(), UiMode::Power);
        assert_eq!(legacy.ui_mode.toggle().toggle(), UiMode::Standard);

        let alias_power: BroomieConfig =
            toml::from_str("ui_mode = \"power\"\n").expect("parse lowercase power alias");
        assert_eq!(alias_power.ui_mode, UiMode::Power);
        assert!(alias_power.ui_mode.is_power());

        let mut cfg = BroomieConfig {
            ui_mode: UiMode::Power,
            ..BroomieConfig::default()
        };
        let serialized = toml::to_string_pretty(&cfg).expect("serialize config");
        assert!(serialized.contains("ui_mode = \"Power\""));
        let decoded: BroomieConfig = toml::from_str(&serialized).expect("roundtrip config");
        assert_eq!(decoded.ui_mode, UiMode::Power);

        cfg.ui_mode = cfg.ui_mode.toggle();
        assert_eq!(cfg.ui_mode, UiMode::Standard);
    }
}
