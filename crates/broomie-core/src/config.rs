use std::collections::BTreeMap;
use std::path::PathBuf;

use broomie_cleaners::CleanerCategory;
use broomie_platform::{KeychainBackend, OsKeychainBackend, PlatformError, StandardPaths};
pub use broomie_platform::{Language, detect_system_language};
use serde::{Deserialize, Serialize};

/// Keychain service identifier used for persisted API credentials.
pub const BROOMIE_KEYCHAIN_SERVICE: &str = "broomie";
/// Keychain account identifier for the VirusTotal v3 API key.
pub const KEYCHAIN_ACCOUNT_VIRUSTOTAL: &str = "virustotal_api_key";
/// Keychain account identifier for the opt-in BYOK AI explainer API key.
pub const KEYCHAIN_ACCOUNT_EXPLAINER_BYOK: &str = "explainer_byok_api_key";
/// Keychain account identifier for the daemon-hosted Prometheus Bearer token.
pub const KEYCHAIN_ACCOUNT_PROMETHEUS_BEARER: &str = "prometheus_bearer_token";
/// Keychain account identifier for the opt-in OTLP/HTTP exporter auth header value.
pub const KEYCHAIN_ACCOUNT_OTLP_AUTH_TOKEN: &str = "otlp_auth_token";

/// Default environment variable consulted for the Prometheus Bearer token when unset in Keychain.
pub const DEFAULT_PROMETHEUS_BEARER_ENV: &str = "BROOMIE_PROMETHEUS_BEARER_TOKEN";
/// Default environment variable consulted for the OTLP/HTTP auth token when unset in Keychain.
pub const DEFAULT_OTLP_AUTH_ENV: &str = "BROOMIE_OTLP_AUTH_TOKEN";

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

/// Default local hour (`0..=23`) when switching a hygiene profile to fixed-time scheduling (`03:00`).
pub const HYGIENE_DEFAULT_RUN_HOUR: u8 = 3;

/// Default ISO weekday (`1 = Mon .. 7 = Sun`) for fixed-time weekly schedules (`1 = Monday`).
pub const HYGIENE_DEFAULT_RUN_WEEKDAY: u8 = 1;

/// Categories that scheduled auto-hygiene profiles may include. Every profile remains
/// strictly limited to `RiskLevel::Safe`, non-elevated, non-active items at run time.
pub const HYGIENE_SCHEDULE_CATEGORIES: [CleanerCategory; 7] = [
    CleanerCategory::System,
    CleanerCategory::Browser,
    CleanerCategory::App,
    CleanerCategory::DevGlobal,
    CleanerCategory::DevProject,
    CleanerCategory::Privacy,
    CleanerCategory::AiAgent,
];

/// Returns `true` when `category` is supported by scheduled auto-hygiene profiles.
#[must_use]
pub fn is_hygiene_schedule_category(category: CleanerCategory) -> bool {
    HYGIENE_SCHEDULE_CATEGORIES.contains(&category)
}

/// Normalizes a user-supplied category selection into canonical order without duplicates.
/// Rejects empty selections and unsupported categories (`Remnant`, `Duplicate`, `Disk`).
pub fn normalize_hygiene_categories(
    categories: &[CleanerCategory],
) -> Result<Vec<CleanerCategory>, crate::error::BroomieError> {
    if categories
        .iter()
        .any(|cat| !is_hygiene_schedule_category(*cat))
    {
        return Err(crate::error::BroomieError::Other(
            "auto-hygiene only supports safe data categories (System, Browser, App, DevGlobal, DevProject, Privacy, AiAgent)".to_string(),
        ));
    }
    let normalized: Vec<CleanerCategory> = HYGIENE_SCHEDULE_CATEGORIES
        .into_iter()
        .filter(|cat| categories.contains(cat))
        .collect();
    if normalized.is_empty() {
        return Err(crate::error::BroomieError::Other(
            "auto-hygiene profile must include at least one safe category".to_string(),
        ));
    }
    Ok(normalized)
}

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
    /// Optional fixed local hour (`0..=23`) when the scheduled profile runs.
    /// `None` uses relative interval scheduling (`interval_hours` from boot/last run).
    #[serde(default)]
    pub run_hour: Option<u8>,
    /// Optional ISO weekday (`1 = Mon .. 7 = Sun`) used when `run_hour.is_some()` and
    /// `interval_hours >= 168` (Weekly). Defaults to `1` (Monday).
    #[serde(default)]
    pub run_weekday: Option<u8>,
}

impl HygieneProfile {
    /// Returns `true` when this profile is the built-in Dev Cache Sweep preset.
    pub fn is_dev_cache_sweep(&self) -> bool {
        self.name == DEV_CACHE_SWEEP_PROFILE_NAME
    }

    /// Returns `true` when this profile exposes the stale build age (`stale_days`) control.
    pub fn supports_stale_days(&self) -> bool {
        self.is_dev_cache_sweep() || self.name == "weekly-dev"
    }

    /// Returns the normalized fixed local hour (`0..=23`) if configured.
    pub fn normalized_run_hour(&self) -> Option<u8> {
        self.run_hour.map(|h| h % 24)
    }

    /// Returns the normalized ISO weekday (`1 = Mon .. 7 = Sun`) if configured.
    pub fn normalized_run_weekday(&self) -> Option<u8> {
        self.run_weekday.map(|d| d.clamp(1, 7))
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
        description: "Periodic permanent sweep for mise prune, Go build cache, Zig/Moon/Nx/Turbo caches & stale agent scratch (>24h)".to_string(),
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
        run_hour: None,
        run_weekday: None,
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
            run_hour: None,
            run_weekday: None,
        },
        HygieneProfile {
            name: "weekly-dev".to_string(),
            description:
                "Weekly permanent cleanup for global dev toolchains, stale projects, and AI agent caches"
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
            permanent_delete: true,
            stale_days: None,
            run_hour: None,
            run_weekday: None,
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
            run_hour: None,
            run_weekday: None,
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

/// First-run persona preset chosen in the GUI onboarding wizard.
///
/// Presets only tune presentation defaults (UI depth, landing section, recipe ordering); they never
/// enable destructive behavior or change safety guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingPersona {
    /// Developer workstation: dev caches, Docker, toolchains and Git hygiene first.
    Developer,
    /// AI operations: coding agents, MCP security and model storage first.
    AiOps,
    /// Homelab operator: fleet, SMART health, remote hosts and automation first.
    Homelab,
    /// Every tool visible (Power mode) with the full dashboard.
    Full,
}

impl OnboardingPersona {
    /// All persona presets in display order.
    pub const ALL: [Self; 4] = [Self::Developer, Self::AiOps, Self::Homelab, Self::Full];

    /// Stable snake_case slug used in keys and config.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Developer => "developer",
            Self::AiOps => "ai_ops",
            Self::Homelab => "homelab",
            Self::Full => "full",
        }
    }

    /// UI depth applied when the persona is chosen.
    #[must_use]
    pub const fn ui_mode(self) -> UiMode {
        match self {
            Self::Developer | Self::AiOps => UiMode::Standard,
            Self::Homelab | Self::Full => UiMode::Power,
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
    /// Opt-in VirusTotal API v3 key for manual SHA-256 hash lookups (stored in OS keychain; never written to `config.toml` or logged in diagnostics).
    #[serde(default, skip_serializing)]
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
    /// Legacy onboarding flag (pre-v1.7). Still honored so existing GUI users are not re-prompted.
    #[serde(default)]
    pub onboarding_completed: bool,
    /// Whether the user explicitly completed or skipped the GUI onboarding wizard.
    ///
    /// Tracked separately from the mere existence of `config.toml` so a config created first by the
    /// CLI or TUI never silently suppresses the GUI welcome flow.
    #[serde(default)]
    pub gui_onboarding_completed: bool,
    /// Persona preset chosen during GUI onboarding (`None` until chosen).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onboarding_persona: Option<OnboardingPersona>,
    /// Preferred authentication flow for elevated operations (`Auto`, `InAppPassword`, `NativePrompt`).
    #[serde(default)]
    pub elevation_preference: ElevationPreference,
    /// Whether GUI and TUI automatically check GitHub Releases for updates on startup.
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    /// Normalized release version (e.g. `"0.10.0"`) explicitly skipped by the user in update popups.
    #[serde(default)]
    pub skipped_update_version: Option<String>,
    /// Per-package versions skipped via "Skip this version" (`"manager:name"` -> `"version"`).
    #[serde(default)]
    pub skipped_package_versions: BTreeMap<String, String>,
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
    /// Modular menu bar / system tray telemetry configuration inspired by `exelban/stats`.
    #[serde(default)]
    pub menubar_stats: crate::menubar_stats::MenuBarStatsConfig,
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
    /// Auto-trim `Winapp2.ini` rules to applications detected on this host (`winapp2ool`-style).
    #[serde(default = "default_true")]
    pub winapp2_trim_installed: bool,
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
    /// Optional BYOK OpenAI-compatible API key for plain-English AI fallback (stored in OS keychain; never written to `config.toml`).
    #[serde(default, skip_serializing)]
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
    /// Opt-in outbound push notification sinks for daemon triggers, sentinel, SMART pre-fail, and job alerts.
    #[serde(default)]
    pub alert_sinks: Vec<broomie_monitor::AlertSinkConfig>,
    /// Explicit private/loopback/Tailscale CIDRs allowed for LAN homelab alert sinks (empty = strict public-only SSRF blocking).
    #[serde(default)]
    pub allowed_private_cidrs: Vec<String>,
    /// Policy governing unified pre-mutation copy-on-write / volume snapshots before mutations.
    #[serde(default)]
    pub pre_mutation_policy: crate::pre_mutation::PreMutationSnapshotPolicy,
    /// Multi-protocol BYOK and local LLM profile settings (API keys stored strictly in OS keychain).
    #[serde(default)]
    pub llm: crate::llm::LlmConfig,
    /// Release stream checked by self-update discovery (`Stable` vs `Beta`).
    #[serde(default)]
    pub update_channel: crate::update::UpdateChannel,
    /// Two-Tier coding agent workspace quota policy (default: generate signed proposal + alert, zero auto-delete).
    #[serde(default)]
    pub agent_quota_policy: broomie_monitor::AgentQuotaPolicy,
    /// Enable background Agent Quota Guard checks during `--headless` daemon ticks (`true` by default).
    #[serde(default = "default_true")]
    pub agent_quota_guard_enabled: bool,
    /// Daemon-hosted authenticated Prometheus `/metrics` configuration (`enabled: false` by default).
    #[serde(default)]
    pub prometheus: PrometheusDaemonConfig,
    /// Opt-in OTLP/HTTP JSON metrics exporter configuration (`enabled: false` by default).
    #[serde(default)]
    pub otlp: OtlpDaemonConfig,
    /// Optional explicit path to `fleet.toml` (defaults to `~/.config/broomie/fleet.toml`).
    #[serde(default)]
    pub fleet_inventory_path: Option<PathBuf>,
}

fn default_prometheus_daemon_bind() -> String {
    "127.0.0.1:9464".to_string()
}

fn default_otlp_service_name() -> String {
    "broomie-monitor".to_string()
}

fn default_otlp_push_interval_secs() -> u64 {
    60
}

/// Configuration for the daemon-hosted read-only Prometheus `/metrics` server (`M4`).
///
/// Bearer tokens are NEVER stored in `config.toml` or logged; they are resolved strictly from
/// environment variables or the OS keychain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrometheusDaemonConfig {
    /// Master enable switch (`false` by default).
    #[serde(default)]
    pub enabled: bool,
    /// Bind address specification (default `"127.0.0.1:9464"`).
    #[serde(default = "default_prometheus_daemon_bind")]
    pub bind: String,
    /// Rejects non-loopback binds unless a non-empty Bearer token is resolved (`true` by default).
    #[serde(default = "default_true")]
    pub require_auth_on_non_loopback: bool,
    /// Optional environment variable name holding the Bearer token (defaults to `BROOMIE_PROMETHEUS_BEARER_TOKEN`).
    #[serde(default)]
    pub bearer_token_env: Option<String>,
}

impl Default for PrometheusDaemonConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: default_prometheus_daemon_bind(),
            require_auth_on_non_loopback: true,
            bearer_token_env: None,
        }
    }
}

impl PrometheusDaemonConfig {
    /// Resolves the Prometheus Bearer token from env var or OS keychain (never plaintext config).
    #[must_use]
    pub fn resolve_bearer_token(
        &self,
        keychain: &dyn KeychainBackend,
    ) -> Option<broomie_monitor::ZeroizingString> {
        let env_name = self
            .bearer_token_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_PROMETHEUS_BEARER_ENV);
        if let Ok(val) = std::env::var(env_name)
            && !val.trim().is_empty()
        {
            return Some(broomie_monitor::ZeroizingString::new(
                val.trim().to_string(),
            ));
        }
        if keychain.is_available()
            && let Ok(Some(secret)) =
                keychain.get_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_PROMETHEUS_BEARER)
            && !secret.trim().is_empty()
        {
            return Some(broomie_monitor::ZeroizingString::new(
                secret.trim().to_string(),
            ));
        }
        None
    }
}

/// Configuration for the opt-in OTLP/HTTP JSON metrics pusher (`M4`).
///
/// Strictly disabled by default (`enabled: false`), performing zero network requests unless
/// explicitly opted in. Auth tokens are read from env or OS keychain, never serialized to TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpDaemonConfig {
    /// Master opt-in switch (`false` by default).
    #[serde(default)]
    pub enabled: bool,
    /// Full OTLP/HTTP metrics endpoint URL (e.g. `"https://otel.example.com/v1/metrics"`).
    #[serde(default)]
    pub endpoint: String,
    /// `service.name` resource attribute (`"broomie-monitor"` by default).
    #[serde(default = "default_otlp_service_name")]
    pub service_name: String,
    /// Require `https://` URLs (`true` by default).
    #[serde(default = "default_true")]
    pub https_only: bool,
    /// Explicit private/loopback/Tailscale CIDRs allowed for homelab OTLP collectors.
    #[serde(default)]
    pub allowed_private_cidrs: Vec<String>,
    /// Periodic push cadence in seconds when running in `--headless` daemon mode (default `60`).
    #[serde(default = "default_otlp_push_interval_secs")]
    pub push_interval_secs: u64,
    /// Optional auth header name (e.g. `"Authorization"` or `"X-API-Key"`).
    #[serde(default)]
    pub auth_header_name: Option<String>,
    /// Optional env var name holding the OTLP auth token (defaults to `BROOMIE_OTLP_AUTH_TOKEN`).
    #[serde(default)]
    pub auth_token_env: Option<String>,
}

impl Default for OtlpDaemonConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            service_name: default_otlp_service_name(),
            https_only: true,
            allowed_private_cidrs: Vec::new(),
            push_interval_secs: default_otlp_push_interval_secs(),
            auth_header_name: None,
            auth_token_env: None,
        }
    }
}

impl OtlpDaemonConfig {
    /// Resolves the optional OTLP auth header from env var or OS keychain (never plaintext config).
    #[cfg(feature = "http-client")]
    #[must_use]
    pub fn resolve_auth_header(
        &self,
        keychain: &dyn KeychainBackend,
    ) -> Option<broomie_monitor::OtlpHeader> {
        let header_name = self
            .auth_header_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Authorization");
        let env_name = self
            .auth_token_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_OTLP_AUTH_ENV);
        if let Ok(val) = std::env::var(env_name)
            && !val.trim().is_empty()
        {
            return Some(broomie_monitor::OtlpHeader::new(
                header_name,
                val.trim().to_string(),
            ));
        }
        if keychain.is_available()
            && let Ok(Some(secret)) =
                keychain.get_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_OTLP_AUTH_TOKEN)
            && !secret.trim().is_empty()
        {
            return Some(broomie_monitor::OtlpHeader::new(
                header_name,
                secret.trim().to_string(),
            ));
        }
        None
    }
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
            .field("gui_onboarding_completed", &self.gui_onboarding_completed)
            .field("onboarding_persona", &self.onboarding_persona)
            .field("elevation_preference", &self.elevation_preference)
            .field("auto_check_updates", &self.auto_check_updates)
            .field("skipped_update_version", &self.skipped_update_version)
            .field("skipped_package_versions", &self.skipped_package_versions)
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
            .field("menubar_stats", &self.menubar_stats)
            .field("network_silent_mode", &self.network_silent_mode)
            .field(
                "network_time_machine_enabled",
                &self.network_time_machine_enabled,
            )
            .field("geoip_mmdb_path", &self.geoip_mmdb_path)
            .field("winapp2_ini_path", &self.winapp2_ini_path)
            .field("winapp2_trim_installed", &self.winapp2_trim_installed)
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
            .field(
                "alert_sinks",
                &format!("[{} configured sink(s)]", self.alert_sinks.len()),
            )
            .field("allowed_private_cidrs", &self.allowed_private_cidrs)
            .field("pre_mutation_policy", &self.pre_mutation_policy)
            .field("llm", &self.llm)
            .field("update_channel", &self.update_channel)
            .field("agent_quota_policy", &self.agent_quota_policy)
            .field("agent_quota_guard_enabled", &self.agent_quota_guard_enabled)
            .field("prometheus", &self.prometheus)
            .field("otlp", &self.otlp)
            .field("fleet_inventory_path", &self.fleet_inventory_path)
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
            gui_onboarding_completed: false,
            onboarding_persona: None,
            elevation_preference: ElevationPreference::default(),
            auto_check_updates: true,
            skipped_update_version: None,
            skipped_package_versions: BTreeMap::new(),
            custom_disk_hooks: Vec::new(),
            media_selection_learning: MediaSelectionLearningConfig::default(),
            helper_opt_in_enabled: false,
            agent_flight_recorder_enabled: false,
            mcp_firewall_enabled: true,
            keep_latest_sdk_count: default_keep_latest_sdk_count(),
            tray_popover_enabled: true,
            tray_floating_widget_enabled: false,
            menubar_stats: crate::menubar_stats::MenuBarStatsConfig::default(),
            network_silent_mode: false,
            network_time_machine_enabled: true,
            geoip_mmdb_path: None,
            winapp2_ini_path: None,
            winapp2_trim_installed: true,
            probalance_policy: broomie_monitor::ProBalancePolicy::default(),
            public_ip_trigger_opt_in: false,
            explainer_ai_opt_in: false,
            explainer_ollama_endpoint: None,
            explainer_byok_api_key: None,
            nsrl_bloom_path: None,
            ddrescue_thermal_pause_celsius: None,
            prometheus_bind: None,
            alert_sinks: Vec::new(),
            allowed_private_cidrs: Vec::new(),
            pre_mutation_policy: crate::pre_mutation::PreMutationSnapshotPolicy::default(),
            llm: crate::llm::LlmConfig::default(),
            update_channel: crate::update::UpdateChannel::default(),
            agent_quota_policy: broomie_monitor::AgentQuotaPolicy::default(),
            agent_quota_guard_enabled: true,
            prometheus: PrometheusDaemonConfig::default(),
            otlp: OtlpDaemonConfig::default(),
            fleet_inventory_path: None,
        }
    }
}

impl BroomieConfig {
    /// Returns default configuration with [`Self::lang`] initialized from the host OS/environment locale.
    #[must_use]
    pub fn default_with_detected_language() -> Self {
        Self {
            lang: detect_system_language(),
            ..Self::default()
        }
    }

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
        Self::load_from_with_keychain(path, &UnavailableKeychainBackend, false)
    }

    /// Loads configuration from `path` using an explicit [`KeychainBackend`], automatically
    /// migrating legacy plaintext API secrets out of `config.toml` into the keychain when
    /// `allow_migration_write` is `true` (creating a `0o600` backup and scrubbing `config.toml`).
    pub fn load_from_with_keychain(
        path: &std::path::Path,
        keychain: &dyn KeychainBackend,
        allow_migration_write: bool,
    ) -> Result<Self, BroomieError> {
        Self::load_from_with_keychain_and_locale(
            path,
            keychain,
            allow_migration_write,
            detect_system_language,
        )
    }

    fn load_from_with_keychain_and_locale<F>(
        path: &std::path::Path,
        keychain: &dyn KeychainBackend,
        allow_migration_write: bool,
        detect_locale: F,
    ) -> Result<Self, BroomieError>
    where
        F: FnOnce() -> Language,
    {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut cfg = Self {
                    lang: detect_locale(),
                    ..Self::default()
                };
                hydrate_secrets_from_keychain(&mut cfg, keychain);
                return Ok(cfg);
            }
            Err(err) => return Err(BroomieError::Io(err)),
        }
        let content = std::fs::read_to_string(path)?;
        let mut cfg: Self = toml::from_str(&content)?;
        cfg.ensure_builtin_hygiene_profiles();

        let raw_table = toml::from_str::<toml::Table>(&content).ok();
        if !raw_table.as_ref().is_some_and(|t| t.contains_key("lang")) {
            cfg.lang = detect_locale();
        }

        let legacy_vt = normalized_secret_opt(cfg.virustotal_api_key.as_deref());
        let legacy_byok = normalized_secret_opt(cfg.explainer_byok_api_key.as_deref());
        let raw_has_secret_keys = raw_table.as_ref().is_some_and(|table| {
            table.contains_key(KEYCHAIN_ACCOUNT_VIRUSTOTAL)
                || table.contains_key(KEYCHAIN_ACCOUNT_EXPLAINER_BYOK)
        });

        if allow_migration_write && (legacy_vt.is_some() || legacy_byok.is_some()) {
            if keychain.is_available() {
                match migrate_legacy_secrets_to_keychain(
                    keychain,
                    legacy_vt.as_deref(),
                    legacy_byok.as_deref(),
                ) {
                    Ok(()) => {
                        if let Err(err) = backup_and_scrub_config_toml(path, &content, &cfg) {
                            tracing::warn!(
                                ?path,
                                %err,
                                "secrets migrated to OS keychain, but failed scrubbing legacy config.toml"
                            );
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            ?path,
                            %err,
                            "OS keychain unavailable or failed while migrating config.toml secrets; preserving legacy config.toml"
                        );
                    }
                }
            } else {
                tracing::debug!(
                    ?path,
                    "OS keychain unavailable during startup; keeping legacy config.toml secrets until keychain becomes available"
                );
            }
        } else if allow_migration_write
            && raw_has_secret_keys
            && let Err(err) = backup_and_scrub_config_toml(path, &content, &cfg)
        {
            tracing::debug!(?path, %err, "failed scrubbing empty secret fields from config.toml");
        }

        cfg.virustotal_api_key = legacy_vt;
        cfg.explainer_byok_api_key = legacy_byok;
        hydrate_secrets_from_keychain(&mut cfg, keychain);
        if let Err(err) =
            crate::llm::migrate_legacy_explainer_to_llm(&mut cfg, keychain, allow_migration_write)
        {
            tracing::debug!(%err, "failed migrating legacy explainer configuration to llm profiles");
        }
        Ok(cfg)
    }

    /// Loads configuration from `paths.broomie_config_path()`, performing 1-time secret migration
    /// into [`OsKeychainBackend`] on real user home directories.
    pub fn load_or_default(paths: &StandardPaths) -> Result<Self, BroomieError> {
        Self::load_or_default_with_access(paths, true)
    }

    /// Loads configuration from `paths.broomie_config_path()` without modifying `config.toml`
    /// or creating backups (strictly safe for read-only / MCP startup).
    pub fn load_or_default_read_only(paths: &StandardPaths) -> Result<Self, BroomieError> {
        Self::load_or_default_with_access(paths, false)
    }

    fn load_or_default_with_access(
        paths: &StandardPaths,
        allow_migration_write: bool,
    ) -> Result<Self, BroomieError> {
        let cfg_path = paths.broomie_config_path();
        if paths.is_real_home() {
            Self::load_from_with_keychain(&cfg_path, &OsKeychainBackend, allow_migration_write)
        } else {
            Self::load_from_with_keychain(&cfg_path, &UnavailableKeychainBackend, false)
        }
    }

    /// Persists this configuration to `paths.broomie_config_path()` atomically via temp file + rename
    /// (with API keys scrubbed from `config.toml` and synced to [`OsKeychainBackend`] on real homes).
    pub fn save(&self, paths: &StandardPaths) -> Result<(), BroomieError> {
        if paths.is_real_home()
            && let Err(err) = sync_secrets_to_keychain(&OsKeychainBackend, self)
        {
            match err {
                PlatformError::Unsupported(_) => {
                    tracing::debug!(%err, "OS keychain unavailable during config save; skipping secret store");
                }
                other => {
                    tracing::warn!(%other, "failed syncing API secrets to OS keychain during config save");
                }
            }
        }
        write_config_toml_atomic(&paths.broomie_config_path(), self)
    }

    /// Persists configuration to `paths.broomie_config_path()` (scrubbed of plaintext API keys)
    /// while storing or clearing `virustotal_api_key` and `explainer_byok_api_key` in `keychain`.
    pub fn save_with_keychain(
        &self,
        paths: &StandardPaths,
        keychain: &dyn KeychainBackend,
    ) -> Result<(), BroomieError> {
        if keychain.is_available() {
            sync_secrets_to_keychain(keychain, self).map_err(|err| {
                crate::error::BroomieError::Other(format!("keychain secret save failed: {err}"))
            })?;
        }
        write_config_toml_atomic(&paths.broomie_config_path(), self)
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

    /// Persists a per-package version skip (`"manager:name"` -> normalized version).
    pub fn skip_package_version(&mut self, manager: &str, name: &str, version: &str) {
        let norm = broomie_analyzer::normalize_version_for_skip(version);
        if norm.is_empty() {
            return;
        }
        let key = broomie_analyzer::package_skip_key(manager, name);
        self.skipped_package_versions.insert(key, norm);
    }

    /// Clears a persisted per-package version skip for `(manager, name)`.
    pub fn clear_skipped_package_version(&mut self, manager: &str, name: &str) -> bool {
        let scoped = broomie_analyzer::package_skip_key(manager, name);
        let unscoped = name.trim().to_ascii_lowercase();
        let removed_scoped = self.skipped_package_versions.remove(&scoped).is_some();
        let removed_unscoped = self.skipped_package_versions.remove(&unscoped).is_some();
        removed_scoped || removed_unscoped
    }

    /// Returns `true` when `latest_version` is skipped for `(manager, name)` in config.
    #[must_use]
    pub fn is_package_version_skipped(
        &self,
        manager: &str,
        name: &str,
        latest_version: &str,
    ) -> bool {
        broomie_analyzer::is_package_version_skipped(
            &self.skipped_package_versions,
            manager,
            name,
            latest_version,
        )
    }
}

struct UnavailableKeychainBackend;

impl KeychainBackend for UnavailableKeychainBackend {
    fn backend_name(&self) -> &'static str {
        "unavailable"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn get_secret(
        &self,
        _service: &str,
        _key: &str,
    ) -> Result<Option<zeroize::Zeroizing<String>>, PlatformError> {
        Ok(None)
    }

    fn set_secret(&self, _service: &str, _key: &str, _value: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(
            "OS keychain backend disabled for this operation".to_string(),
        ))
    }

    fn delete_secret(&self, _service: &str, _key: &str) -> Result<bool, PlatformError> {
        Ok(false)
    }
}

fn normalized_secret_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn hydrate_secrets_from_keychain(cfg: &mut BroomieConfig, keychain: &dyn KeychainBackend) {
    if !keychain.is_available() {
        return;
    }
    if cfg.virustotal_api_key.is_none() {
        match keychain.get_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_VIRUSTOTAL) {
            Ok(Some(secret)) => {
                cfg.virustotal_api_key = normalized_secret_opt(Some(secret.as_str()))
            }
            Ok(None) => {}
            Err(err) => {
                tracing::debug!(%err, "failed reading virustotal_api_key from OS keychain");
            }
        }
    }
    if cfg.explainer_byok_api_key.is_none() {
        match keychain.get_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_EXPLAINER_BYOK) {
            Ok(Some(secret)) => {
                cfg.explainer_byok_api_key = normalized_secret_opt(Some(secret.as_str()));
            }
            Ok(None) => {}
            Err(err) => {
                tracing::debug!(%err, "failed reading explainer_byok_api_key from OS keychain");
            }
        }
    }
}

fn migrate_legacy_secrets_to_keychain(
    keychain: &dyn KeychainBackend,
    vt_key: Option<&str>,
    byok_key: Option<&str>,
) -> Result<(), PlatformError> {
    if let Some(vt) = vt_key {
        keychain.set_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_VIRUSTOTAL, vt)?;
    }
    if let Some(byok) = byok_key {
        keychain.set_secret(
            BROOMIE_KEYCHAIN_SERVICE,
            KEYCHAIN_ACCOUNT_EXPLAINER_BYOK,
            byok,
        )?;
    }
    Ok(())
}

fn sync_secrets_to_keychain(
    keychain: &dyn KeychainBackend,
    cfg: &BroomieConfig,
) -> Result<(), PlatformError> {
    if !keychain.is_available() {
        return Ok(());
    }
    match normalized_secret_opt(cfg.virustotal_api_key.as_deref()) {
        Some(val) => {
            keychain.set_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_VIRUSTOTAL, &val)?;
        }
        None => {
            let _ =
                keychain.delete_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_VIRUSTOTAL)?;
        }
    }
    match normalized_secret_opt(cfg.explainer_byok_api_key.as_deref()) {
        Some(val) => {
            keychain.set_secret(
                BROOMIE_KEYCHAIN_SERVICE,
                KEYCHAIN_ACCOUNT_EXPLAINER_BYOK,
                &val,
            )?;
        }
        None => {
            let _ = keychain
                .delete_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_EXPLAINER_BYOK)?;
        }
    }
    if let Some(val) = normalized_secret_opt(cfg.explainer_byok_api_key.as_deref())
        && let Ok(acct) =
            crate::llm::llm_profile_keychain_account(crate::llm::LEGACY_OPENAI_PROFILE_ID)
    {
        keychain.set_secret(BROOMIE_KEYCHAIN_SERVICE, &acct, &val)?;
    }
    Ok(())
}

fn backup_and_scrub_config_toml(
    cfg_path: &std::path::Path,
    raw_content: &str,
    cfg: &BroomieConfig,
) -> Result<(), BroomieError> {
    use std::io::Write;

    let parent = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let file_name = cfg_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config.toml".to_string());

    let mut attempt = 0u32;
    let mut backup_file = loop {
        let candidate_name = if attempt == 0 {
            format!("{file_name}.bak.{ts}")
        } else {
            format!("{file_name}.bak.{ts}.{attempt}")
        };
        let candidate = parent.join(candidate_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => break file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 100 => {
                attempt += 1;
            }
            Err(err) => return Err(BroomieError::Io(err)),
        }
    };
    backup_file.write_all(raw_content.as_bytes())?;
    backup_file.sync_all()?;
    drop(backup_file);

    write_config_toml_atomic(cfg_path, cfg)
}

fn write_config_toml_atomic(
    cfg_path: &std::path::Path,
    cfg: &BroomieConfig,
) -> Result<(), BroomieError> {
    use std::io::Write;

    if let Ok(meta) = std::fs::symlink_metadata(cfg_path)
        && meta.file_type().is_symlink()
    {
        return Err(crate::error::BroomieError::Other(format!(
            "refusing to write config through symlink {}",
            cfg_path.display()
        )));
    }
    let parent = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    let serialized = toml::to_string_pretty(cfg)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(serialized.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(cfg_path).map_err(|e| e.error)?;
    Ok(())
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

    #[test]
    fn keychain_migration_moves_legacy_secrets_creates_backup_and_scrubs_toml() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_path = tmp.path().join("config.toml");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let legacy_toml = concat!(
            "idle_days = 14\n",
            "virustotal_api_key = \"vt-legacy-secret-123\"\n",
            "explainer_byok_api_key = \"sk-byok-legacy-456\"\n",
        );
        std::fs::write(&cfg_path, legacy_toml).expect("write legacy config");

        let keychain = broomie_platform::MockKeychainBackend::new();

        // Read-only load must NOT modify config.toml or create backups or write to keychain.
        let ro_cfg = BroomieConfig::load_from_with_keychain(&cfg_path, &keychain, false)
            .expect("read-only load");
        assert_eq!(
            ro_cfg.virustotal_api_key.as_deref(),
            Some("vt-legacy-secret-123")
        );
        assert_eq!(
            ro_cfg.explainer_byok_api_key.as_deref(),
            Some("sk-byok-legacy-456")
        );
        assert_eq!(
            keychain
                .get_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_VIRUSTOTAL)
                .expect("read mock keychain"),
            None
        );

        // Writable load performs 1-time migration into keychain, creates backup, and scrubs TOML.
        let rw_cfg = BroomieConfig::load_from_with_keychain(&cfg_path, &keychain, true)
            .expect("writable migration load");
        assert_eq!(rw_cfg.idle_days, 14);
        assert_eq!(
            rw_cfg.virustotal_api_key.as_deref(),
            Some("vt-legacy-secret-123")
        );
        assert_eq!(
            rw_cfg.explainer_byok_api_key.as_deref(),
            Some("sk-byok-legacy-456")
        );

        assert_eq!(
            keychain
                .get_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_VIRUSTOTAL)
                .expect("vt secret")
                .as_deref()
                .map(|z| z.as_str()),
            Some("vt-legacy-secret-123")
        );
        assert_eq!(
            keychain
                .get_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_EXPLAINER_BYOK)
                .expect("byok secret")
                .as_deref()
                .map(|z| z.as_str()),
            Some("sk-byok-legacy-456")
        );

        let scrubbed = std::fs::read_to_string(&cfg_path).expect("read scrubbed config");
        assert!(!scrubbed.contains("vt-legacy-secret-123"));
        assert!(!scrubbed.contains("sk-byok-legacy-456"));
        assert!(!scrubbed.contains("virustotal_api_key"));
        assert!(!scrubbed.contains("explainer_byok_api_key"));

        let backup_files: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("config.toml.bak.")
            })
            .collect();
        assert_eq!(backup_files.len(), 1);
        let backup_content = std::fs::read_to_string(backup_files[0].path()).expect("read backup");
        assert_eq!(backup_content, legacy_toml);

        // Subsequent load hydrates transparently from keychain.
        let reloaded = BroomieConfig::load_from_with_keychain(&cfg_path, &keychain, true)
            .expect("reload after scrub");
        assert_eq!(
            reloaded.virustotal_api_key.as_deref(),
            Some("vt-legacy-secret-123")
        );
        assert_eq!(
            reloaded.explainer_byok_api_key.as_deref(),
            Some("sk-byok-legacy-456")
        );

        // Updating and clearing via save_with_keychain updates keychain and keeps config.toml scrubbed.
        let cfg_save_path = paths.broomie_config_path();
        let mut cleared = reloaded;
        cleared.virustotal_api_key = None;
        cleared.explainer_byok_api_key = Some("sk-rotated-789".to_string());
        cleared
            .save_with_keychain(&paths, &keychain)
            .expect("save_with_keychain");
        assert_eq!(
            keychain
                .get_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_VIRUSTOTAL)
                .expect("vt deleted"),
            None
        );
        assert_eq!(
            keychain
                .get_secret(BROOMIE_KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT_EXPLAINER_BYOK)
                .expect("byok rotated")
                .as_deref()
                .map(|z| z.as_str()),
            Some("sk-rotated-789")
        );
        let saved_toml = std::fs::read_to_string(&cfg_save_path).expect("read saved config");
        assert!(!saved_toml.contains("sk-rotated-789"));
    }

    #[test]
    fn unavailable_keychain_preserves_legacy_config_toml_without_data_loss() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_path = tmp.path().join("config.toml");
        let legacy_toml = "virustotal_api_key = \"vt-keep-me\"\n";
        std::fs::write(&cfg_path, legacy_toml).expect("write legacy config");

        let unavailable = broomie_platform::MockKeychainBackend::unavailable();
        let cfg = BroomieConfig::load_from_with_keychain(&cfg_path, &unavailable, true)
            .expect("load with unavailable keychain");
        assert_eq!(cfg.virustotal_api_key.as_deref(), Some("vt-keep-me"));
        assert_eq!(
            std::fs::read_to_string(&cfg_path).expect("legacy untouched"),
            legacy_toml
        );
    }

    #[test]
    fn alert_sinks_and_allowed_private_cidrs_parse_and_redact_secrets_in_debug() {
        let raw_toml = r#"
allowed_private_cidrs = ["192.168.1.0/24", "100.64.0.0/10"]

[[alert_sinks]]
kind = "ntfy"
topic_url = "https://ntfy.home.lan/broomie"
tags = ["homelab"]
[alert_sinks.auth]
kind = "bearer"
token = "ntfy-super-secret-token"

[[alert_sinks]]
kind = "generic_webhook"
url = "https://hooks.home.lan/secret-webhook-path"
headers = [["Authorization", "Bearer top-secret-header"]]
"#;
        let cfg: BroomieConfig = toml::from_str(raw_toml).expect("parse alert sinks toml");
        assert_eq!(cfg.alert_sinks.len(), 2);
        assert_eq!(
            cfg.allowed_private_cidrs,
            vec!["192.168.1.0/24", "100.64.0.0/10"]
        );

        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[2 configured sink(s)]"));
        assert!(!dbg.contains("ntfy-super-secret-token"));
        assert!(!dbg.contains("top-secret-header"));
        assert!(!dbg.contains("secret-webhook-path"));
    }

    #[test]
    fn unset_lang_falls_back_to_detected_locale_while_explicit_lang_and_default_are_preserved() {
        assert_eq!(BroomieConfig::default().lang, Language::En);

        let tmp = tempfile::tempdir().expect("tempdir");
        let unavailable = broomie_platform::MockKeychainBackend::unavailable();

        let missing_path = tmp.path().join("missing.toml");
        let cfg_missing = BroomieConfig::load_from_with_keychain_and_locale(
            &missing_path,
            &unavailable,
            false,
            || Language::Vi,
        )
        .expect("missing config falls back to detected locale");
        assert_eq!(cfg_missing.lang, Language::Vi);

        let unset_path = tmp.path().join("unset.toml");
        std::fs::write(&unset_path, "idle_days = 21\n").expect("write unset config");
        let cfg_unset = BroomieConfig::load_from_with_keychain_and_locale(
            &unset_path,
            &unavailable,
            false,
            || Language::Vi,
        )
        .expect("unset lang falls back to detected locale");
        assert_eq!(cfg_unset.idle_days, 21);
        assert_eq!(cfg_unset.lang, Language::Vi);

        let explicit_en_path = tmp.path().join("explicit_en.toml");
        std::fs::write(&explicit_en_path, "lang = \"En\"\n").expect("write explicit En");
        let cfg_explicit_en = BroomieConfig::load_from_with_keychain_and_locale(
            &explicit_en_path,
            &unavailable,
            false,
            || Language::Vi,
        )
        .expect("explicit En preserved despite Vi OS locale");
        assert_eq!(cfg_explicit_en.lang, Language::En);

        let explicit_vi_path = tmp.path().join("explicit_vi.toml");
        std::fs::write(&explicit_vi_path, "lang = \"Vi\"\n").expect("write explicit Vi");
        let cfg_explicit_vi = BroomieConfig::load_from_with_keychain_and_locale(
            &explicit_vi_path,
            &unavailable,
            false,
            || Language::En,
        )
        .expect("explicit Vi preserved despite En OS locale");
        assert_eq!(cfg_explicit_vi.lang, Language::Vi);
    }
}
