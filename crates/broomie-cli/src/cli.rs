use std::path::PathBuf;

use broomie_core::analyzer::{DedupeAction, DiskColorMode, DiskSizeBasis, SmartSelectStrategy};
use broomie_core::cleaners::{GitRepoOptimizePreset, KvCacheQuant};
use broomie_core::monitor::LocalLlmRuntimeKind;
use broomie_core::recovery::{
    ConflictPolicy, EncryptedContainerKind, MdatStrategy, MediaCategory, ScanMode,
    SnapshotProvider, VirtualRaidLayout, VirtualRaidLevel,
};
use broomie_core::{
    AutoStartMode, BackupDrillToolKind, DeletionMode, Language, LlmNetworkPolicy, LlmProtocol,
    ScanProfile, UpdateChannel,
};
use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

/// CLI language override for human-readable output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliLanguageArg {
    En,
    Vi,
    Ja,
    #[value(name = "zh-CN", alias = "zh-cn", alias = "zh_CN", alias = "zh")]
    ZhCn,
    De,
    Fr,
    Es,
}

impl From<CliLanguageArg> for Language {
    fn from(value: CliLanguageArg) -> Self {
        match value {
            CliLanguageArg::En => Language::En,
            CliLanguageArg::Vi => Language::Vi,
            CliLanguageArg::Ja => Language::Ja,
            CliLanguageArg::ZhCn => Language::ZhCn,
            CliLanguageArg::De => Language::De,
            CliLanguageArg::Fr => Language::Fr,
            CliLanguageArg::Es => Language::Es,
        }
    }
}

/// `broomie` — cross-platform system & developer-cache cleaner, resource monitor,
/// coding-agent zombie reaper, junk radar, analyzer suite, and read-only MCP server.
#[derive(Debug, Parser)]
#[command(
    name = "broomie",
    version,
    about = "Cross-platform system/dev cleaner, resource monitor, agent reaper, and junk radar",
    long_about = None
)]
pub struct Cli {
    /// Bypass the background daemon and run directly in-process
    #[arg(long, global = true)]
    pub standalone: bool,

    /// Output machine-readable JSON
    #[arg(long, global = true)]
    pub json: bool,

    /// Suppress non-essential stderr notices and informational banners
    #[arg(short = 'q', long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,

    /// Increase diagnostic verbosity on stderr (-v, -vv, -vvv)
    #[arg(
        short = 'v',
        long,
        global = true,
        action = ArgAction::Count,
        conflicts_with = "quiet"
    )]
    pub verbose: u8,

    /// Disable ANSI color output (also honors non-empty NO_COLOR env var)
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Output language for human-readable output (`en`, `vi`, `ja`, `zh-CN`, `de`, `fr`, `es`; overrides BROOMIE_LANG / locale)
    #[arg(
        long,
        global = true,
        value_enum,
        ignore_case = true,
        value_name = "LANG"
    )]
    pub lang: Option<CliLanguageArg>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run 1-Click Smart Care scan or apply safe cleanups
    Care(CareArgs),
    /// View trailing space-reclaimed analytics across cleaning sessions
    Analytics(AnalyticsArgs),
    /// List, run, or schedule opt-in auto-hygiene profiles
    Hygiene(HygieneArgs),
    /// Import CleanerML XML definitions or install validated community rule packs
    Rules(RulesArgs),
    /// Inspect detected OS, distro, arch, privilege, package managers, toolchains, and paths
    Doctor(DoctorArgs),
    /// Scan for reclaimable caches and junk files without deleting anything
    Scan(ScanArgs),
    /// Clean reclaimable items (moves to Trash by default unless --permanent or --shred is set)
    Clean(CleanArgs),
    /// Scan and optionally clean developer toolchains and $HOME project build artifacts
    Dev(DevArgs),
    /// Run security and privacy audits (persistence, secret hygiene, app permissions)
    Audit(AuditArgs),
    /// Inspect or losslessly scrub embedded metadata (EXIF/XMP/PDF) from files
    Scrub(ScrubArgs),
    /// Probe storage media for NIST SP 800-88 Rev. 2 sanitization guidance
    Sanitize(SanitizeArgs),
    /// Generate a deterministic SHA-256-verified cleanup plan
    Plan(PlanArgs),
    /// Scan or clean downloaded OS installer packages (.dmg, .pkg, .deb, .AppImage, .msi, etc.)
    Installers(InstallersArgs),
    /// Inspect or configure macOS Touch ID (pam_tid.so) support for sudo
    Touchid(TouchIdArgs),
    /// Scan or slim macOS Universal (arm64 + x86_64) app bundles to Apple Silicon
    Slim(SlimArgs),
    /// Manage macOS TCC permissions and persistent code-signing stabilization
    Permissions(PermissionsArgs),
    /// Analyze disk usage tree and find large/old files
    Analyze(AnalyzeArgs),
    /// Find duplicate files (BLAKE3), media dupes (--media), broken files (--broken-files), bad extensions (--bad-extensions), empty dirs, and broken symlinks
    Dupes(DupesArgs),
    /// Launch the TUI directly on the live Resource Monitor tab, or inspect file locks (`--locks`) headlessly
    Monitor(MonitorArgs),
    /// Network Time Machine timeline, anomaly alerts, and bounded PCAP capture/inspection
    Network(NetworkArgs),
    /// Local PUP/adware hotspot scanner and encrypted ChaCha20-Poly1305 quarantine vault
    Quarantine(QuarantineArgs),
    /// Reversible application sleep/wake controls for pausing heavy background apps
    Sleep(SleepArgs),
    /// Declarative telemetry trigger rules (list, evaluate, add, remove)
    Triggers(TriggersArgs),
    /// Deep dev & media hygiene pack (filename sanitization, corrupted video/ELF scan, free-space wipe)
    #[command(name = "hygiene-deep")]
    HygieneDeep(HygieneDeepArgs),
    /// Inspect or reap coding-agent harness process trees
    Agents(AgentsArgs),
    /// Generate a Junk Radar report from recorded telemetry
    Report(ReportArgs),
    /// Capture Junk Radar directory snapshots or manage the background timer
    Radar(RadarArgs),
    /// Run or manage the opt-in Sentinel Trash-Watcher (read-only: never auto-deletes)
    Sentinel(SentinelArgs),
    /// List, enable, or disable OS startup apps and user services
    Startup(StartupArgs),
    /// Configure or inspect Broomie launch on OS login (Start with System)
    Autostart(AutostartArgs),
    /// List installed apps/remnants or uninstall an application and its leftovers
    Uninstall(UninstallArgs),
    /// Show live system health, resource telemetry, hardware status, and top networked processes
    Status(StatusArgs),
    /// Direct live telemetry probes: per-process bandwidth, deep sensors, and boot-time Gantt profiler
    Telemetry(TelemetryArgs),
    /// Sample predictive S.M.A.R.T. drive health, Backblaze counters, and longitudinal trends
    Smart(SmartArgs),
    /// Inspect cloud sync storage or dehydrate aged local cloud copies without deleting cloud data
    Cloud(CloudArgs),
    /// Inspect per-domain browser storage, cookies, and login allowlist suggestions
    Privacy(PrivacyArgs),
    /// Inspect installed browser extensions and permission risk flags
    Extensions(ExtensionsArgs),
    /// Check GitHub Releases for a newer version of broomie or apply a verified update
    Update(UpdateArgs),
    /// Check installed package managers for outdated packages
    Outdated(OutdatedArgs),
    /// Universal 20+ package manager upgrade planner & executor with cooldown and pinning
    Upgrade(UpgradeArgs),
    /// Export or diff declarative machine package & Sparkle app bundles
    Bundle(BundleArgs),
    /// Scan for host-specific system optimizations or apply a recommendation
    Optimize(OptimizeArgs),
    /// Show recent cleaning and optimization audit history
    History(HistoryArgs),
    /// Opt-in Zero-Copy CoW Recovery Vault (protect, list, restore, prune)
    Vault(VaultArgs),
    /// Data recovery: 1-click Undo, OS Trash, Snapshots, Deep Scan, Disk Imaging, and Sessions
    Recover(RecoverArgs),
    /// Run the read-only MCP server over stdio or opt-in authenticated Streamable HTTP (JSON-RPC 2.0)
    Mcp(McpServeArgs),
    /// Execute a command inside Broomie's unprivileged OS-native sandbox (Landlock/bwrap, Seatbelt, Restricted Token + Job Object)
    #[command(name = "sandbox-run")]
    SandboxRun(SandboxRunArgs),
    /// Wrap a third-party stdio MCP server with BLAKE3 schema-pinning, injection/stego scanning, and toxic-flow defense
    McpGuard(McpGuardArgs),
    /// Execute a command with an OS Keychain secret injected into its environment
    SecretRun(SecretRunArgs),
    /// Manage the opt-in minimal-privilege broomie-helper service
    Helper(HelperArgs),
    /// Manage or run the Broomie background daemon and detached jobs
    Daemon(DaemonArgs),
    /// Configure, validate, reset, or manage Broomie settings and whitelist paths
    Config(ConfigArgs),
    /// List, clear, or export redacted diagnostic log bundles
    Diagnostics(DiagnosticsArgs),
    /// List or install optional offline datasets (GeoIP MMDB, Winapp2.ini, NSRL Bloom)
    Datasets(DatasetsArgs),
    /// Evaluate or apply a ProBalance-Lite adaptive CPU/nice restraint pass
    Probalance(ProbalanceArgs),
    /// Build a Causal Disk & Bandwidth Forensics correlation graph
    Forensics(ForensicsArgs),
    /// Explain a process, persistence entry, or cleaner rule in plain English
    Explain(ExplainArgs),
    /// Space Lens disk utilities and registered custom action hooks
    Disk(DiskArgs),
    /// Inspect predictive disk-exhaustion ETA, growth culprits, and Buy +N Days reclaim impact
    Forecast(ForecastArgs),
    /// Inspect local ZFS and Btrfs storage pool health, scrub age, ARC stats, and snapshot retention advisories
    Pools(PoolsArgs),
    /// Validate or diff secret-free Policy-as-Code (`policy.toml` / `.broomie.toml`) files
    Policy(PolicyArgs),
    /// Manage Ed25519-signed Two-Tier local Policy Envelopes for bounded autonomous daemon cleanup
    Envelope(EnvelopeArgs),
    /// Deterministically reclaim CI runner caches until free space reaches `--target-free-gb`
    #[command(name = "ci-clean")]
    CiClean(CiCleanArgs),
    /// Inspect zero-port SSH homelab fleet status, cleanup proposals, and import targets
    Fleet(FleetArgs),
    /// Inspect local backup freshness, run opt-in restore drills, and audit 3-2-1 coverage
    #[command(alias = "backup")]
    Backups(BackupsArgs),
    /// Install Broomie's official cross-harness Agent Skill (`SKILL.md`)
    Skill(SkillArgs),
    /// Manage opt-in user-scope OS integrations (file-manager context menus)
    Integrations(IntegrationsArgs),
    /// Generate shell completion scripts
    Completions(CompletionsArgs),
    /// Generate a deterministic man(1) roff manual page
    Manpage,
}

#[derive(Debug, Args)]
pub struct CareArgs {
    /// Apply strictly safe, non-elevated, non-active cleanups (moves to Trash unless --dry-run is set)
    #[arg(long)]
    pub apply: bool,
    /// Evaluate context-aware Smart Care scheduling guard (battery, quiet hours, active agents, low disk)
    #[arg(long, conflicts_with = "apply")]
    pub check_context: bool,
    /// Simulate Smart Care apply without deleting any files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt when --apply is used
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct AnalyticsArgs {
    /// Trailing lookback window in days
    #[arg(long, default_value_t = 30)]
    pub days: i64,
}

#[derive(Debug, Args)]
pub struct RulesArgs {
    #[command(subcommand)]
    pub command: RulesSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RulesSubcommand {
    /// Import and statically lint a CleanerML (.xml) rule definition file (preview only)
    ImportCleanerml {
        /// Path to CleanerML XML file
        #[arg(value_name = "XML_FILE")]
        xml_file: PathBuf,
    },
    /// Validate and install a community TOML rule pack into Broomie's user rules directory
    Install {
        /// Path to community TOML rule pack file
        #[arg(value_name = "TOML_FILE")]
        toml_file: PathBuf,
        /// Validate rule pack without writing to the user rules directory
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Transpile, strictly lint, and optionally install a Winapp2.ini pack (with optional SHA-256 pinning)
    #[command(name = "import-winapp2")]
    ImportWinapp2 {
        /// Path to Winapp2.ini file
        #[arg(value_name = "INI_FILE")]
        ini_file: PathBuf,
        /// Optional expected 64-hex SHA-256 digest to pin and verify
        #[arg(long, value_name = "HEX")]
        sha256: Option<String>,
        /// Transpile and lint rules without installing to Broomie's data directory
        #[arg(long)]
        dry_run: bool,
        /// Auto-trim Winapp2.ini sections to applications detected on this host
        #[arg(long)]
        trim_installed: bool,
        /// Skip interactive confirmation prompt when installing
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Sync and verify signed community rule pack repositories (manual opt-in only)
    Repo(RulesRepoArgs),
}

#[derive(Debug, Args)]
pub struct RulesRepoArgs {
    #[command(subcommand)]
    pub command: RulesRepoSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RulesRepoSubcommand {
    /// Verify Ed25519/Minisign signature and install a community rule pack (hard-capped at Caution risk)
    Sync {
        /// Local bundle directory or HTTPS URL of the signed community rule pack
        #[arg(value_name = "SOURCE")]
        source: String,
        /// Optional pinned Ed25519/Minisign public key (hex or Minisign format)
        #[arg(long, value_name = "HEX")]
        pubkey: Option<String>,
        /// Verify signature, checksum, and lint rules without installing to disk
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Args)]
pub struct MonitorArgs {
    /// Inspect processes holding open handles or locks on the specified path(s) instead of launching the TUI
    #[arg(long = "locks", value_name = "PATH", num_args = 1..)]
    pub locks: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub struct HygieneArgs {
    #[command(subcommand)]
    pub command: HygieneSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum HygieneSubcommand {
    /// List configured auto-hygiene profiles
    List,
    /// Run an auto-hygiene profile (safe, non-elevated, non-active items only)
    Run {
        /// Optional positional hygiene profile name (used by OS background timers)
        #[arg(value_name = "PROFILE")]
        profile_arg: Option<String>,
        /// Hygiene profile name to run (defaults to "daily-safe")
        #[arg(long)]
        profile: Option<String>,
        /// Simulate hygiene cleanup without deleting any files
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
        /// Mark this invocation as an unattended OS timer run (enforces Smart Care deferral rules)
        #[arg(long)]
        scheduled: bool,
    },
    /// Install an OS background timer and enable the schedule for an auto-hygiene profile
    InstallTimer {
        /// Hygiene profile name (defaults to "daily-safe")
        #[arg(long, default_value = "daily-safe")]
        profile: String,
        /// Timer interval in hours (defaults to the profile's configured interval_hours)
        #[arg(long)]
        interval_hours: Option<u64>,
        /// Optional staleness threshold (days) for dev-cache-sweep project caches
        #[arg(long)]
        stale_days: Option<u64>,
        /// Optional fixed local hour (0..=23) to run on a calendar schedule instead of relative interval
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=23))]
        at_hour: Option<u8>,
        /// Optional ISO weekday (1=Mon..=7=Sun) for fixed-time weekly schedules
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=7))]
        weekday: Option<u8>,
        /// Preview timer installation without writing OS units or saving config
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Uninstall the OS background timer and disable the schedule for an auto-hygiene profile
    UninstallTimer {
        /// Hygiene profile name (defaults to "daily-safe")
        #[arg(long, default_value = "daily-safe")]
        profile: String,
        /// Preview timer removal without modifying OS units or config
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Inspect configured schedule, OS timer state, and included steps for a hygiene profile
    Status {
        /// Hygiene profile name (defaults to "dev-cache-sweep")
        #[arg(long, default_value = "dev-cache-sweep")]
        profile: String,
    },
}

#[derive(Debug, Args)]
pub struct DoctorArgs {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProfileArg {
    Quick,
    Dev,
    Deep,
}

impl From<ProfileArg> for ScanProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Quick => ScanProfile::Quick,
            ProfileArg::Dev => ScanProfile::Dev,
            ProfileArg::Deep => ScanProfile::Deep,
        }
    }
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Scan profile scope
    #[arg(long, value_enum, default_value_t = ProfileArg::Quick)]
    pub profile: ProfileArg,
    /// Submit the scan to the background daemon as a detached job and return immediately
    #[arg(long)]
    pub detach: bool,
}

#[derive(Debug, Args)]
pub struct CleanArgs {
    /// Simulate cleaning without modifying files or running destructive commands
    #[arg(long)]
    pub dry_run: bool,
    /// Permanently delete files instead of moving them to Trash (default for `--profile dev`)
    #[arg(long, conflicts_with_all = ["shred", "trash"])]
    pub permanent: bool,
    /// Move files to OS Trash instead of permanently deleting (overrides `--profile dev` Permanent default)
    #[arg(long, conflicts_with_all = ["permanent", "shred"])]
    pub trash: bool,
    /// Overwrite regular files before permanently deleting them
    #[arg(long, conflicts_with_all = ["permanent", "trash"])]
    pub shred: bool,
    /// Clean only items matching these item or cleaner IDs (comma-separated or repeated)
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,
    /// Scan profile to use when --only is not specified
    #[arg(long, value_enum)]
    pub profile: Option<ProfileArg>,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Include admin-required items and authenticate for elevated cleaning
    #[arg(long)]
    pub elevate: bool,
    /// Read the admin password from stdin (requires -y/--yes unless --dry-run)
    #[arg(long)]
    pub password_stdin: bool,
    /// Read target file/directory paths from FILE (or `-` for stdin) and route each through SafetyGuard
    #[arg(
        long = "paths-from",
        value_name = "FILE|-",
        conflicts_with_all = ["only", "profile", "external", "apply_plan"]
    )]
    pub paths_from: Option<PathBuf>,
    /// Expect NUL-delimited (`\0`) entries when reading --paths-from
    #[arg(short = '0', long = "null", requires = "paths_from")]
    pub null_delimited: bool,
    /// Scan and clean OS metadata debris on an explicit external volume or directory
    #[arg(long)]
    pub external: Option<PathBuf>,
    /// Write a deduplicated human-readable clean/dry-run preview ledger to PATH
    #[arg(long)]
    pub report_file: Option<PathBuf>,
    /// Load and verify a signed CleanupPlan JSON file instead of running a fresh scan
    #[arg(long, value_name = "FILE", conflicts_with_all = ["only", "profile", "external", "paths_from"])]
    pub apply_plan: Option<PathBuf>,
    /// Expected 64-hex SHA-256 digest to verify against the loaded CleanupPlan
    #[arg(long, value_name = "HEX", requires = "apply_plan")]
    pub verify_sha256: Option<String>,
    /// Emit an auditable .sh or .ps1 cleanup script to PATH without executing any deletion
    #[arg(long, value_name = "PATH")]
    pub emit_script: Option<PathBuf>,
    /// Always create a pre-mutation snapshot (Btrfs/ZFS/APFS/VSS/CoW Vault) before non-dry-run cleanup
    #[arg(long, conflicts_with = "no_snapshot")]
    pub snapshot: bool,
    /// Skip pre-mutation snapshot even when high-risk or >1 GiB triggers match
    #[arg(long, conflicts_with = "snapshot")]
    pub no_snapshot: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PlanModeArg {
    DryRun,
    Trash,
    Permanent,
    Shred,
}

impl From<PlanModeArg> for DeletionMode {
    fn from(value: PlanModeArg) -> Self {
        match value {
            PlanModeArg::DryRun => DeletionMode::DryRun,
            PlanModeArg::Trash => DeletionMode::Trash,
            PlanModeArg::Permanent => DeletionMode::Permanent,
            PlanModeArg::Shred => DeletionMode::Shred,
        }
    }
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct PlanArgs {
    #[command(subcommand)]
    pub subcommand: Option<PlanSubcommand>,
    /// Scan profile scope for the generated plan
    #[arg(long, value_enum, default_value_t = ProfileArg::Quick)]
    pub profile: ProfileArg,
    /// Intended deletion mode recorded in the signed cleanup plan
    #[arg(long, value_enum, default_value_t = PlanModeArg::Trash)]
    pub mode: PlanModeArg,
    /// Atomically write the verified CleanupPlan JSON to FILE
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum PlanSubcommand {
    /// Verify a signed cleanup proposal (`broomie://plan/<hash>`, hash, or proposal JSON file)
    Verify {
        /// Proposal URI (`broomie://plan/<hash>`), BLAKE3 hash, or path to a proposal JSON file
        target: String,
        /// Optional explicit proposal JSON file when verifying a `broomie://plan/<hash>` URI
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
    },
    /// Verify and apply a signed cleanup proposal (`broomie://plan/<hash>`, hash, or proposal JSON file)
    Apply {
        /// Proposal URI (`broomie://plan/<hash>`), BLAKE3 hash, or path to a proposal JSON file
        target: String,
        /// Simulate applying the proposal without deleting any files
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct SandboxRunArgs {
    /// Additional read-only path(s) allowed inside the sandbox (repeatable)
    #[arg(long = "allow-read", value_name = "PATH")]
    pub allow_read: Vec<PathBuf>,
    /// Additional read-write path(s) allowed inside the sandbox (repeatable)
    #[arg(long = "allow-write", value_name = "PATH")]
    pub allow_write: Vec<PathBuf>,
    /// Capture a pre-session CoW Agent Flight Recorder checkpoint of the workspace before launching
    #[arg(long)]
    pub flight: bool,
    /// Disable network access inside the sandbox where supported by the OS backend
    #[arg(long)]
    pub deny_network: bool,
    /// Print the validated sandbox execution plan (backend, paths, profile) without spawning the command
    #[arg(long)]
    pub dry_run: bool,
    /// Command and arguments to execute inside the sandbox (passed after `--`)
    #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct McpGuardArgs {
    /// Server baseline ID, server name, or 64-char BLAKE3 schema digest to pin against
    #[arg(long, value_name = "ID")]
    pub pin: String,
    /// Optional JSON pin file mapping server IDs to pinned BLAKE3 schema digests
    #[arg(long, value_name = "PATH")]
    pub pin_file: Option<PathBuf>,
    /// Block dangerous-sink / sensitive-read tool calls after untrusted input or poisoned responses
    #[arg(long)]
    pub block_toxic_flow: bool,
    /// Record metadata-only guard block events to telemetry.db
    #[arg(long)]
    pub audit: bool,
    /// Log alerts to stderr without blocking frames or writing to telemetry.db
    #[arg(long)]
    pub dry_run: bool,
    /// Wrapped stdio MCP server command and arguments (passed after `--`)
    #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct SecretRunArgs {
    /// Keychain service identifier (1..=128 ASCII [A-Za-z0-9._:/-])
    #[arg(long)]
    pub service: String,
    /// Keychain key identifier (1..=128 ASCII [A-Za-z0-9._:/-])
    #[arg(long)]
    pub key: String,
    /// Environment variable name to inject (must match [A-Za-z_][A-Za-z0-9_]*; defaults to --key)
    #[arg(long = "env", value_name = "VAR")]
    pub env_var: Option<String>,
    /// Run the wrapped command inside Broomie's unprivileged OS-native sandbox
    #[arg(long)]
    pub sandbox: bool,
    /// Capture a pre-session CoW Agent Flight Recorder checkpoint of the workspace before launching
    #[arg(long)]
    pub flight: bool,
    /// Additional read-only path(s) allowed when `--sandbox` is enabled (repeatable)
    #[arg(long = "allow-read", value_name = "PATH")]
    pub allow_read: Vec<PathBuf>,
    /// Additional read-write path(s) allowed when `--sandbox` is enabled (repeatable)
    #[arg(long = "allow-write", value_name = "PATH")]
    pub allow_write: Vec<PathBuf>,
    /// Redact injected secret values (raw, Base64, URL-encoded) from child stdout and stderr streams
    #[arg(long)]
    pub redact_output: bool,
    /// Command and arguments to execute (passed after `--`)
    #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct HelperArgs {
    #[command(subcommand)]
    pub command: HelperSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum HelperSubcommand {
    /// Install and enable the opt-in minimal-privilege broomie-helper service
    Install {
        /// Preview the rendered service template/plan without modifying system files
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Disable and remove the broomie-helper service
    Uninstall {
        /// Preview uninstall actions without modifying system files
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Inspect broomie-helper opt-in status, endpoint, protocol version, and eBPF capability mode
    Status,
}

#[derive(Debug, Args)]
pub struct InstallersArgs {
    /// Clean detected installer packages (Trash by default, or DryRun with --dry-run)
    #[arg(long)]
    pub clean: bool,
    /// Simulate cleaning without deleting any files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip confirmation prompt when --clean is used interactively
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct TouchIdArgs {
    #[command(subcommand)]
    pub action: Option<TouchIdAction>,
    /// Preview exact PAM file diff and elevation command without modifying system files
    #[arg(long, global = true)]
    pub dry_run: bool,
    /// Authenticate for elevated administrator actions when required
    #[arg(long, global = true)]
    pub elevate: bool,
    /// Read the admin password from stdin (requires -y/--yes unless --dry-run)
    #[arg(long, global = true)]
    pub password_stdin: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum TouchIdAction {
    /// Inspect current macOS Touch ID sudo configuration
    Status,
    /// Enable Touch ID (pam_tid.so) in /etc/pam.d/sudo_local
    Enable,
    /// Disable Touch ID (pam_tid.so) in /etc/pam.d/sudo_local
    Disable,
}

#[derive(Debug, Args)]
pub struct SlimArgs {
    /// Optional .app bundle or directory containing .app bundles (defaults to /Applications and ~/Applications on macOS ARM64)
    pub path: Option<PathBuf>,
    /// Slim detected universal apps to Apple Silicon (arm64) using lipo and verify with codesign
    #[arg(long)]
    pub apply: bool,
    /// Simulate slimming and preview exact lipo/codesign commands without modifying bundles
    #[arg(long)]
    pub dry_run: bool,
    /// Read the admin password from stdin (requires -y/--yes when --apply is used without --dry-run)
    #[arg(long)]
    pub password_stdin: bool,
    /// Skip interactive confirmation prompt when --apply is used
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct PermissionsArgs {
    #[command(subcommand)]
    pub command: PermissionsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum PermissionsSubcommand {
    /// Inspect current macOS code-signing identity and TCC update-persistence status
    Status {
        /// Optional path to a .app bundle or executable (defaults to active Broomie.app or executable)
        #[arg(long, value_name = "PATH")]
        path: Option<PathBuf>,
    },
    /// Re-sign an ad-hoc Broomie.app bundle or binary with a persistent local code-signing certificate
    #[command(name = "stabilize-signing")]
    StabilizeSigning {
        /// Path to the .app bundle or executable to stabilize (defaults to active Broomie.app or /Applications/Broomie.app)
        #[arg(long, value_name = "PATH")]
        path: Option<PathBuf>,
        /// Add user-scoped code-signing-only trust for the local certificate (`security add-trusted-cert -p codeSign`)
        #[arg(long)]
        trust_codesign: bool,
        /// Reset stale macOS TCC grants (`tccutil reset All <bundle-id>`) after signing for a clean one-time re-grant
        #[arg(long)]
        reset_tcc: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct DevArgs {
    #[command(subcommand)]
    pub subcommand: Option<DevSubcommand>,
    /// Idle days threshold before a project artifact is marked [Stale]
    #[arg(long)]
    pub idle_days: Option<u64>,
    /// Also inspect detected Rust project target/ directories for stale incremental artifacts older than DAYS
    #[arg(long, value_name = "DAYS")]
    pub sweep_days: Option<u64>,
    /// Include [Recent] projects in addition to [Stale] projects
    #[arg(long)]
    pub all: bool,
    /// Clean selected developer items (Permanent by default, DryRun with --dry-run, or Trash with --trash)
    #[arg(long)]
    pub clean: bool,
    /// Simulate cleaning without deleting any files
    #[arg(long)]
    pub dry_run: bool,
    /// Move cleaned items to OS Trash instead of permanently deleting them
    #[arg(long, conflicts_with = "dry_run")]
    pub trash: bool,
    /// Skip confirmation prompt when --clean is used interactively
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum GitOptimizePresetArg {
    #[default]
    #[value(name = "standard-safe")]
    StandardSafe,
    #[value(name = "deep-repack")]
    DeepRepack,
    #[value(name = "lfs-prune")]
    LfsPrune,
}

impl From<GitOptimizePresetArg> for GitRepoOptimizePreset {
    fn from(value: GitOptimizePresetArg) -> Self {
        match value {
            GitOptimizePresetArg::StandardSafe => Self::StandardSafe,
            GitOptimizePresetArg::DeepRepack => Self::DeepRepack,
            GitOptimizePresetArg::LfsPrune => Self::LfsPrune,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum DevModelsDedupeActionArg {
    #[default]
    #[value(name = "reflink")]
    Reflink,
}

#[derive(Debug, Args)]
pub struct DevModelsArgs {
    /// Assess GGUF model VRAM / Apple Unified Memory fit and detect redundant quantizations
    #[arg(long, conflicts_with = "dedupe")]
    pub vram_fit: bool,
    /// Deduplicate identical AI model weight files across runtimes using zero-copy CoW reflinks
    #[arg(long, conflicts_with = "vram_fit")]
    pub dedupe: bool,
    /// Deduplication strategy when --dedupe is set (`reflink`)
    #[arg(long, value_enum, default_value_t = DevModelsDedupeActionArg::Reflink, requires = "dedupe")]
    pub action: DevModelsDedupeActionArg,
    /// Simulate model weight deduplication without modifying files
    #[arg(long, requires = "dedupe")]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt when --dedupe is used without --dry-run
    #[arg(short = 'y', long, requires = "dedupe")]
    pub yes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum KvQuantArg {
    #[default]
    #[value(name = "fp16")]
    Fp16,
    #[value(name = "q8_0")]
    Q8_0,
    #[value(name = "q4_0")]
    Q4_0,
}

impl From<KvQuantArg> for KvCacheQuant {
    fn from(value: KvQuantArg) -> Self {
        match value {
            KvQuantArg::Fp16 => Self::Fp16,
            KvQuantArg::Q8_0 => Self::Q8_0,
            KvQuantArg::Q4_0 => Self::Q4_0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LocalLlmRuntimeArg {
    #[value(name = "ollama")]
    Ollama,
    #[value(name = "lms")]
    Lms,
}

impl From<LocalLlmRuntimeArg> for LocalLlmRuntimeKind {
    fn from(value: LocalLlmRuntimeArg) -> Self {
        match value {
            LocalLlmRuntimeArg::Ollama => Self::Ollama,
            LocalLlmRuntimeArg::Lms => Self::LmStudio,
        }
    }
}

fn parse_vram_ctx_tokens(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let val = match trimmed.as_str() {
        "8k" => 8192,
        "32k" => 32768,
        "128k" => 131_072,
        other => other.parse::<u64>().map_err(|_| {
            format!("invalid context length '{raw}' (expected e.g. 8192, 32768, 131072)")
        })?,
    };
    if !(1..=2_097_152).contains(&val) {
        return Err("context length must be between 1 and 2097152 tokens".to_string());
    }
    Ok(val)
}

#[derive(Debug, Subcommand)]
pub enum DevSubcommand {
    /// Inspect local AI/LLM models, VRAM fit (--vram-fit), or CoW reflink dedupe (--dedupe)
    Models(DevModelsArgs),
    /// Inspect or safely clean AI coding agent storage bloat (Cursor, Claude, Cline, Roo, Codex, Aider)
    AgentStorage {
        /// Clean or vacuum safe AI coding agent storage items (Permanent by default or vacuums SQLite; Trash with --trash)
        #[arg(long)]
        clean: bool,
        /// Simulate cleaning without modifying files or databases
        #[arg(long)]
        dry_run: bool,
        /// Move cleaned items to OS Trash instead of permanently deleting them
        #[arg(long, conflicts_with = "dry_run")]
        trash: bool,
        /// Skip interactive confirmation prompt when --clean is used
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Inspect Git repositories for .git/objects bloat and orphaned worktrees, optionally running safe GC optimization
    Git {
        /// Root directory(ies) to scan for Git repositories (defaults to $HOME)
        #[arg(long, value_name = "DIR")]
        root: Vec<PathBuf>,
        /// Optimize bloated/scanned Git repositories with allowlisted `git gc` / `repack` / `lfs prune`
        #[arg(long)]
        optimize: bool,
        /// Git optimization preset when --optimize is set
        #[arg(long, value_enum, default_value_t = GitOptimizePresetArg::StandardSafe, requires = "optimize")]
        preset: GitOptimizePresetArg,
        /// Simulate Git optimization without running `git gc`/`repack`
        #[arg(long, requires = "optimize")]
        dry_run: bool,
        /// Skip interactive confirmation prompt when --optimize is used
        #[arg(short = 'y', long, requires = "optimize")]
        yes: bool,
    },
    /// Inspect developer infrastructure (Xcode, Android/Gradle, toolchains, containers, VM disks)
    Infra,
    /// CoW-reflink deduplicate identical dependency files (node_modules, .venv, target) across sibling Git worktrees
    #[command(name = "worktree-dedupe")]
    WorktreeDedupe {
        /// Optional Git repository root path (defaults to scanning under $HOME)
        #[arg(long, value_name = "PATH")]
        repo: Option<PathBuf>,
        /// Simulate deduplication without modifying files
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Create an isolated worktrunk-style Git worktree for an AI agent with CoW dependency seeding
    #[command(name = "worktree-create")]
    WorktreeCreate {
        /// Path to the primary Git repository
        repo: PathBuf,
        /// Branch name for the new worktree
        branch: String,
        /// Optional target directory for the new worktree (defaults to <REPO>/.worktrees/<BRANCH>)
        #[arg(long, value_name = "DIR")]
        path: Option<PathBuf>,
        /// Optional base ref/commit when creating a new branch
        #[arg(long, value_name = "REF")]
        base: Option<String>,
        /// Check out an existing branch instead of creating a new branch (`-b`)
        #[arg(long)]
        existing_branch: bool,
        /// Skip CoW-seeding dependency directories (node_modules, .venv, target)
        #[arg(long)]
        no_cow: bool,
    },
    /// Safely prune stale/orphaned AI-agent Git worktrees (protecting primary, locked, dirty, unpushed, active worktrees)
    #[command(name = "worktree-prune")]
    WorktreePrune {
        /// Path to the primary Git repository
        repo: PathBuf,
        /// Simulate pruning without removing worktrees
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Inspect Nix `/nix/var/nix/gcroots/auto` project pin attributions (`.direnv`, `.devenv`, `.devbox`, `lorri`, `result`)
    #[command(name = "nix-pins")]
    NixPins,
    /// Opt-in live inspection of currently loaded local LLM models (ollama ps, lms ps, docker model ps, llama-server, vllm, mlx_lm.server)
    #[command(name = "llm-status")]
    LlmStatus,
    /// Safely unload a resident local LLM model via non-shell CLI (`ollama stop` / `lms unload`)
    #[command(name = "llm-unload")]
    LlmUnload {
        /// Local LLM runtime (`ollama` or `lms`)
        #[arg(value_enum)]
        runtime: LocalLlmRuntimeArg,
        /// Model name/identifier to unload (strictly sanitized; never passed to a shell)
        model: String,
        /// Validate the unload command without executing it
        #[arg(long)]
        dry_run: bool,
    },
    /// Estimate GGUF / Apple Silicon MLX model VRAM footprint across context windows, KV-cache quantizations, and parallel slots
    #[command(name = "vram-advisor")]
    VramAdvisor {
        /// Path to a GGUF file, .safetensors file, or Apple Silicon MLX model directory
        path: PathBuf,
        /// Target context window in tokens (`8192`, `32768`, `131072`)
        #[arg(long, value_name = "TOKENS", value_parser = parse_vram_ctx_tokens)]
        ctx: Option<u64>,
        /// KV-cache quantization format (`fp16`, `q8_0`, `q4_0`)
        #[arg(long, value_enum, default_value_t = KvQuantArg::Fp16)]
        kv_quant: KvQuantArg,
        /// Concurrent inference request slots (`OLLAMA_NUM_PARALLEL`)
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..=64))]
        parallel: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DiskColorModeArg {
    Type,
    Age,
    Size,
}

impl From<DiskColorModeArg> for DiskColorMode {
    fn from(value: DiskColorModeArg) -> Self {
        match value {
            DiskColorModeArg::Type => DiskColorMode::ByType,
            DiskColorModeArg::Age => DiskColorMode::ByAge,
            DiskColorModeArg::Size => DiskColorMode::BySize,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum DiskSizeBasisArg {
    #[default]
    Allocated,
    Apparent,
}

impl From<DiskSizeBasisArg> for DiskSizeBasis {
    fn from(value: DiskSizeBasisArg) -> Self {
        match value {
            DiskSizeBasisArg::Allocated => DiskSizeBasis::Allocated,
            DiskSizeBasisArg::Apparent => DiskSizeBasis::Apparent,
        }
    }
}

#[derive(Debug, Args)]
pub struct AnalyzeArgs {
    /// Target directory, file path, remote `ssh://[user@]host[:port]/path`, or read-only `rclone:<remote>/<path>` URI to analyze (defaults to current working directory)
    pub path: Option<PathBuf>,
    /// Maximum number of top entries and large files to display
    #[arg(long, default_value_t = 20, conflicts_with = "detach")]
    pub top: usize,
    /// Minimum size threshold for large files (e.g., 100M, 1G, 512K)
    #[arg(long, default_value = "100M", value_parser = parse_human_size, conflicts_with = "detach")]
    pub large: u64,
    /// Optional minimum file age in days
    #[arg(long, conflicts_with = "detach")]
    pub age_days: Option<u64>,
    /// Byte accounting basis (`allocated` physical blocks on disk vs `apparent` logical file size)
    #[arg(long, value_enum, default_value_t = DiskSizeBasisArg::Allocated, conflicts_with = "detach")]
    pub basis: DiskSizeBasisArg,
    /// Display global flat top-N largest files across the full scanned tree
    #[arg(long, conflicts_with = "detach")]
    pub flat: bool,
    /// Display aggregated file extension breakdown across the full scanned tree
    #[arg(long, conflicts_with = "detach")]
    pub extensions: bool,
    /// Display Year×Month file modification age matrix and MIME/category histogram
    #[arg(long, conflicts_with = "detach")]
    pub age_matrix: bool,
    /// Inspect OS/APFS volume space breakdown (purgeable, local snapshots, container siblings, hidden)
    #[arg(long, conflicts_with = "detach")]
    pub breakdown: bool,
    /// Display visual category, age bucket, or relative size tags alongside top entries
    #[arg(long, value_enum, conflicts_with = "detach")]
    pub color_by: Option<DiskColorModeArg>,
    /// Save a persistent disk tree snapshot with an optional label
    #[arg(long, value_name = "LABEL")]
    pub save_snapshot: Option<Option<String>>,
    /// List saved disk tree snapshots
    #[arg(long)]
    pub list_snapshots: bool,
    /// Diff a saved snapshot ID against the live directory (or --after snapshot)
    #[arg(long, value_name = "BEFORE_ID")]
    pub diff: Option<String>,
    /// Optional second snapshot ID when running --diff
    #[arg(long, value_name = "AFTER_ID", requires = "diff")]
    pub after: Option<String>,
    /// Delete a saved disk tree snapshot by ID
    #[arg(long, value_name = "ID")]
    pub delete_snapshot: Option<String>,
    /// Export a disk tree (live target or --snapshot ID) to ncdu JSON format at PATH
    #[arg(long, value_name = "PATH")]
    pub export_ncdu: Option<PathBuf>,
    /// Export a disk tree to ncdu 2.6+ Zstd block-indexed binary snapshot at PATH
    #[arg(long, value_name = "PATH")]
    pub export_ncdu2: Option<PathBuf>,
    /// Import and analyze an ncdu 2.6+ CBOR/Zstd (`\xbfncduEX1`), Broomie binary (`.ncdu2`), or ncdu JSON (`.ncdu`) snapshot from PATH instead of live scanning
    #[arg(long, alias = "import-ncdu", value_name = "PATH")]
    pub import_ncdu2: Option<PathBuf>,
    /// Specific saved snapshot ID to export with --export-ncdu
    #[arg(long, value_name = "ID", requires = "export_ncdu")]
    pub snapshot: Option<String>,
    /// Inspect Linux Btrfs per-codec compression ratio (`compsize` / `BTRFS_IOC_TREE_SEARCH`)
    #[arg(long)]
    pub btrfs_compsize: bool,
    /// Inspect Linux Btrfs quota groups (`qgroup`) accounting
    #[arg(long)]
    pub btrfs_qgroups: bool,
    /// Inspect Linux package-manager disk ownership (packaged vs unpackaged buckets)
    #[arg(long)]
    pub packages: bool,
    /// Maximum number of files to inspect when --packages is set
    #[arg(
        long,
        default_value_t = 50_000,
        value_name = "N",
        requires = "packages"
    )]
    pub max_files: usize,
    /// Directory traversal depth limit for live tree scans/snapshots (default: 3; pass 0 for unlimited)
    #[arg(long, value_name = "N")]
    pub depth: Option<usize>,
    /// Submit the disk scan to the background daemon as a detached job and return immediately
    #[arg(long)]
    pub detach: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DedupeActionArg {
    Trash,
    Reflink,
    Hardlink,
    #[value(name = "extent-dedupe")]
    ExtentDedupe,
}

impl From<DedupeActionArg> for DedupeAction {
    fn from(value: DedupeActionArg) -> Self {
        match value {
            DedupeActionArg::Trash => Self::Trash,
            DedupeActionArg::Reflink => Self::Reflink,
            DedupeActionArg::Hardlink => Self::Hardlink,
            DedupeActionArg::ExtentDedupe => Self::ExtentDedupe,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SmartSelectStrategyArg {
    #[value(name = "lowest-resolution")]
    LowestResolution,
    #[value(name = "smallest-size")]
    SmallestSize,
    #[value(name = "oldest-modified")]
    OldestModified,
    #[value(name = "newest-modified")]
    NewestModified,
    #[value(name = "path-priority")]
    PathPriority,
}

impl From<SmartSelectStrategyArg> for SmartSelectStrategy {
    fn from(value: SmartSelectStrategyArg) -> Self {
        match value {
            SmartSelectStrategyArg::LowestResolution => Self::LowestResolution,
            SmartSelectStrategyArg::SmallestSize => Self::SmallestSize,
            SmartSelectStrategyArg::OldestModified => Self::OldestModified,
            SmartSelectStrategyArg::NewestModified => Self::NewestModified,
            SmartSelectStrategyArg::PathPriority => Self::PathPriority,
        }
    }
}

#[derive(Debug, Args)]
pub struct DupesArgs {
    /// Root path to scan for duplicate files (defaults to current working directory)
    pub path: Option<PathBuf>,
    /// Minimum file size to consider for duplicate hashing (e.g., 1M, 512K)
    #[arg(long, default_value = "1M", value_parser = parse_human_size)]
    pub min_size: u64,
    /// Also report empty directories
    #[arg(long)]
    pub empty: bool,
    /// Also report broken symbolic links
    #[arg(long)]
    pub broken_symlinks: bool,
    /// Run perceptual image/audio/video media deduplication
    #[arg(long)]
    pub media: bool,
    /// Maximum perceptual dHash Hamming distance when --media is set (default: 6)
    #[arg(long, requires = "media")]
    pub max_distance: Option<u32>,
    /// Also scan video files using external ffmpeg CLI in PATH when --media is set
    #[arg(long, requires = "media")]
    pub include_video: bool,
    /// Explicit keeper-preservation strategy when cleaning perceptual media duplicates (--media --clean)
    #[arg(long, value_enum, requires = "media")]
    pub strategy: Option<SmartSelectStrategyArg>,
    /// Scan for structurally broken PNG, JPEG, ZIP, and PDF files
    #[arg(long)]
    pub broken_files: bool,
    /// Scan for files whose extension disagrees with their magic-byte signature
    #[arg(long)]
    pub bad_extensions: bool,
    /// Clean discovered duplicate groups (explicit opt-in; preserves at least one keeper per group)
    #[arg(long)]
    pub clean: bool,
    /// Deduplication strategy for exact duplicate groups (trash, reflink, hardlink, or extent-dedupe; implies --clean)
    #[arg(long, alias = "mode", value_enum)]
    pub action: Option<DedupeActionArg>,
    /// Simulate deduplication without modifying files or moving duplicates to Trash
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt when deduplicating
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Submit the scan to the background daemon as a detached job and return immediately
    #[arg(long)]
    pub detach: bool,
    /// Emit an auditable .sh or .ps1 deduplication script to PATH without executing any deletion
    #[arg(long, value_name = "PATH", conflicts_with = "detach")]
    pub emit_script: Option<PathBuf>,
    /// Always create a pre-mutation snapshot before non-dry-run duplicate cleanup
    #[arg(long, conflicts_with = "no_snapshot")]
    pub snapshot: bool,
    /// Skip pre-mutation snapshot during duplicate cleanup
    #[arg(long, conflicts_with = "snapshot")]
    pub no_snapshot: bool,
}

#[derive(Debug, Args)]
pub struct AgentsArgs {
    #[command(subcommand)]
    pub command: AgentsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum AgentsSubcommand {
    /// List detected coding-agent harness trees and their states
    List {
        /// Show only anomalous agents (TrueZombie, OrphanedHelper, Runaway)
        #[arg(long)]
        anomalies_only: bool,
        /// Highlight duplicate MCP server storm alerts prominently
        #[arg(long)]
        duplicates: bool,
    },
    /// Reap orphaned, zombie, or specified coding-agent processes
    Reap {
        /// Optional target PID (reaps all OrphanedHelper processes if omitted)
        pid: Option<u32>,
        /// Simulate reaping without sending any OS signals
        #[arg(long)]
        dry_run: bool,
        /// Forcefully terminate (skip graceful SIGTERM wait or force zombie parent kill)
        #[arg(long)]
        force: bool,
        /// Terminate entire descendant process subtree
        #[arg(long)]
        tree: bool,
        /// Allow targeting a PID that is not in the detected coding-agent snapshot
        #[arg(long)]
        allow_non_agent: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Show local AI coding-agent token, prompt-cache, and USD cost telemetry (`ccusage`)
    Usage {
        /// Output only the compact single-line status summary
        #[arg(long)]
        statusline: bool,
        /// Filter usage report to a single coding-agent harness ID (e.g. claude, codex)
        #[arg(long, value_name = "ID")]
        harness: Option<String>,
    },
    /// Inspect or rewind high-autonomy Agent Flight Recorder sessions
    Flight(AgentsFlightArgs),
    /// Evaluate coding-agent storage quotas and protected worktrees/active sessions (read-only)
    Quotas,
    /// Sample the MCP runtime behavioral firewall for credential reads, public sockets, and shell spawns (read-only)
    Firewall,
    /// Start the opt-in localhost-only (127.0.0.1 / ::1) OTLP JSON & lifecycle hook ingest server
    Ingest {
        /// Loopback port to listen on
        #[arg(long, default_value_t = 43180)]
        port: u16,
        /// Loopback bind address (127.0.0.1 or ::1; non-loopback addresses are rejected)
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
    },
    /// Inspect ingested agent telemetry sessions, per-repo USD attribution, and stuck-loop alerts
    Sessions {
        /// Maximum number of ingested sessions to display
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
}

#[derive(Debug, Args)]
pub struct AgentsFlightArgs {
    #[command(subcommand)]
    pub command: Option<AgentsFlightSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum AgentsFlightSubcommand {
    /// List recorded high-autonomy Agent Flight Recorder sessions (default)
    List {
        /// Maximum number of flight sessions to display
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Rewind a checkpointed flight session back to its pre-session CoW snapshot
    Rewind {
        /// Flight session ID
        session_id: String,
        /// Terminate the live agent process subtree after restoring files
        #[arg(long)]
        terminate: bool,
        /// Preview rewind without modifying workspace files or terminating processes
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormatArg {
    Table,
    Json,
    Md,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Lookback window (e.g., 24h, 7d, 30d)
    #[arg(long, default_value = "7d", value_parser = parse_duration_hours)]
    pub since: i64,
    /// Output format
    #[arg(long, value_enum, default_value_t = ReportFormatArg::Table)]
    pub format: ReportFormatArg,
}

#[derive(Debug, Args)]
pub struct RadarArgs {
    #[command(subcommand)]
    pub command: RadarSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RadarSubcommand {
    /// Capture a snapshot of hot directories into telemetry.db
    Snapshot,
    /// Inspect OS Junk Radar background timer status
    Status,
    /// Install or uninstall the OS background Junk Radar snapshot timer
    InstallTimer {
        /// Snapshot interval in minutes
        #[arg(long, default_value_t = 60)]
        interval: u64,
        /// Uninstall the background timer instead of installing it
        #[arg(long)]
        uninstall: bool,
        /// Preview timer installation/removal without modifying OS units
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct SentinelArgs {
    #[command(subcommand)]
    pub command: SentinelSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum SentinelSubcommand {
    /// Run the opt-in Sentinel Trash-Watcher in the foreground (read-only: never auto-deletes)
    Run {
        /// Disable desktop notifications when uninstalled or trashed apps are detected
        #[arg(long)]
        no_notify: bool,
    },
    /// Show Sentinel background service status and active watch directories
    Status,
    /// List recently recorded Sentinel uninstalled-app remnant events
    Events {
        /// Maximum number of recent events to display
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Acknowledge and clear a recorded Sentinel uninstalled-app remnant event by ID
    Ack {
        /// Sentinel event ID to acknowledge
        #[arg(value_name = "ID")]
        id: i64,
    },
    /// Install the opt-in OS background service for Sentinel (`broomie sentinel run`)
    Install {
        /// Preview service installation without modifying OS units
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Uninstall the OS background service for Sentinel
    Uninstall {
        /// Preview service removal without modifying OS units
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Clean safe leftover remnants recorded for a Sentinel event ID (moves to Trash by default)
    Clean {
        /// Sentinel event ID to clean leftovers for
        event_id: i64,
        /// Simulate cleanup without moving files to Trash
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct StartupArgs {
    #[command(subcommand)]
    pub command: StartupSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum StartupSubcommand {
    /// List startup applications and user background services
    List,
    /// Enable a startup entry by ID
    Enable {
        /// Startup entry ID
        id: String,
        /// Preview enabling the startup entry without modifying OS config
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Disable a startup entry by ID
    Disable {
        /// Startup entry ID
        id: String,
        /// Preview disabling the startup entry without modifying OS config
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AutostartModeArg {
    Daemon,
    Gui,
    Sentinel,
}

impl From<AutostartModeArg> for AutoStartMode {
    fn from(value: AutostartModeArg) -> Self {
        match value {
            AutostartModeArg::Daemon => AutoStartMode::Daemon,
            AutostartModeArg::Gui => AutoStartMode::Gui,
            AutostartModeArg::Sentinel => AutoStartMode::Sentinel,
        }
    }
}

#[derive(Debug, Args)]
pub struct AutostartArgs {
    #[command(subcommand)]
    pub command: AutostartSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum AutostartSubcommand {
    /// Inspect current OS login auto-start configuration
    Status,
    /// Enable Broomie to start automatically on OS login
    Enable {
        /// Launch target mode
        #[arg(long, value_enum, default_value_t = AutostartModeArg::Daemon)]
        mode: AutostartModeArg,
        /// Preview autostart enable without modifying OS login entries
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Disable Broomie OS login auto-start
    Disable {
        /// Preview autostart disable without modifying OS login entries
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct UninstallArgs {
    #[command(subcommand)]
    pub command: Option<UninstallSubcommand>,
    /// Application name or identifier to uninstall (lists apps & remnants when omitted)
    pub app: Option<String>,
    /// Remove only leftover config/cache/data remnants without uninstalling the package
    #[arg(long)]
    pub remnants_only: bool,
    /// Preserve personal user data remnants (documents, databases, profiles) when uninstalling
    #[arg(long)]
    pub keep_data: bool,
    /// Scan and display confidence-tagged orphaned application data leftovers
    #[arg(long)]
    pub orphans: bool,
    /// Factory-reset an installed app by trashing caches/preferences while preserving user data and the app binary
    #[arg(long, conflicts_with_all = ["orphans", "remnants_only", "force"])]
    pub reset: bool,
    /// Force-uninstall an app or bundle by target path (scans related remnants and trashes target + leftovers)
    #[arg(long, value_name = "PATH", conflicts_with_all = ["orphans", "remnants_only", "reset"])]
    pub force: Option<PathBuf>,
    /// Simulate uninstallation without deleting files or running package uninstallers
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Always create a pre-mutation snapshot before non-dry-run uninstallation
    #[arg(long, conflicts_with = "no_snapshot")]
    pub snapshot: bool,
    /// Skip pre-mutation snapshot during uninstallation
    #[arg(long, conflicts_with = "snapshot")]
    pub no_snapshot: bool,
}

#[derive(Debug, Subcommand)]
pub enum UninstallSubcommand {
    /// Zero-driver before/after install snapshot trace management
    Trace(UninstallTraceArgs),
}

#[derive(Debug, Args)]
pub struct UninstallTraceArgs {
    #[command(subcommand)]
    pub command: UninstallTraceSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum UninstallTraceSubcommand {
    /// Capture a pre-install filesystem baseline snapshot
    Start {
        /// Human-readable label for this baseline snapshot
        label: String,
        /// Optional root directory(ies) to trace (repeatable; defaults to OS app/config roots)
        #[arg(long = "root", value_name = "DIR")]
        roots: Vec<PathBuf>,
        /// Write the captured InstallSnapshot JSON to a file for later `diff --baseline`
        #[arg(long, value_name = "BASELINE_JSON")]
        out: Option<PathBuf>,
    },
    /// Diff the live filesystem against a baseline snapshot and save the install trace
    Diff {
        /// Application name to associate with the install trace
        app_name: String,
        /// Path to baseline InstallSnapshot JSON file created by `uninstall trace start --out`
        #[arg(long, value_name = "FILE")]
        baseline: PathBuf,
    },
    /// List saved install traces
    List {
        /// Maximum number of install traces to display
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Delete a saved install trace by ID
    Delete {
        /// Install trace ID
        id: String,
    },
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Continuously sample and stream telemetry at a fixed interval
    #[arg(long, conflicts_with = "prometheus")]
    pub watch: bool,
    /// Sampling interval in seconds when --watch or --prometheus is enabled (clamped to 1..=3600)
    #[arg(long, default_value_t = 2)]
    pub interval: u64,
    /// Optional maximum number of ticks to emit in --watch mode
    #[arg(long, conflicts_with = "prometheus")]
    pub count: Option<usize>,
    /// Include live per-process and per-host network bandwidth telemetry
    #[arg(long, conflicts_with = "prometheus")]
    pub bandwidth: bool,
    /// Include an explicit diagnostic note confirming zero-driver kernel socket counters are active (no raw wire packet capture)
    #[arg(long, conflicts_with = "prometheus")]
    pub packet_probe: bool,
    /// Include deep platform sensors (Apple Silicon power/thermals, Linux PSI, GPU/VRAM)
    #[arg(long, conflicts_with = "prometheus")]
    pub sensors: bool,
    /// Include OS boot-time Gantt profiler breakdown
    #[arg(long, conflicts_with = "prometheus")]
    pub boot: bool,
    /// Run a foreground read-only OpenMetrics / Prometheus `/metrics` HTTP server (e.g. `:9100` or `127.0.0.1:9100`)
    #[arg(
        long,
        value_name = "ADDR",
        num_args = 0..=1,
        conflicts_with = "json"
    )]
    pub prometheus: Option<Option<String>>,
}

#[derive(Debug, Args)]
pub struct TelemetryArgs {
    #[command(subcommand)]
    pub command: TelemetrySubcommand,
}

#[derive(Debug, Subcommand)]
pub enum TelemetrySubcommand {
    /// Sample live per-process and per-host network bandwidth
    Bandwidth {
        /// Include an explicit diagnostic note confirming zero-driver kernel socket counters are active (no raw wire packet capture)
        #[arg(long)]
        packet_probe: bool,
    },
    /// Sample deep platform sensors (Apple Silicon power/thermals, Linux PSI, GPU/VRAM)
    Sensors,
    /// Profile OS boot phases and slowest startup services
    Boot,
}

#[derive(Debug, Args)]
pub struct SmartArgs {
    #[command(subcommand)]
    pub command: Option<SmartSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum SmartSubcommand {
    /// Plain-English DriveDx S.M.A.R.T. narrative and estimated remaining SSD lifetime
    Story {
        /// Optional device ID to inspect (e.g. /dev/nvme0n1)
        #[arg(long, value_name = "DEVICE")]
        device: Option<String>,
    },
    /// Probe SSD TRIM/discard capability and optionally run a non-destructive healthy-drive benchmark
    #[command(name = "trim-bench")]
    TrimBench {
        /// Optional device ID to probe
        #[arg(long, value_name = "DEVICE")]
        device: Option<String>,
        /// Optional directory on a Healthy drive for a bounded sequential read/write benchmark
        #[arg(long, value_name = "DIR")]
        benchmark_dir: Option<PathBuf>,
    },
    /// Export an RMA diagnostic bundle (.zip with PDF 1.4/MD/JSON, or standalone .pdf/.md/.json)
    #[command(name = "rma-bundle")]
    RmaBundle {
        /// Destination file path (.zip, .pdf, .md, or .json)
        #[arg(value_name = "OUT_PATH")]
        out_path: PathBuf,
        /// Optional device ID filter
        #[arg(long, value_name = "DEVICE")]
        device: Option<String>,
    },
    /// Emergency pre-failure evacuation wizard (strictly read-only on source, atomic copy to separate drive)
    Evacuate {
        /// Source mountpoint or directory on the degrading drive (read-only)
        #[arg(long, value_name = "DIR")]
        source: PathBuf,
        /// Destination directory on a separate physical drive
        #[arg(long, value_name = "DIR")]
        dest: PathBuf,
        /// Optional device ID associated with the failing drive
        #[arg(long, value_name = "DEVICE")]
        device: Option<String>,
        /// Explicitly allow evacuation when backing physical drive relationship is Unknown (SameDrive remains blocked)
        #[arg(long)]
        allow_unknown_dest: bool,
        /// Include advisory note for ddrescue -m domain disk image fallback
        #[arg(long)]
        include_disk_image_fallback: bool,
        /// Preview evacuation plan without copying files
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Query Scrutiny-class S.M.A.R.T. time-series history, velocity, NVMe 2.0 logs, and USB bridge diagnostics
    History {
        /// Optional device ID filter (e.g. /dev/nvme0n1)
        #[arg(long, value_name = "DEVICE")]
        device: Option<String>,
        /// Maximum number of history samples to retrieve
        #[arg(long, default_value_t = 90, value_name = "N")]
        limit: usize,
    },
    /// Strictly read-only (O_RDONLY) sequential surface read-latency profiler with thermal pause
    #[command(name = "surface-scan")]
    SurfaceScan {
        /// Block device or disk image path (strictly O_RDONLY, zero writes)
        #[arg(value_name = "SOURCE")]
        source: PathBuf,
        /// Read chunk size in bytes (4 KiB .. 16 MiB)
        #[arg(long, default_value_t = 1_048_576, value_name = "BYTES")]
        chunk_bytes: usize,
        /// Target heatmap resolution bins (1 .. 512)
        #[arg(long, default_value_t = 64, value_name = "BINS")]
        bins: usize,
        /// Optional maximum byte span to sample
        #[arg(long, value_name = "BYTES")]
        max_bytes: Option<u64>,
        /// Starting byte offset
        #[arg(long, default_value_t = 0, value_name = "BYTES")]
        start_offset: u64,
    },
}

#[derive(Debug, Args)]
pub struct CloudArgs {
    #[command(subcommand)]
    pub command: CloudSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CloudSubcommand {
    /// Show read-only local hydrated storage and placeholder summary across cloud providers
    Summary,
    /// Evict local SSD blocks of aged hydrated cloud files without deleting authoritative cloud copies
    Dehydrate {
        /// Simulate cloud dehydration without evicting local file blocks
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct PrivacyArgs {
    #[command(subcommand)]
    pub command: PrivacySubcommand,
}

#[derive(Debug, Subcommand)]
pub enum PrivacySubcommand {
    /// Inspect per-domain cookies, history, and local/IndexedDB/ServiceWorker storage across browsers
    Domains,
    /// Scan and optionally clean OS activity traces (recently-used.xbel, MRUs, jump lists)
    Traces {
        /// Move safe cleanable OS activity traces to Trash (never deletes shell history)
        #[arg(long)]
        clean: bool,
        /// Simulate cleaning without moving files to Trash
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt when --clean is used
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Exit with code 3 when security/privacy audit findings are present
    #[arg(long, global = true)]
    pub fail_on_findings: bool,
    #[command(subcommand)]
    pub command: AuditSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum AuditSubcommand {
    /// Audit OS persistence mechanisms and verify local code signatures / package ownership
    Persistence {
        /// Include VerifiedOs system binaries in the output (hidden by default)
        #[arg(long)]
        all: bool,
        /// Opt-in VirusTotal v3 SHA-256 reputation lookup (requires virustotal_api_key in config)
        #[arg(long, value_name = "SHA256")]
        vt_lookup: Option<String>,
    },
    /// Audit developer secret and credential hygiene (strictly redacted; never prints raw secrets)
    Secrets {
        /// Maximum number of files to inspect
        #[arg(
            long,
            default_value_t = 500,
            value_name = "N",
            conflicts_with = "fix_ssh"
        )]
        max_files: usize,
        /// Remediate weak private SSH key permissions to 0600 inside ~/.ssh
        #[arg(long, value_name = "PATH")]
        fix_ssh: Option<PathBuf>,
        /// Filter findings using a CEL-style expression (e.g., "severity == 'High' && path.contains('cursor')")
        #[arg(long, value_name = "CEL_EXPR", conflicts_with = "fix_ssh")]
        filter: Option<String>,
        /// Opt-in live token verification for supported provider prefixes (disabled by default)
        #[arg(long, conflicts_with = "fix_ssh")]
        verify_live: bool,
        /// Simulate SSH permission fix without modifying file mode
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt when --fix-ssh is used
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Audit MCP supply-chain security (BLAKE3 schema pinning, poisoning, toxic data-flows)
    Mcp {
        /// Probe live MCP stdio servers (tools/list, resources/list, prompts/list) with bounded 2s timeout
        #[arg(long)]
        probe_live: bool,
        /// Approve and pin the current manifest/entrypoint BLAKE3 baseline for SERVER_ID
        #[arg(long, value_name = "SERVER_ID")]
        pin: Option<String>,
        /// Optional project root directory(ies) to scan for .mcp.json and skill files
        #[arg(long = "project-root", value_name = "DIR")]
        project_roots: Vec<PathBuf>,
    },
    /// Audit cross-platform application privacy permissions (Flatpak, TCC, ConsentStore)
    Permissions,
}

#[derive(Debug, Args)]
pub struct ScrubArgs {
    /// File path(s) to inspect or scrub embedded metadata from (JPEG, PNG, WebP, PDF)
    #[arg(required_unless_present = "paths_from", num_args = 0..)]
    pub paths: Vec<PathBuf>,
    /// Read target file paths from FILE (or `-` for stdin)
    #[arg(long = "paths-from", value_name = "FILE|-")]
    pub paths_from: Option<PathBuf>,
    /// Expect NUL-delimited (`\0`) entries when reading --paths-from
    #[arg(short = '0', long = "null", requires = "paths_from")]
    pub null_delimited: bool,
    /// Inspect embedded metadata only without modifying files
    #[arg(long)]
    pub inspect: bool,
    /// Simulate metadata scrubbing without modifying files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt when scrubbing files
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct SanitizeArgs {
    #[command(subcommand)]
    pub command: SanitizeSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum SanitizeSubcommand {
    /// Probe backing volume/device for SSD wear-leveling, CoW filesystem, and NIST SP 800-88 Rev. 2 guidance
    Probe {
        /// Target file or directory path on the volume to probe
        path: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct ExtensionsArgs {
    #[command(subcommand)]
    pub command: ExtensionsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum ExtensionsSubcommand {
    /// List installed browser extensions with version, size, enabled state, and high-risk permission flags
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpdateChannelArg {
    Stable,
    Beta,
}

impl From<UpdateChannelArg> for UpdateChannel {
    fn from(value: UpdateChannelArg) -> Self {
        match value {
            UpdateChannelArg::Stable => Self::Stable,
            UpdateChannelArg::Beta => Self::Beta,
        }
    }
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Check GitHub Releases without downloading or modifying binaries (default)
    #[arg(long)]
    pub check: bool,
    /// Bypass the 12-hour update check cache, and with --apply force-stop any busy background daemon
    #[arg(long)]
    pub force: bool,
    /// Download, SHA-256 verify, extract, and atomically install the latest GitHub release
    #[arg(long, conflicts_with = "check")]
    pub apply: bool,
    /// Release stream channel to check or install (`stable` or `beta`; defaults to config `update_channel`)
    #[arg(long, value_enum)]
    pub channel: Option<UpdateChannelArg>,
    /// Download, verify, and stage the update into `update_handoff.json` without swapping or restarting yet
    #[arg(long, conflicts_with = "check")]
    pub stage_only: bool,
    /// Skip interactive confirmation prompt when --apply or --stage-only is used
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// GitHub repository slug (`owner/repo`) to check for releases
    #[arg(long, default_value = "era-oss/broomie")]
    pub repo: String,
}

#[derive(Debug, Args)]
pub struct OutdatedArgs {
    /// Exit with code 3 when outdated packages are detected
    #[arg(long)]
    pub exit_code: bool,
}

#[derive(Debug, Args)]
pub struct UpgradeArgs {
    /// Execute eligible Ready upgrades (default is read-only preview)
    #[arg(long)]
    pub apply: bool,
    /// Simulate upgrade execution without spawning package managers
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt when --apply is used
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Include only these package manager IDs (repeatable)
    #[arg(long = "manager", value_name = "M")]
    pub manager: Vec<String>,
    /// Exclude these package manager IDs (repeatable)
    #[arg(long = "exclude-manager", value_name = "M")]
    pub exclude_manager: Vec<String>,
    /// Pin packages (name or manager:name) so they are skipped during upgrade (repeatable)
    #[arg(long = "pin", value_name = "PKG")]
    pub pin: Vec<String>,
    /// Skip a specific `package@version` or `manager:package@version` persistently in config
    #[arg(long = "skip-version", value_name = "PKG@VER")]
    pub skip_version: Vec<String>,
    /// Include previously skipped package versions during this upgrade run
    #[arg(long = "include-skipped")]
    pub include_skipped: bool,
    /// Minimum release age in days required before upgrading (supply-chain cooldown)
    #[arg(long, value_name = "N")]
    pub min_age_days: Option<u32>,
    /// Opt-in pre-upgrade CoW/Time Machine snapshot hook before applying upgrades
    #[arg(long)]
    pub snapshot: bool,
    /// Remote SSH host specification(s) (`[user@]host[:port]` or `ssh://[user@]host[:port]`) for cascading upgrade
    #[arg(
        long = "remote",
        value_name = "HOST_SPEC",
        num_args = 1..,
        conflicts_with_all = ["manager", "exclude_manager", "pin", "skip_version", "include_skipped", "min_age_days", "snapshot"]
    )]
    pub remote: Vec<String>,
    /// Optional non-shell pre-upgrade hook command to run on each remote host before upgrading
    #[arg(long = "pre-hook", value_name = "HOOK", requires = "remote")]
    pub pre_hook: Option<String>,
    /// Optional non-shell post-upgrade hook command to run on each remote host after upgrading
    #[arg(long = "post-hook", value_name = "HOOK", requires = "remote")]
    pub post_hook: Option<String>,
}

#[derive(Debug, Args)]
pub struct BundleArgs {
    #[command(subcommand)]
    pub command: BundleSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum BundleSubcommand {
    /// Export installed package managers and Sparkle apps into a declarative MachineBundle JSON
    Export {
        /// Optional output file path for the MachineBundle JSON
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Diff the current machine's installed packages against a baseline MachineBundle JSON file
    Diff {
        /// Path to baseline MachineBundle JSON file
        #[arg(value_name = "BASELINE_FILE")]
        baseline: PathBuf,
    },
    /// Verify live machine packages and Sparkle apps against a baseline MachineBundle JSON file
    Verify {
        /// Path to baseline MachineBundle JSON file
        #[arg(value_name = "BASELINE_JSON")]
        baseline: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct OptimizeArgs {
    #[command(subcommand)]
    pub command: Option<OptimizeSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum OptimizeSubcommand {
    /// Apply a detected optimization recommendation by ID after reviewing its 4-part summary
    Apply(OptimizeApplyArgs),
    /// Compact WSL2 / Docker Desktop `.vhdx` virtual disks on Windows (with optional Docker prune)
    #[command(name = "wsl-compact")]
    WslCompact(OptimizeWslCompactArgs),
}

#[derive(Debug, Args)]
pub struct OptimizeWslCompactArgs {
    /// Prune unused Docker objects (`docker system prune -f`) before shutting down WSL
    #[arg(long)]
    pub prune_docker: bool,
    /// Target specific WSL distro names (repeatable; compacts all detected distros when omitted)
    #[arg(long = "distro", value_name = "NAME")]
    pub distros: Vec<String>,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct OptimizeApplyArgs {
    /// Optimization recommendation ID (e.g., opt.storage.fstrim_now)
    pub id: String,
    /// Simulate applying the optimization without executing commands
    #[arg(long)]
    pub dry_run: bool,
    /// Authenticate for elevated administrator actions when required
    #[arg(long)]
    pub elevate: bool,
    /// Read the admin password from stdin (requires -y/--yes unless --dry-run)
    #[arg(long)]
    pub password_stdin: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Always create a pre-mutation snapshot before non-dry-run optimization
    #[arg(long, conflicts_with = "no_snapshot")]
    pub snapshot: bool,
    /// Skip pre-mutation snapshot during optimization
    #[arg(long, conflicts_with = "snapshot")]
    pub no_snapshot: bool,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Maximum number of audit log entries to display (clamped to 1..=500)
    #[arg(long, default_value_t = 30)]
    pub limit: usize,
    /// Verify the BLAKE3 hash-chained audit ledger integrity (exits non-zero on tamper)
    #[arg(long)]
    pub verify_chain: bool,
    /// Filter entries by exact cleaner or rule identifier
    #[arg(long, value_name = "CLEANER_ID")]
    pub cleaner: Option<String>,
    /// Filter entries by exact outcome (e.g. Deleted, Trashed, Skipped, DryRun, Failed)
    #[arg(long, value_name = "OUTCOME")]
    pub outcome: Option<String>,
    /// Filter entries by exact deletion mode (e.g. DryRun, Trash, Permanent, Shred)
    #[arg(long, value_name = "MODE")]
    pub mode: Option<String>,
    /// Filter entries by exact session identifier
    #[arg(long, value_name = "SESSION_ID")]
    pub session: Option<String>,
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    #[command(subcommand)]
    pub command: DaemonSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum DaemonSubcommand {
    /// Run the Broomie IPC daemon in the foreground
    Run {
        /// Idle auto-exit timeout in seconds (defaults to config daemon_idle_timeout_secs)
        #[arg(long, value_name = "SECS")]
        idle_timeout: Option<u64>,
        /// Keep daemon running persistently without idle exit
        #[arg(long, conflicts_with = "idle_timeout")]
        no_idle_exit: bool,
        /// Embed the Sentinel Trash-Watcher loop inside the daemon (implies persistent)
        #[arg(long)]
        embed_sentinel: bool,
        /// Run persistently in headless server/homelab mode (keeps fast loop ticking with 0 clients)
        #[arg(long, conflicts_with = "idle_timeout")]
        headless: bool,
    },
    /// Spawn the detached background daemon if not already running
    Start {
        /// Idle auto-exit timeout in seconds (defaults to config daemon_idle_timeout_secs)
        #[arg(long, value_name = "SECS")]
        idle_timeout: Option<u64>,
        /// Keep daemon running persistently without idle exit
        #[arg(long, conflicts_with = "idle_timeout")]
        no_idle_exit: bool,
        /// Embed the Sentinel Trash-Watcher loop inside the daemon (implies persistent)
        #[arg(long)]
        embed_sentinel: bool,
        /// Run persistently in headless server/homelab mode (keeps fast loop ticking with 0 clients)
        #[arg(long, conflicts_with = "idle_timeout")]
        headless: bool,
    },
    /// Stop the running background daemon
    Stop {
        /// Force shutdown even if background jobs or mutating tasks are active
        #[arg(long)]
        force: bool,
    },
    /// Inspect background daemon status and runtime diagnostics
    Status,
    /// List active and recently finished background jobs
    Jobs,
    /// Attach to a background job and stream its progress/result (NDJSON with --json; Ctrl+C detaches cleanly)
    Attach {
        /// Background job ID (e.g., job-1)
        job_id: String,
    },
    /// Cancel a running background job by ID
    Cancel {
        /// Background job ID (e.g., job-1)
        job_id: String,
    },
    /// Print the self-describing JSON Schema for the daemon NDJSON IPC protocol
    Schema,
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Target shell for completion script generation
    #[arg(value_enum)]
    pub shell: Shell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConflictPolicyArg {
    Rename,
    Skip,
}

impl From<ConflictPolicyArg> for ConflictPolicy {
    fn from(value: ConflictPolicyArg) -> Self {
        match value {
            ConflictPolicyArg::Rename => ConflictPolicy::Rename,
            ConflictPolicyArg::Skip => ConflictPolicy::Skip,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanModeArg {
    Unused,
    Full,
}

impl From<ScanModeArg> for ScanMode {
    fn from(value: ScanModeArg) -> Self {
        match value {
            ScanModeArg::Unused => ScanMode::UnusedOnly,
            ScanModeArg::Full => ScanMode::FullRaw,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MediaCategoryArg {
    Image,
    #[value(alias = "document")]
    Doc,
    Archive,
    Audio,
    Video,
    #[value(alias = "database")]
    Db,
    Other,
}

impl From<MediaCategoryArg> for MediaCategory {
    fn from(value: MediaCategoryArg) -> Self {
        match value {
            MediaCategoryArg::Image => MediaCategory::Image,
            MediaCategoryArg::Doc => MediaCategory::Document,
            MediaCategoryArg::Archive => MediaCategory::Archive,
            MediaCategoryArg::Audio => MediaCategory::Audio,
            MediaCategoryArg::Video => MediaCategory::Video,
            MediaCategoryArg::Db => MediaCategory::Database,
            MediaCategoryArg::Other => MediaCategory::Other,
        }
    }
}

#[derive(Debug, Args)]
pub struct VaultArgs {
    #[command(subcommand)]
    pub command: VaultSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum VaultSubcommand {
    /// Protect a file in the zero-copy CoW Recovery Vault
    Protect {
        /// File path to snapshot into the vault
        path: PathBuf,
        /// Optional watched root directory containing PATH
        #[arg(long, value_name = "DIR")]
        watched_root: Option<PathBuf>,
    },
    /// List protected recovery vault entries
    List {
        /// Maximum number of vault entries to display
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Restore a protected vault entry back to its original path or --dest
    Restore {
        /// Vault entry ID
        entry_id: String,
        /// Optional destination file path override
        #[arg(long, value_name = "PATH")]
        dest: Option<PathBuf>,
        /// File collision policy when destination already exists
        #[arg(long, value_enum, default_value_t = ConflictPolicyArg::Rename)]
        conflict: ConflictPolicyArg,
        /// Preview restore without writing files
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Prune expired and over-quota recovery vault snapshots
    Prune {
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Clone, Args, Default)]
pub struct RecoverInlineUnlockArgs {
    /// Unlock an encrypted SOURCE inline in RAM using passphrase from stdin before running
    #[arg(
        long,
        conflicts_with_all = ["unlock_recovery_key_stdin", "unlock_key_file", "unlocked_session"]
    )]
    pub unlock_passphrase_stdin: bool,
    /// Unlock an encrypted SOURCE inline in RAM using recovery key from stdin before running
    #[arg(
        long,
        conflicts_with_all = ["unlock_passphrase_stdin", "unlock_key_file", "unlocked_session"]
    )]
    pub unlock_recovery_key_stdin: bool,
    /// Unlock an encrypted SOURCE inline in RAM using passphrase/key read from a local secret file
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["unlock_passphrase_stdin", "unlock_recovery_key_stdin", "unlocked_session"]
    )]
    pub unlock_key_file: Option<PathBuf>,
    /// Encrypted container kind hint for inline unlock (luks2, bitlocker, filevault)
    #[arg(long, value_enum)]
    pub unlock_kind: Option<EncryptedContainerKindArg>,
    /// Optional partition byte offset for inline encrypted volume unlock
    #[arg(long, value_name = "BYTES")]
    pub unlock_offset: Option<u64>,
    /// Optional partition byte length for inline encrypted volume unlock
    #[arg(long, value_name = "BYTES")]
    pub unlock_length: Option<u64>,
}

impl RecoverInlineUnlockArgs {
    #[must_use]
    pub fn is_requested(&self) -> bool {
        self.unlock_passphrase_stdin
            || self.unlock_recovery_key_stdin
            || self.unlock_key_file.is_some()
    }
}

#[derive(Debug, Args)]
pub struct RecoverArgs {
    #[command(subcommand)]
    pub command: RecoverSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RecoverSubcommand {
    /// 1-click undo of a Broomie Trash audit session
    Undo(RecoverUndoArgs),
    /// Search or restore items in the OS Trash / Recycle Bin
    Trash(RecoverTrashArgs),
    /// List, browse, or restore from read-only filesystem/OS snapshots
    Snapshots(RecoverSnapshotsArgs),
    /// List recovery drives/volumes or inspect a block device or disk image
    Drives(RecoverDrivesArgs),
    /// Deep-scan a volume or disk image for deleted/carved files
    Scan(RecoverScanArgs),
    /// Safely export recovered candidates from a scan session to another drive
    Export(RecoverExportArgs),
    /// Create or resume a byte-to-byte disk image (.img + .map)
    Image(RecoverImageArgs),
    /// Search for existing, backup-GPT, or lost/deleted partitions (strictly read-only)
    Partitions(RecoverPartitionsArgs),
    /// List, inspect, or delete saved recovery scan sessions
    Sessions(RecoverSessionsArgs),
    /// Repair a truncated/broken MP4 or MOV recording using a healthy reference file
    #[command(name = "repair-mp4", alias = "untrunc")]
    RepairMp4(RecoverRepairMp4Args),
    /// Create or resume a 4-phase GNU ddrescue disk image (.img + .mapfile)
    Ddrescue(RecoverImageArgs),
    /// Build a SleuthKit mactime-compatible MACB forensic timeline from a recovery session or source
    Macb(RecoverMacbArgs),
    /// Search unallocated extents (or raw sectors) for literal keywords or regular expressions
    Search(RecoverSearchArgs),
    /// Diff or roll back Linux Btrfs Snapper snapshots
    Snapper(RecoverSnapperArgs),
    /// Unlock an encrypted volume (LUKS2, BitLocker, FileVault) strictly in RAM (stdin secret only)
    Unlock(RecoverUnlockArgs),
    /// Close an in-RAM unlocked recovery volume session ID
    Lock {
        /// Unlocked recovery session ID
        session_id: String,
    },
    /// Read bounded read-only hex bytes from a recovery source device, disk image, or unlocked:// URI
    Hex(RecoverHexArgs),
    /// Interactive read-only hex/structure inspector with entropy sparkline, MBR/GPT/MFT/ext4/ZIP/MP4/SQLite overlays, and bounded hex/ASCII search
    #[command(name = "hex-inspect")]
    HexInspect(RecoverHexInspectArgs),
    /// Pure-Rust O_RDONLY SQLite forensic salvage (B-tree, freelist, companion -wal/-shm -> new .sqlite or .sql on another drive)
    #[command(name = "sqlite")]
    Sqlite(RecoverSqliteArgs),
    /// Pure-Rust O_RDONLY Git loose object & .pack stream forensic salvage onto a separate drive
    #[command(name = "git-salvage")]
    GitSalvage(RecoverGitSalvageArgs),
    /// Check whether a destination directory resides on a physically separate drive from SOURCE
    #[command(name = "check-dest")]
    CheckDest(RecoverCheckDestArgs),
    /// Reload external custom file-carving signatures (embedded defaults plus optional user TOML rules)
    #[command(name = "reload-rules")]
    ReloadRules {
        /// Optional path to user external carving rules TOML file
        #[arg(long, value_name = "FILE")]
        path: Option<PathBuf>,
    },
    /// Reference-free ACR camera video stitcher (GoPro/DJI/Sony/Insta360)
    #[command(name = "acr-stitch")]
    AcrStitch(RecoverAcrStitchArgs),
    /// Assemble and scan a strictly read-only Virtual Software RAID / NAS array
    #[command(name = "raid-scan")]
    RaidScan(RecoverRaidScanArgs),
    /// Automatically rank candidate RAID geometries when mdadm/LVM superblocks are wiped
    #[command(name = "raid-solve")]
    RaidSolve(RecoverRaidSolveArgs),
    /// Export or import deterministic, BLAKE3-verified portable .bscan scan sessions
    #[command(name = "session")]
    Session(RecoverPortableSessionArgs),
    /// Scan and optionally extract locally from a remote NAS disk/image over hardened read-only SSH
    #[command(name = "remote-scan")]
    RemoteScan(RecoverRemoteScanArgs),
    /// Roll back or restore files from a PreMutationGuard SnapshotRef (JSON string, @FILE, or -)
    #[command(name = "rollback-snapshot")]
    RollbackSnapshot {
        /// SnapshotRef JSON payload, `@FILE` / path to a JSON file, or `-` for stdin
        #[arg(value_name = "REF")]
        snapshot_ref: String,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Search unified point-in-time file history across Snapper/ZFS/APFS/VSS/Timeshift or diff two snapshots
    #[command(name = "snapshot-history")]
    SnapshotHistory(RecoverSnapshotHistoryArgs),
}

impl RecoverSubcommand {
    /// Returns `true` when this recovery command acquires an in-RAM unlock credential.
    #[must_use]
    pub fn uses_unlock_credential(&self) -> bool {
        match self {
            Self::Unlock(_) => true,
            Self::Drives(a) => a.unlock.is_requested(),
            Self::Scan(a) => a.unlock.is_requested(),
            Self::Partitions(a) => a.unlock.is_requested(),
            Self::Macb(a) => a.unlock.is_requested(),
            Self::Search(a) => a.unlock.is_requested(),
            Self::Hex(a) => a.unlock.is_requested(),
            Self::CheckDest(a) => a.unlock.is_requested(),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum MdatStrategyArg {
    Strict,
    #[default]
    Interleaved,
    Headerless,
}

impl From<MdatStrategyArg> for MdatStrategy {
    fn from(value: MdatStrategyArg) -> Self {
        match value {
            MdatStrategyArg::Strict => MdatStrategy::StrictSequential,
            MdatStrategyArg::Interleaved => MdatStrategy::InterleavedAvScan,
            MdatStrategyArg::Headerless => MdatStrategy::MdatHeaderlessRecovery,
        }
    }
}

#[derive(Debug, Args)]
pub struct RecoverRepairMp4Args {
    /// Broken or truncated MP4/MOV file path
    #[arg(long, value_name = "FILE")]
    pub broken: PathBuf,
    /// Healthy reference MP4/MOV file path with matching codec parameters
    #[arg(long, value_name = "FILE")]
    pub reference: PathBuf,
    /// Destination path for the repaired MP4/MOV file
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
    /// Scanning strategy for broken MP4/MOV `mdat` payload
    #[arg(long, value_enum, default_value_t = MdatStrategyArg::Interleaved)]
    pub strategy: MdatStrategyArg,
    /// Simulate MP4 repair without writing output file
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct RecoverMacbArgs {
    /// Recovery session ID or source block device / disk image path
    #[arg(value_name = "SOURCE")]
    pub source: String,
    /// Clustering window in seconds for grouping nearby MACB events
    #[arg(long, default_value_t = 300, value_name = "SECS")]
    pub cluster_window_secs: i64,
    /// Output SleuthKit mactime-compatible CSV instead of a table
    #[arg(long)]
    pub csv: bool,
    /// Optional in-RAM unlocked/RAID session ID when SOURCE is an encrypted/RAID volume
    #[arg(long, value_name = "SESSION_ID")]
    pub unlocked_session: Option<String>,
    /// Explicitly allow scanning a failing S.M.A.R.T. drive when SOURCE is a device path
    #[arg(long)]
    pub allow_failing_drive: bool,
    #[command(flatten)]
    pub unlock: RecoverInlineUnlockArgs,
}

#[derive(Debug, Args)]
pub struct RecoverSearchArgs {
    /// Source block device, disk image, or unlocked:// / raid:// URI (strictly read-only)
    #[arg(value_name = "SOURCE")]
    pub source: PathBuf,
    /// Literal keyword or regex pattern to search for (repeatable)
    #[arg(long = "pattern", short = 'p', required = true, num_args = 1.., value_name = "PATTERN")]
    pub patterns: Vec<String>,
    /// Interpret --pattern values as regular expressions
    #[arg(long)]
    pub regex: bool,
    /// Perform case-insensitive matching
    #[arg(long, short = 'i')]
    pub ignore_case: bool,
    /// Surrounding context bytes captured before/after each hit (max 256)
    #[arg(long, default_value_t = 32, value_name = "BYTES")]
    pub context_bytes: usize,
    /// Maximum hits to return (max 5000)
    #[arg(long, default_value_t = 200, value_name = "N")]
    pub max_hits: usize,
    /// Search the entire raw source instead of restricting to unallocated extents
    #[arg(long)]
    pub raw: bool,
    /// Optional in-RAM unlocked/RAID session ID
    #[arg(long, value_name = "SESSION_ID")]
    pub unlocked_session: Option<String>,
    #[command(flatten)]
    pub unlock: RecoverInlineUnlockArgs,
}

#[derive(Debug, Args)]
pub struct RecoverSnapperArgs {
    #[command(subcommand)]
    pub command: RecoverSnapperSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RecoverSnapperSubcommand {
    /// Diff two Snapper snapshots (`snapper -c <CONFIG> status <PRE>..<POST>`)
    Diff {
        /// Snapper configuration name (e.g., root, home)
        #[arg(long, default_value = "root", value_name = "CONFIG")]
        config: String,
        /// Pre-change snapshot ID
        #[arg(value_name = "PRE_ID")]
        pre_id: u64,
        /// Post-change snapshot ID
        #[arg(value_name = "POST_ID")]
        post_id: u64,
    },
    /// Roll back a Snapper configuration to a previous snapshot ID
    Rollback {
        /// Snapper configuration name (e.g., root, home)
        #[arg(long, default_value = "root", value_name = "CONFIG")]
        config: String,
        /// Target snapshot ID to roll back to
        #[arg(value_name = "SNAPSHOT_ID")]
        snapshot_id: u64,
        /// Preview rollback command without modifying system snapshots
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EncryptedContainerKindArg {
    #[value(name = "luks2")]
    Luks2,
    #[value(name = "bitlocker")]
    Bitlocker,
    #[value(name = "filevault")]
    Filevault,
}

impl From<EncryptedContainerKindArg> for EncryptedContainerKind {
    fn from(value: EncryptedContainerKindArg) -> Self {
        match value {
            EncryptedContainerKindArg::Luks2 => EncryptedContainerKind::Luks2,
            EncryptedContainerKindArg::Bitlocker => EncryptedContainerKind::BitLocker,
            EncryptedContainerKindArg::Filevault => EncryptedContainerKind::FileVault,
        }
    }
}

#[derive(Debug, Args)]
pub struct RecoverUnlockArgs {
    /// Encrypted block device or disk image path (strictly read-only, unlocked in RAM)
    #[arg(value_name = "SOURCE")]
    pub source: PathBuf,
    /// Encrypted container format (luks2, bitlocker, or filevault)
    #[arg(long, value_enum)]
    pub kind: Option<EncryptedContainerKindArg>,
    /// Read passphrase from stdin (never passed via CLI arguments)
    #[arg(long, conflicts_with_all = ["recovery_key_stdin", "key_file"])]
    pub passphrase_stdin: bool,
    /// Read recovery password/key from stdin (never passed via CLI arguments)
    #[arg(long, conflicts_with_all = ["passphrase_stdin", "key_file"])]
    pub recovery_key_stdin: bool,
    /// Read passphrase or recovery key from a local file (never passed as CLI text)
    #[arg(long, value_name = "FILE", conflicts_with_all = ["passphrase_stdin", "recovery_key_stdin"])]
    pub key_file: Option<PathBuf>,
    /// Optional byte offset of the encrypted partition within SOURCE
    #[arg(long, value_name = "BYTES")]
    pub offset: Option<u64>,
    /// Optional byte length of the encrypted partition within SOURCE
    #[arg(long, value_name = "BYTES")]
    pub length: Option<u64>,
    /// Immediately run a read-only recovery scan on the in-RAM unlocked volume and close it
    #[arg(long)]
    pub scan: bool,
    /// Scan mode when --scan is enabled
    #[arg(long, value_enum, default_value_t = ScanModeArg::Unused, requires = "scan")]
    pub mode: ScanModeArg,
    /// Skip known-good OS files matching an installed NSRL Bloom filter during --scan
    #[arg(long, requires = "scan")]
    pub nsrl_bloom: bool,
    /// Search partitions on the in-RAM unlocked volume before closing
    #[arg(long)]
    pub exec_partitions: bool,
    /// Search unallocated/raw keywords on the in-RAM unlocked volume before closing
    #[arg(long = "exec-search", value_name = "PATTERN", num_args = 1..)]
    pub exec_search: Vec<String>,
    /// Interpret --exec-search patterns as regular expressions
    #[arg(long, requires = "exec_search")]
    pub exec_regex: bool,
    /// Perform case-insensitive --exec-search matching
    #[arg(long, requires = "exec_search")]
    pub exec_ignore_case: bool,
    /// Build a MACB timeline on the in-RAM unlocked volume before closing
    #[arg(long)]
    pub exec_macb: bool,
    /// Read a sector/offset hex slice from the in-RAM unlocked volume before closing
    #[arg(long)]
    pub exec_hex: bool,
    /// Byte offset for --exec-hex (default: 0)
    #[arg(long, default_value_t = 0, value_parser = parse_human_size, requires = "exec_hex")]
    pub hex_offset: u64,
    /// Byte length for --exec-hex (default: 256)
    #[arg(long, default_value_t = 256, requires = "exec_hex")]
    pub hex_length: usize,
}

#[derive(Debug, Args)]
pub struct RecoverHexArgs {
    /// Read-only source block device, disk image, or unlocked:// / raid:// URI
    #[arg(value_name = "SOURCE")]
    pub source: PathBuf,
    /// Byte offset to read from (supports human sizes like 512, 4K, 1M)
    #[arg(long, default_value_t = 0, value_parser = parse_human_size)]
    pub offset: u64,
    /// Maximum number of bytes to read
    #[arg(long, default_value_t = 256)]
    pub length: usize,
    /// Optional in-RAM unlocked/RAID session ID
    #[arg(long, value_name = "SESSION_ID")]
    pub unlocked_session: Option<String>,
    #[command(flatten)]
    pub unlock: RecoverInlineUnlockArgs,
}

#[derive(Debug, Args)]
pub struct RecoverHexInspectArgs {
    /// Read-only source file, block device, disk image, or virtual disk (VHD/VHDX/QCOW2/VMDK/DMG/E01)
    #[arg(value_name = "SOURCE")]
    pub source: PathBuf,
    /// Byte offset to inspect (supports human sizes like 512, 4K, 1M)
    #[arg(long, default_value_t = 0, value_parser = parse_human_size)]
    pub offset: u64,
    /// Window length in bytes (16..=65536)
    #[arg(long, default_value_t = 512)]
    pub length: usize,
    /// Optional hex byte pattern to search for (e.g., "50 4B 03 04")
    #[arg(long = "search-hex", value_name = "HEX")]
    pub search_hex: Option<String>,
    /// Optional ASCII/UTF-8 substring to search for
    #[arg(long = "search-ascii", value_name = "TEXT")]
    pub search_ascii: Option<String>,
    /// Case-insensitive matching for --search-ascii
    #[arg(long, short = 'i')]
    pub ignore_case: bool,
    /// Number of byte-entropy sparkline bins across the source (1..=64)
    #[arg(long, default_value_t = 32)]
    pub entropy_bins: usize,
    /// Maximum byte span to scan during search (default: 16M, max: 64M)
    #[arg(long, default_value = "16M", value_parser = parse_human_size, value_name = "BYTES")]
    pub max_scan_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SqliteSalvageFormatArg {
    Sqlite,
    Sql,
}

#[derive(Debug, Args)]
pub struct RecoverSqliteArgs {
    /// Source SQLite database path (opened strictly O_RDONLY; companion -wal/-shm inspected read-only)
    #[arg(value_name = "SOURCE")]
    pub source: PathBuf,
    /// Output .sqlite or .sql file path (must reside on a separate physical drive)
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
    /// Explicit output format (auto-inferred from --out extension if omitted)
    #[arg(long, value_enum)]
    pub format: Option<SqliteSalvageFormatArg>,
    /// File collision policy when destination already exists
    #[arg(long, value_enum, default_value_t = ConflictPolicyArg::Rename)]
    pub conflict: ConflictPolicyArg,
    /// Explicitly allow writing when backing physical drive relationship is Unknown (SameDrive remains blocked)
    #[arg(long)]
    pub allow_unknown_dest: bool,
    /// Preview salvaged tables/rows without writing output file
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct RecoverGitSalvageArgs {
    /// Source deleted/damaged .git directory, raw disk image, or virtual disk (opened strictly O_RDONLY)
    #[arg(value_name = "SOURCE")]
    pub source: PathBuf,
    /// Destination directory on a separate physical drive for salvaged Git objects & reconstructed trees
    #[arg(long, value_name = "DIR")]
    pub out: PathBuf,
    /// File collision policy when destination files already exist
    #[arg(long, value_enum, default_value_t = ConflictPolicyArg::Rename)]
    pub conflict: ConflictPolicyArg,
    /// Explicitly allow writing when backing physical drive relationship is Unknown (SameDrive remains blocked)
    #[arg(long)]
    pub allow_unknown_dest: bool,
    /// Maximum byte span to scan when SOURCE is a raw disk image (default: 256M)
    #[arg(long, default_value = "256M", value_parser = parse_human_size, value_name = "BYTES")]
    pub max_scan_bytes: u64,
    /// Preview salvaged Git objects without writing output files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct RecoverCheckDestArgs {
    /// Read-only source block device, disk image, or unlocked:// URI
    #[arg(value_name = "SOURCE")]
    pub source: PathBuf,
    /// Candidate destination directory to verify drive isolation for
    #[arg(value_name = "DEST_DIR")]
    pub dest_dir: PathBuf,
    /// Optional in-RAM unlocked/RAID session ID
    #[arg(long, value_name = "SESSION_ID")]
    pub unlocked_session: Option<String>,
    #[command(flatten)]
    pub unlock: RecoverInlineUnlockArgs,
}

#[derive(Debug, Args)]
pub struct RecoverAcrStitchArgs {
    /// Read-only source block device, disk image, or unlocked:// / raid:// URI
    #[arg(value_name = "SOURCE")]
    pub source: PathBuf,
    /// Destination directory for stitched .mp4 files (must be on a separate drive)
    #[arg(long, value_name = "DIR")]
    pub out: PathBuf,
    /// Include low-resolution video (LRV) proxy streams alongside primary high-res streams
    #[arg(long)]
    pub include_lrv: bool,
    /// Explicitly allow writing when backing physical drive relationship is Unknown (SameDrive remains blocked)
    #[arg(long)]
    pub allow_unknown_dest: bool,
    /// Maximum byte gap allowed when chaining non-contiguous GOP clusters
    #[arg(long, default_value = "16M", value_parser = parse_human_size, value_name = "BYTES")]
    pub max_gap_bytes: u64,
    /// Fallback frame rate (FPS) when bitstream VUI timing parameters are absent
    #[arg(long, default_value_t = 30, value_name = "FPS")]
    pub fps: u32,
    /// Optional in-RAM unlocked/RAID session ID
    #[arg(long, value_name = "SESSION_ID")]
    pub unlocked_session: Option<String>,
    /// Preview stitched streams without writing output files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VirtualRaidLevelArg {
    #[value(name = "raid0", alias = "0")]
    Raid0,
    #[value(name = "raid1", alias = "1")]
    Raid1,
    #[value(name = "raid5", alias = "5")]
    Raid5,
    #[value(name = "raid6", alias = "6")]
    Raid6,
    #[value(name = "raid10", alias = "10")]
    Raid10,
}

impl From<VirtualRaidLevelArg> for VirtualRaidLevel {
    fn from(value: VirtualRaidLevelArg) -> Self {
        match value {
            VirtualRaidLevelArg::Raid0 => VirtualRaidLevel::Raid0,
            VirtualRaidLevelArg::Raid1 => VirtualRaidLevel::Raid1,
            VirtualRaidLevelArg::Raid5 => VirtualRaidLevel::Raid5,
            VirtualRaidLevelArg::Raid6 => VirtualRaidLevel::Raid6,
            VirtualRaidLevelArg::Raid10 => VirtualRaidLevel::Raid10,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum VirtualRaidLayoutArg {
    #[default]
    #[value(name = "left-symmetric")]
    LeftSymmetric,
    #[value(name = "left-asymmetric")]
    LeftAsymmetric,
    #[value(name = "right-symmetric")]
    RightSymmetric,
    #[value(name = "right-asymmetric")]
    RightAsymmetric,
    #[value(name = "raid10-near")]
    Raid10Near,
    #[value(name = "raid10-far")]
    Raid10Far,
}

impl From<VirtualRaidLayoutArg> for VirtualRaidLayout {
    fn from(value: VirtualRaidLayoutArg) -> Self {
        match value {
            VirtualRaidLayoutArg::LeftSymmetric => VirtualRaidLayout::LeftSymmetric,
            VirtualRaidLayoutArg::LeftAsymmetric => VirtualRaidLayout::LeftAsymmetric,
            VirtualRaidLayoutArg::RightSymmetric => VirtualRaidLayout::RightSymmetric,
            VirtualRaidLayoutArg::RightAsymmetric => VirtualRaidLayout::RightAsymmetric,
            VirtualRaidLayoutArg::Raid10Near => VirtualRaidLayout::Raid10Near,
            VirtualRaidLayoutArg::Raid10Far => VirtualRaidLayout::Raid10Far,
        }
    }
}

#[derive(Debug, Args)]
pub struct RecoverRaidScanArgs {
    /// Virtual RAID level (raid0, raid1, raid5, raid6, raid10)
    #[arg(long, value_enum)]
    pub level: VirtualRaidLevelArg,
    /// Ordered member disk/image paths (pass `missing` for a failed/absent slot; repeatable)
    #[arg(long = "disk", required = true, num_args = 1.., value_name = "PATH_OR_MISSING")]
    pub disks: Vec<String>,
    /// Parity / copy rotation layout
    #[arg(long, value_enum, default_value_t = VirtualRaidLayoutArg::LeftSymmetric)]
    pub layout: VirtualRaidLayoutArg,
    /// Stripe chunk size in bytes (e.g., 64K, 512K)
    #[arg(long, default_value = "64K", value_parser = parse_human_size, value_name = "BYTES")]
    pub chunk_size: u64,
    /// Logical sector size in bytes
    #[arg(long, default_value_t = 512, value_name = "BYTES")]
    pub sector_size: u32,
    /// Byte offset where array data begins on each member disk (e.g., mdadm data_offset)
    #[arg(long, default_value = "0", value_parser = parse_human_size, value_name = "BYTES")]
    pub data_offset: u64,
    /// Number of copies per stripe for RAID-10
    #[arg(long, default_value_t = 2, value_name = "N")]
    pub raid10_copies: u32,
    /// Scan mode when scanning the assembled virtual RAID
    #[arg(long, value_enum, default_value_t = ScanModeArg::Unused)]
    pub mode: ScanModeArg,
    /// Comma-separated media categories to include
    #[arg(long, value_delimiter = ',')]
    pub types: Vec<MediaCategoryArg>,
    /// Inspect RAID geometry and parity health only without scanning filesystems
    #[arg(long)]
    pub inspect_only: bool,
    /// Optional explicit in-RAM RAID session ID
    #[arg(long, value_name = "SESSION_ID")]
    pub unlocked_session: Option<String>,
}

#[derive(Debug, Args)]
pub struct RecoverRaidSolveArgs {
    /// Member disk or image paths to analyze read-only (repeatable, at least 2)
    #[arg(long = "disk", required = true, num_args = 1.., value_name = "PATH")]
    pub disks: Vec<PathBuf>,
    /// Candidate stripe chunk sizes to probe (comma-separated, e.g. 16K,64K,128K; default: 16K..1M)
    #[arg(long = "chunk-sizes", value_delimiter = ',', value_parser = parse_human_size, value_name = "BYTES")]
    pub chunk_sizes: Vec<u64>,
    /// Candidate member data start offset in bytes (repeatable, default: 0)
    #[arg(long = "data-offset", value_parser = parse_human_size, value_name = "BYTES")]
    pub data_offsets: Vec<u64>,
    /// Maximum disk-ordering permutations to evaluate (capped at 720)
    #[arg(long, default_value_t = 720, value_name = "N")]
    pub max_permutations: usize,
    /// Number of top ranked candidate geometries to report
    #[arg(long, default_value_t = 5, value_name = "N")]
    pub top: usize,
    /// Logical sector size in bytes
    #[arg(long, default_value_t = 512, value_name = "BYTES")]
    pub sector_size: u32,
}

#[derive(Debug, Args)]
pub struct RecoverPortableSessionArgs {
    #[command(subcommand)]
    pub command: RecoverPortableSessionSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RecoverPortableSessionSubcommand {
    /// Export a recovery session (or @summary.json) into a deterministic, BLAKE3-verified .bscan bundle
    Export {
        /// Saved recovery session ID or `@FILE` path to a JSON scan summary
        #[arg(value_name = "SESSION_OR_JSON")]
        source: String,
        /// Output path for the portable .bscan bundle (written atomically with 0o600 permissions)
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Verify BLAKE3 integrity and inspect/import a portable .bscan session bundle
    Import {
        /// Path to the portable .bscan file
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// Optional path to write the verified decoded JSON bundle (0o600 no-clobber)
        #[arg(long, value_name = "FILE")]
        out_json: Option<PathBuf>,
        /// Maximum candidate rows displayed in table output
        #[arg(long, default_value_t = 50, value_name = "N")]
        limit: usize,
    },
}

#[derive(Debug, Args)]
pub struct RecoverRemoteScanArgs {
    /// Remote SSH NAS source URI (`ssh://[user@]host[:port]/abs/path`)
    #[arg(value_name = "SSH_URI")]
    pub uri: String,
    /// Scan mode (unused-space metadata + carving, or full raw carving)
    #[arg(long, value_enum, default_value_t = ScanModeArg::Unused)]
    pub mode: ScanModeArg,
    /// Comma-separated media categories to include
    #[arg(long, value_delimiter = ',')]
    pub types: Vec<MediaCategoryArg>,
    /// Optional SSH private key identity file (`-i`)
    #[arg(long, value_name = "KEY_FILE")]
    pub identity: Option<PathBuf>,
    /// Bounded SSH block read window size (e.g. 64K, 1M; max 4M)
    #[arg(long, default_value = "1M", value_parser = parse_human_size, value_name = "BYTES")]
    pub chunk_size: u64,
    /// SSH connection timeout in seconds
    #[arg(long, default_value_t = 15, value_name = "SECS")]
    pub connect_timeout: u16,
    /// Optional cap on total recovery candidates collected
    #[arg(long, value_name = "N")]
    pub max_candidates: Option<usize>,
    /// Optional local directory to extract recovered candidates (remote destinations are blocked)
    #[arg(long, value_name = "LOCAL_DIR")]
    pub export_to: Option<PathBuf>,
    /// Optional path to save scan results as a portable .bscan bundle
    #[arg(long, value_name = "FILE")]
    pub save_bscan: Option<PathBuf>,
    /// Simulate local extraction without writing recovered files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt when extracting files locally
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct RecoverUndoArgs {
    /// Specific Broomie clean session ID to undo (defaults to most recent)
    #[arg(long)]
    pub session: Option<String>,
    /// Preview restore operations without writing files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct RecoverTrashArgs {
    /// Filter listed Trash items by name or path substring
    #[arg(long)]
    pub search: Option<String>,
    /// Permanently empty all accessible OS Trash / Recycle Bin entries
    #[arg(long, conflicts_with_all = ["restore", "search", "dest"])]
    pub empty: bool,
    /// Trash item ID(s) to restore
    #[arg(long, num_args = 1.., value_delimiter = ',')]
    pub restore: Vec<String>,
    /// Optional destination directory (defaults to original path when known)
    #[arg(long)]
    pub dest: Option<PathBuf>,
    /// File collision policy when destination already exists
    #[arg(long, value_enum, default_value_t = ConflictPolicyArg::Rename)]
    pub conflict: ConflictPolicyArg,
    /// Preview restore operations without writing files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt when restoring
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SnapshotProviderArg {
    Snapper,
    Timeshift,
    Zfs,
    #[value(name = "apfs")]
    ApfsTimeMachine,
    #[value(name = "vss")]
    WindowsVss,
}

impl From<SnapshotProviderArg> for SnapshotProvider {
    fn from(value: SnapshotProviderArg) -> Self {
        match value {
            SnapshotProviderArg::Snapper => Self::Snapper,
            SnapshotProviderArg::Timeshift => Self::Timeshift,
            SnapshotProviderArg::Zfs => Self::Zfs,
            SnapshotProviderArg::ApfsTimeMachine => Self::ApfsTimeMachine,
            SnapshotProviderArg::WindowsVss => Self::WindowsVss,
        }
    }
}

#[derive(Debug, Args)]
pub struct RecoverSnapshotHistoryArgs {
    /// Glob or regex pattern matching file paths across snapshots (default `*`)
    #[arg(default_value = "*", value_name = "PATTERN")]
    pub pattern: String,
    /// Treat PATTERN as a regular expression instead of a glob
    #[arg(long)]
    pub regex: bool,
    /// Filter snapshots by provider
    #[arg(long, value_enum)]
    pub provider: Option<SnapshotProviderArg>,
    /// Maximum file versions to return
    #[arg(long, default_value_t = 100, value_name = "N")]
    pub limit: usize,
    /// Base snapshot ID for unified cross-snapshot diff
    #[arg(long, value_name = "BASE_ID", requires = "diff_target")]
    pub diff_base: Option<String>,
    /// Target snapshot ID for unified cross-snapshot diff
    #[arg(long, value_name = "TARGET_ID", requires = "diff_base")]
    pub diff_target: Option<String>,
}

#[derive(Debug, Args)]
pub struct RecoverSnapshotsArgs {
    #[command(subcommand)]
    pub command: RecoverSnapshotsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RecoverSnapshotsSubcommand {
    /// List discovered read-only snapshots (Snapper, Timeshift, ZFS, APFS, VSS)
    List,
    /// Browse entries inside a read-only snapshot
    Browse {
        /// Snapshot identifier (e.g. snapper:42)
        snapshot_id: String,
        /// Relative path inside the snapshot (defaults to root)
        rel_path: Option<PathBuf>,
    },
    /// Copy selected paths from a read-only snapshot to a safe destination directory
    Restore {
        /// Snapshot identifier
        snapshot_id: String,
        /// Relative paths inside the snapshot to restore
        #[arg(required = true, num_args = 1..)]
        rel_paths: Vec<PathBuf>,
        /// Destination directory
        #[arg(long)]
        dest: PathBuf,
        /// File collision policy when destination already exists
        #[arg(long, value_enum, default_value_t = ConflictPolicyArg::Rename)]
        conflict: ConflictPolicyArg,
        /// Preview restore operations without writing files
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct RecoverDrivesArgs {
    /// Inspect a specific block device or .img file (partitions, encryption, sector-0 hex)
    #[arg(long)]
    pub inspect: Option<PathBuf>,
    /// Optional in-RAM unlocked/RAID session ID when inspecting an unlocked volume
    #[arg(long, value_name = "SESSION_ID")]
    pub unlocked_session: Option<String>,
    #[command(flatten)]
    pub unlock: RecoverInlineUnlockArgs,
}

#[derive(Debug, Args)]
pub struct RecoverScanArgs {
    /// Block device, volume, .img file, or unlocked:// / raid:// URI to scan (read-only)
    pub source: PathBuf,
    /// Scan mode: unused-space/metadata (default) or full raw sector scan
    #[arg(long, value_enum, default_value_t = ScanModeArg::Unused)]
    pub mode: ScanModeArg,
    /// Comma-separated media categories to include
    #[arg(long, value_delimiter = ',')]
    pub types: Vec<MediaCategoryArg>,
    /// Resume an existing recovery session ID
    #[arg(long)]
    pub resume: Option<String>,
    /// Explicitly allow scanning a drive whose S.M.A.R.T. health is Failing (recommended: image drive first)
    #[arg(long)]
    pub allow_failing_drive: bool,
    /// Skip known-good OS files matching an installed NSRL Bloom filter (`BNSRLB01`)
    #[arg(long)]
    pub nsrl_bloom: bool,
    /// Optional in-RAM unlocked/RAID session ID
    #[arg(long, value_name = "SESSION_ID")]
    pub unlocked_session: Option<String>,
    /// Submit the scan to the background daemon as a detached job and return immediately
    #[arg(long)]
    pub detach: bool,
    #[command(flatten)]
    pub unlock: RecoverInlineUnlockArgs,
}

#[derive(Debug, Args)]
pub struct RecoverExportArgs {
    /// Recovery scan session ID
    pub session_id: String,
    /// Destination directory on a separate physical drive
    #[arg(long)]
    pub dest: PathBuf,
    /// Candidate IDs to export (exports all session candidates if omitted)
    #[arg(long, num_args = 1.., value_delimiter = ',')]
    pub ids: Vec<u64>,
    /// File collision policy when destination already exists
    #[arg(long, value_enum, default_value_t = ConflictPolicyArg::Rename)]
    pub conflict: ConflictPolicyArg,
    /// Explicitly allow export when backing physical drive relationship is Unknown (SameDrive remains blocked)
    #[arg(long)]
    pub allow_unknown_dest: bool,
    /// Optional in-RAM unlocked/RAID session ID
    #[arg(long, value_name = "SESSION_ID")]
    pub unlocked_session: Option<String>,
    /// Write chain-of-custody recovery_manifest.json (BLAKE3 digests, offsets, O_RDONLY attestation) alongside exported files
    #[arg(long)]
    pub manifest: bool,
    /// Preview export without writing files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct RecoverImageArgs {
    /// Source block device or disk image to copy (read-only)
    pub source: PathBuf,
    /// Destination .img output file (must be on a separate drive)
    #[arg(long)]
    pub out: PathBuf,
    /// Optional .map / GNU .mapfile resume file path
    #[arg(long)]
    pub map: Option<PathBuf>,
    /// Use the 4-phase GNU ddrescue-style engine (Copy -> Trim -> Scrape -> Retry) with bad-sector heatmap
    #[arg(long)]
    pub ddrescue: bool,
    /// Optional GNU ddrescue `-m` domain mapfile restricting rescued byte ranges
    #[arg(long = "domain-map", value_name = "MAPFILE")]
    pub domain_map: Option<PathBuf>,
    /// Automatically derive a `-m` domain mapfile from filesystem allocation bitmaps (allocated clusters only)
    #[arg(long = "allocated-only")]
    pub allocated_only: bool,
    /// Post-rescue `--fill-mode` ASCII marker written exclusively to bad-sector offsets in the destination .img
    #[arg(long = "fill-mode", value_name = "MARKER")]
    pub fill_mode: Option<String>,
    /// Drive temperature threshold (°C) above which ddrescue pauses and checkpoints (default: 55)
    #[arg(long = "thermal-pause", value_name = "CELSIUS")]
    pub thermal_pause: Option<i32>,
    /// Drive temperature threshold (°C) at or below which ddrescue resumes (default: 48)
    #[arg(long = "thermal-resume", value_name = "CELSIUS")]
    pub thermal_resume: Option<i32>,
    /// Maximum retry passes over bad sectors in --ddrescue Phase 4 (default: 2)
    #[arg(long, default_value_t = 2, value_name = "N")]
    pub retries: u32,
    /// Skip distance in bytes on read error during --ddrescue Phase 1 (default: 65536)
    #[arg(long, default_value = "65536", value_parser = parse_human_size, value_name = "BYTES")]
    pub skip_size: u64,
    /// Cluster/block read size in bytes during --ddrescue Phase 1 (default: 65536)
    #[arg(long, default_value = "65536", value_parser = parse_human_size, value_name = "BYTES")]
    pub block_size: u64,
    /// Explicitly allow imaging when backing physical drive relationship is Unknown (SameDrive remains blocked)
    #[arg(long)]
    pub allow_unknown_dest: bool,
    /// Overwrite an existing destination .img file without --map resume
    #[arg(long)]
    pub force: bool,
    /// Preview disk imaging plan without creating or modifying files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Submit the disk imaging job to the background daemon and return immediately
    #[arg(long)]
    pub detach: bool,
}

#[derive(Debug, Args)]
pub struct RecoverPartitionsArgs {
    /// Source block device or disk image to inspect (strictly read-only)
    pub source: PathBuf,
    /// Virtually scan a discovered partition by 1-based index (read-only SliceReadAt; never modifies MBR/GPT)
    #[arg(long, value_name = "INDEX")]
    pub scan_partition: Option<u32>,
    /// Scan mode when --scan-partition is specified
    #[arg(long, value_enum, default_value_t = ScanModeArg::Unused)]
    pub mode: ScanModeArg,
    /// Optional in-RAM unlocked/RAID session ID
    #[arg(long, value_name = "SESSION_ID")]
    pub unlocked_session: Option<String>,
    #[command(flatten)]
    pub unlock: RecoverInlineUnlockArgs,
}

#[derive(Debug, Args)]
pub struct RecoverSessionsArgs {
    #[command(subcommand)]
    pub command: RecoverSessionsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RecoverSessionsSubcommand {
    /// List saved recovery sessions
    List {
        /// Maximum number of sessions to display
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Show details and candidates for a saved recovery session
    Show {
        /// Recovery session ID
        session_id: String,
        /// Filter candidates by media category
        #[arg(long, value_enum)]
        category: Option<MediaCategoryArg>,
        /// Filter candidates by recoverability badge (e.g. high, partial, overwritten, trim)
        #[arg(long, value_name = "LEVEL")]
        recoverability: Option<String>,
        /// Filter candidates by substring query matching name, path, or extension
        #[arg(long, value_name = "QUERY")]
        search: Option<String>,
        /// Maximum number of candidates to display
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// Zero-based pagination offset into filtered session candidates
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Delete a saved recovery session
    Delete {
        /// Recovery session ID
        session_id: String,
        /// Preview session deletion without modifying saved sessions
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct NetworkArgs {
    #[command(subcommand)]
    pub command: NetworkSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum NetworkSubcommand {
    /// Query Network Time Machine historical traffic rollups (24h, 7d, 30d)
    Timeline {
        /// Lookback window (e.g., 24h, 7d, 30d)
        #[arg(long, default_value = "24h", value_parser = parse_duration_hours)]
        since: i64,
        /// Filter rollups by ISO-3166-1 alpha-2 country code (e.g., US, DE)
        #[arg(long, value_name = "CC")]
        country: Option<String>,
        /// Filter rollups by process or app group substring
        #[arg(long, value_name = "NAME")]
        process: Option<String>,
        /// Time bucket width in seconds (minimum 60)
        #[arg(long, default_value_t = 3600)]
        bucket_secs: u32,
    },
    /// Sample first-seen outbound binary, Wi-Fi Evil-Twin, and new LAN device anomaly alerts
    Anomalies,
    /// Export a bounded Synthetic Flow-Summary libpcap (.pcap) snapshot of active flows (flow telemetry metadata, not raw wire capture)
    #[command(name = "pcap-export")]
    PcapExport {
        /// Destination .pcap file path
        #[arg(value_name = "OUT_PATH")]
        out_path: PathBuf,
        /// Maximum number of synthetic flow-summary records to write
        #[arg(long, default_value_t = 1000, value_name = "N")]
        max_packets: usize,
    },
    /// Inspect headers and decoded packet summaries inside a .pcap file
    #[command(name = "pcap-inspect")]
    PcapInspect {
        /// Path to .pcap file to inspect
        #[arg(value_name = "PATH")]
        path: PathBuf,
        /// Maximum number of packet records to decode
        #[arg(long, default_value_t = 100, value_name = "N")]
        limit: usize,
    },
    /// Run an ECMP multi-flow traceroute (or honest SingleHopTcpFallback RTT probe if traceroute tools are absent)
    Ecmp {
        /// Target hostname or IPv4/IPv6 address
        #[arg(value_name = "TARGET")]
        target: String,
        /// Maximum hop TTL (1..=64)
        #[arg(long, default_value_t = 30, value_name = "N")]
        max_hops: u8,
        /// Number of distinct 5-tuple flows to probe (1..=16)
        #[arg(long, default_value_t = 4, value_name = "N")]
        flows: u8,
        /// Per-probe timeout in milliseconds (50..=30000)
        #[arg(long, default_value_t = 1500, value_name = "MS")]
        timeout_ms: u64,
    },
}

#[derive(Debug, Args)]
pub struct QuarantineArgs {
    #[command(subcommand)]
    pub command: QuarantineSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum QuarantineSubcommand {
    /// List entries stored in the encrypted ChaCha20-Poly1305 quarantine vault
    List {
        /// Optional status filter (quarantined, restored, purged)
        #[arg(long)]
        status: Option<String>,
        /// Maximum number of entries to display
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Run the local offline PUP/adware hotspot scanner (~/Downloads, extensions, persistence, /tmp)
    Scan {
        /// Optional custom root path(s) to include in hotspot scanning
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,
    },
    /// Encrypt and quarantine an explicit file into the ChaCha20-Poly1305 vault
    Add {
        /// Target file path to quarantine
        #[arg(value_name = "PATH")]
        path: PathBuf,
        /// Quarantine reason label recorded in vault metadata
        #[arg(long, default_value = "Manual CLI quarantine")]
        reason: String,
        /// Rule identifier associated with this quarantine action
        #[arg(long, default_value = "manual.cli")]
        rule: String,
        /// Severity label (Low, Medium, High, Critical)
        #[arg(long, default_value = "High")]
        severity: String,
        /// Preview quarantine without moving or encrypting the file
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Authenticate, decrypt, and restore a quarantined entry back to its original path or --dest
    Restore {
        /// Quarantine entry ID
        #[arg(value_name = "ID")]
        id: String,
        /// Optional destination directory or file path override
        #[arg(long, value_name = "DIR")]
        dest: Option<PathBuf>,
        /// File collision policy when destination already exists
        #[arg(long, value_enum, default_value_t = ConflictPolicyArg::Rename)]
        conflict: ConflictPolicyArg,
        /// Verify AEAD integrity and preview restore without writing files
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Permanently delete an encrypted quarantine blob and mark its record purged
    Purge {
        /// Quarantine entry ID
        #[arg(value_name = "ID")]
        id: String,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct SleepArgs {
    #[command(subcommand)]
    pub command: SleepSubcommand,
    /// Simulate app sleep/wake without sending OS pause/resume signals
    #[arg(long, global = true)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,
}

#[derive(Debug, Subcommand)]
pub enum SleepSubcommand {
    /// List persisted application sleep/wake states
    List,
    /// Put an application's processes into reversible sleep (SIGSTOP / NtSuspendProcess)
    Sleep {
        /// Application group ID or name
        #[arg(value_name = "APP_ID")]
        app_id: String,
        /// Target PID(s) to pause (repeatable; auto-resolved from running app groups when omitted)
        #[arg(long = "pid", value_name = "PID")]
        pids: Vec<u32>,
        /// Optional human-readable display name override
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Optional background unit/service name(s) associated with the application
        #[arg(long = "unit", value_name = "UNIT")]
        units: Vec<String>,
    },
    /// Resume a previously slept application (SIGCONT / NtResumeProcess) and its OS service units
    Wake {
        /// Application group ID
        #[arg(value_name = "APP_ID")]
        app_id: String,
    },
    /// Restore all currently slept applications and persisted OS background service units
    RestoreAll,
}

#[derive(Debug, Args)]
pub struct TriggersArgs {
    #[command(subcommand)]
    pub command: TriggersSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum TriggersSubcommand {
    /// List configured declarative telemetry trigger rules
    List,
    /// Evaluate trigger rules immediately against current resource telemetry
    Evaluate,
    /// Add or update a declarative non-destructive trigger rule
    Add {
        /// Rule ID (auto-generated when omitted)
        #[arg(long)]
        id: Option<String>,
        /// Human-readable rule name
        #[arg(long)]
        name: String,
        /// Monitored metric (cpu_percent, ram_percent, swap_percent, disk_free_gib, nvme_temp_celsius, cpu_temp_celsius, battery_percent, smart_degraded, public_ip_changed)
        #[arg(long)]
        metric: String,
        /// Comparison operator (gt, gte, lt, lte, changed)
        #[arg(long, default_value = "gt")]
        comparator: String,
        /// Numeric threshold value
        #[arg(long)]
        threshold: f64,
        /// Required sustained breach window in seconds
        #[arg(long, default_value_t = 60)]
        sustained_secs: u64,
        /// Non-destructive action kind (os_notification, dry_run_clean_preview, suggest_app_sleep, probalance_restrain, hook, webhook)
        #[arg(long, default_value = "os_notification")]
        action: String,
        /// Optional action target (allowlisted hook preset, canonical binary, webhook URL, or app ID)
        #[arg(long)]
        target: Option<String>,
        /// Minimum cooldown window in seconds between trigger firings
        #[arg(long, default_value_t = 300)]
        cooldown_secs: u64,
        /// Store rule disabled initially
        #[arg(long)]
        disabled: bool,
        /// Preview saving the trigger rule without mutating storage
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Remove a trigger rule by ID
    Remove {
        /// Trigger rule ID
        #[arg(value_name = "ID")]
        id: String,
        /// Preview removal without deleting the rule
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct HygieneDeepArgs {
    #[command(subcommand)]
    pub command: HygieneDeepSubcommand,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: ConfigSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum ConfigSubcommand {
    /// Display the effective Broomie configuration (keychain & webhook secrets always redacted)
    Show,
    /// Get a single configuration key value (supports dot notation)
    Get {
        /// Configuration key or dot path (e.g. idle_days, probalance_policy.enabled)
        key: String,
    },
    /// Update a configuration key and persist via SaveConfig
    Set {
        /// Configuration key or dot path
        key: String,
        /// New value (JSON literal or plain string)
        value: String,
        /// Preview configuration change without saving to config.toml
        #[arg(long)]
        dry_run: bool,
    },
    /// Reset configuration to built-in defaults via SaveConfig
    Reset {
        /// Preview reset without overwriting config.toml
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Validate config.toml syntax, policy invariants, and SafetyGuard whitelist file integrity
    Validate,
    /// Inspect or manage SafetyGuard path/domain whitelist entries
    Whitelist(ConfigWhitelistArgs),
    /// Configure external BYOK LLM profiles and OS keychain credentials (never stores plaintext keys in config.toml)
    Llm(ConfigLlmArgs),
}

#[derive(Debug, Args)]
pub struct ConfigLlmArgs {
    #[command(subcommand)]
    pub command: ConfigLlmSubcommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LlmProtocolArg {
    #[value(name = "openai-chat")]
    OpenAiChat,
    #[value(name = "openai-responses")]
    OpenAiResponses,
    #[value(name = "anthropic-messages")]
    AnthropicMessages,
    #[value(name = "gemini")]
    GeminiGenerateContent,
    #[value(name = "ollama-chat")]
    OllamaChat,
}

impl From<LlmProtocolArg> for LlmProtocol {
    fn from(value: LlmProtocolArg) -> Self {
        match value {
            LlmProtocolArg::OpenAiChat => Self::OpenAiChat,
            LlmProtocolArg::OpenAiResponses => Self::OpenAiResponses,
            LlmProtocolArg::AnthropicMessages => Self::AnthropicMessages,
            LlmProtocolArg::GeminiGenerateContent => Self::GeminiGenerateContent,
            LlmProtocolArg::OllamaChat => Self::OllamaChat,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LlmNetworkPolicyArg {
    #[value(name = "local-only")]
    LocalOnly,
    #[value(name = "trusted-cloud-https")]
    TrustedCloudHttps,
    #[value(name = "private-network-https")]
    PrivateNetworkHttps,
    #[value(name = "custom-cidrs")]
    CustomCidrs,
}

impl From<LlmNetworkPolicyArg> for LlmNetworkPolicy {
    fn from(value: LlmNetworkPolicyArg) -> Self {
        match value {
            LlmNetworkPolicyArg::LocalOnly => Self::LocalOnly,
            LlmNetworkPolicyArg::TrustedCloudHttps => Self::TrustedCloudHttps,
            LlmNetworkPolicyArg::PrivateNetworkHttps => Self::PrivateNetworkHttps,
            LlmNetworkPolicyArg::CustomCidrs => Self::CustomCidrs,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum ConfigLlmSubcommand {
    /// List configured BYOK LLM profiles, active selection, and keychain/env key status
    List,
    /// Add or update a BYOK LLM profile from a curated preset (never accepts raw secrets on argv)
    Add {
        /// Stable profile identifier (`[A-Za-z0-9._-]`, 1..=64 chars)
        #[arg(value_name = "ID")]
        id: String,
        /// Curated preset ID (e.g. openai-chat, openai-responses, anthropic, gemini, openrouter-zdr, ollama, lm-studio)
        #[arg(long, value_name = "PRESET")]
        preset: String,
        /// Override wire protocol adapter
        #[arg(long, value_enum)]
        protocol: Option<LlmProtocolArg>,
        /// Override base endpoint URL
        #[arg(long = "base-url", value_name = "URL")]
        base_url: Option<String>,
        /// Override target model identifier
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        /// Environment variable name fallback (only read if OS keychain has no entry for ID)
        #[arg(long = "api-key-env", value_name = "VAR")]
        api_key_env: Option<String>,
        /// Override outbound SSRF & TLS network policy tier
        #[arg(long = "network-policy", value_enum)]
        network_policy: Option<LlmNetworkPolicyArg>,
        /// Set this profile as the active default LLM profile
        #[arg(long)]
        set_default: bool,
    },
    /// Store or clear a profile API key in the host OS keychain (reads from TTY prompt, --stdin, or --from-env)
    #[command(name = "set-key")]
    SetKey {
        /// Target BYOK LLM profile identifier
        #[arg(value_name = "ID")]
        id: String,
        /// Read the API key from stdin instead of an interactive masked prompt
        #[arg(long, conflicts_with_all = ["from_env", "clear"])]
        stdin: bool,
        /// Read the API key from the specified environment variable into the OS keychain
        #[arg(long = "from-env", value_name = "VAR", conflicts_with_all = ["stdin", "clear"])]
        from_env: Option<String>,
        /// Delete any stored API key for this profile from the OS keychain
        #[arg(long, conflicts_with_all = ["stdin", "from_env"])]
        clear: bool,
    },
    /// Select the active BYOK LLM profile by ID
    Use {
        /// Target BYOK LLM profile identifier
        #[arg(value_name = "ID")]
        id: String,
        /// Also enable outbound BYOK LLM usage (`llm.enabled = true`)
        #[arg(long)]
        enable: bool,
    },
    /// Enable outbound BYOK LLM explanations (`llm.enabled = true`)
    Enable,
    /// Disable outbound BYOK LLM explanations (`llm.enabled = false`)
    Disable,
    /// List available models advertised by a BYOK LLM profile (defaults to active profile)
    Models {
        /// Optional profile ID (defaults to active profile)
        #[arg(value_name = "ID")]
        id: Option<String>,
    },
    /// Run a live connectivity and structured-output test against a BYOK LLM profile
    Test {
        /// Optional profile ID (defaults to active profile)
        #[arg(value_name = "ID")]
        id: Option<String>,
    },
    /// Remove a BYOK LLM profile from config.toml (and delete its OS keychain key unless --keep-key)
    Remove {
        /// Target BYOK LLM profile identifier
        #[arg(value_name = "ID")]
        id: String,
        /// Keep the stored API key in the OS keychain after removing the profile
        #[arg(long)]
        keep_key: bool,
    },
}

#[derive(Debug, Args)]
pub struct BackupsArgs {
    #[command(subcommand)]
    pub command: BackupsSubcommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BackupDrillToolArg {
    Restic,
    Borg,
    Kopia,
    #[value(name = "time-machine")]
    TimeMachine,
    Snapper,
    Zfs,
}

impl From<BackupDrillToolArg> for BackupDrillToolKind {
    fn from(value: BackupDrillToolArg) -> Self {
        match value {
            BackupDrillToolArg::Restic => Self::Restic,
            BackupDrillToolArg::Borg => Self::Borg,
            BackupDrillToolArg::Kopia => Self::Kopia,
            BackupDrillToolArg::TimeMachine => Self::TimeMachine,
            BackupDrillToolArg::Snapper => Self::Snapper,
            BackupDrillToolArg::Zfs => Self::Zfs,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum BackupsSubcommand {
    /// Audit local backup freshness, stale repository locks, and restore readiness (read-only)
    Status,
    /// Execute an opt-in sandboxed restore drill (3 sample files, BLAKE3 verified, auto-cleaned)
    Drill {
        /// Backup tool to drill
        #[arg(long, value_enum)]
        tool: BackupDrillToolArg,
        /// Repository URL/path or local snapshot root/dataset
        #[arg(long, value_name = "REPO_OR_VOLUME")]
        repo: String,
        /// Optional explicit snapshot identifier (defaults to latest)
        #[arg(long, value_name = "ID")]
        snapshot: Option<String>,
        /// Preview sample selection and key readiness without executing a restore
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Audit 3-2-1 backup posture and check exclude rules against developer crown jewels (read-only)
    Audit,
}

#[derive(Debug, Args)]
pub struct SkillArgs {
    #[command(subcommand)]
    pub command: SkillSubcommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum SkillHarnessArg {
    Claude,
    Codex,
    Cursor,
    Antigravity,
    #[default]
    All,
}

#[derive(Debug, Subcommand)]
pub enum SkillSubcommand {
    /// Install the embedded official Broomie Agent Skill (`SKILL.md`) to agent harness directories
    Install {
        /// Target coding-agent harness (`claude`, `codex`, `cursor`, `antigravity`, or `all`; defaults to `all`)
        #[arg(long, value_enum, conflicts_with = "dir")]
        harness: Option<SkillHarnessArg>,
        /// Install directly into a custom skills directory instead of standard harness locations
        #[arg(long, value_name = "PATH", conflicts_with = "harness")]
        dir: Option<PathBuf>,
        /// Preview destination paths without writing files
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Args)]
pub struct ConfigWhitelistArgs {
    #[command(subcommand)]
    pub command: ConfigWhitelistSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum ConfigWhitelistSubcommand {
    /// List configured path whitelist lines, domains, and config excludes
    List,
    /// Add a protected path/glob (or --domain) to the SafetyGuard whitelist
    Add {
        /// Path/glob pattern (or domain when --domain is set)
        entry: String,
        /// Target browser privacy whitelist_domains in config instead of the path whitelist file
        #[arg(long)]
        domain: bool,
        /// Preview change without writing files
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove a path/glob (or --domain) from the SafetyGuard whitelist
    Remove {
        /// Path/glob pattern (or domain when --domain is set)
        entry: String,
        /// Target browser privacy whitelist_domains in config instead of the path whitelist file
        #[arg(long)]
        domain: bool,
        /// Preview change without writing files
        #[arg(long)]
        dry_run: bool,
    },
    /// Clear all entries from the path whitelist file (or --domain whitelist_domains)
    Clear {
        /// Clear whitelist_domains in config instead of the path whitelist file
        #[arg(long)]
        domain: bool,
        /// Preview change without writing files
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct DiagnosticsArgs {
    #[command(subcommand)]
    pub command: DiagnosticsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum DiagnosticsSubcommand {
    /// List recent live and persisted diagnostic log entries
    List {
        /// Maximum number of diagnostic entries to display
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Filter by severity level (error, warn, info)
        #[arg(long, value_name = "LEVEL")]
        level: Option<String>,
    },
    /// Clear in-memory and persisted diagnostic log history
    Clear {
        /// Preview clearing logs without modifying diagnostic state
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Export a redacted Markdown diagnostic bundle report
    Bundle {
        /// Output file path or directory (defaults to <state_dir>/reports/diagnostic-report-*.md)
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Maximum number of log entries to include in the bundle
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DatasetPackKindArg {
    #[value(name = "geoip-country-mmdb", alias = "geoip_country_mmdb")]
    GeoipCountryMmdb,
    #[value(name = "geoip-asn-mmdb", alias = "geoip_asn_mmdb")]
    GeoipAsnMmdb,
    #[value(name = "winapp2-ini", alias = "winapp2_ini")]
    Winapp2Ini,
    #[value(
        name = "nsrl-bloom-filter",
        alias = "nsrl_bloom_filter",
        alias = "nsrl"
    )]
    NsrlBloomFilter,
}

#[derive(Debug, Args)]
pub struct DatasetsArgs {
    #[command(subcommand)]
    pub command: DatasetsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum DatasetsSubcommand {
    /// List installation status of optional offline datasets
    List,
    /// Validate and install an optional offline dataset pack from a local file or HTTPS URL
    Install {
        /// Dataset pack identifier
        #[arg(value_enum)]
        pack: DatasetPackKindArg,
        /// Local source file path for the dataset pack
        #[arg(long, value_name = "FILE", conflicts_with = "url")]
        path: Option<PathBuf>,
        /// HTTPS download URL for the dataset pack (requires --sha256)
        #[arg(long, value_name = "HTTPS_URL", conflicts_with = "path")]
        url: Option<String>,
        /// Expected 64-hex SHA-256 digest (mandatory with --url)
        #[arg(long, value_name = "HEX")]
        sha256: Option<String>,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct ProbalanceArgs {
    /// Evaluate ProBalance candidates without changing process nice values
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt when applying priority restraint
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct ForensicsArgs {
    /// Lookback window (e.g., 24h, 7d)
    #[arg(long, default_value = "24h", value_parser = parse_duration_hours)]
    pub since: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExplainerKindArg {
    Process,
    Persistence,
    Cleaner,
}

#[derive(Debug, Args)]
pub struct ExplainArgs {
    /// Entity category (process, persistence, cleaner)
    #[arg(value_enum)]
    pub kind: ExplainerKindArg,
    /// Process executable name, persistence label/path, or cleaner ID
    pub identifier: String,
    /// Optional extra command line or detail context
    #[arg(long)]
    pub detail: Option<String>,
    /// Allow opt-in local Ollama / BYOK AI fallback when enabled in config
    #[arg(long)]
    pub ai: bool,
}

#[derive(Debug, Args)]
pub struct DiskArgs {
    #[command(subcommand)]
    pub command: DiskSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum DiskSubcommand {
    /// Execute a registered shell-free custom disk action hook against TARGET
    Hook {
        /// Registered hook ID or label from config.custom_disk_hooks
        name: String,
        /// Target path passed as %p/%f/%d placeholders (defaults to current working directory)
        target: Option<PathBuf>,
        /// Preview the resolved argv without executing the hook command
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum HygieneDeepSubcommand {
    /// Scan for Bidi/control characters, repeated spaces, and uppercase media extensions, optionally renaming safely
    #[command(name = "sanitize-names")]
    SanitizeNames {
        /// Target directory path to scan
        #[arg(value_name = "PATH")]
        path: PathBuf,
        /// Apply safe non-colliding filename renames (preview-only when omitted)
        #[arg(long)]
        apply: bool,
        /// Simulate renames without modifying filenames on disk
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt when --apply is used
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Scan for corrupted videos (via ffprobe if available) and non-stripped ELF binaries
    #[command(name = "scan-media-elf")]
    ScanMediaElf {
        /// Target directory path to scan
        #[arg(value_name = "PATH")]
        path: PathBuf,
        /// Minimum ELF binary size in bytes to flag
        #[arg(long, default_value_t = 0)]
        min_elf_bytes: u64,
    },
    /// Bounded, cancellable free-space wipe with mandatory SSD/NVMe TRIM & wear warning
    #[command(name = "wipe-free")]
    WipeFree {
        /// Target directory on the filesystem whose free space should be wiped
        #[arg(value_name = "DIR")]
        dir: PathBuf,
        /// Maximum MiB to write (bounded cap)
        #[arg(long, value_name = "N")]
        max_mb: Option<u64>,
        /// Zero-fill the temporary wipe file (uses pseudorandom fill when omitted)
        #[arg(long)]
        zero_fill: bool,
        /// Simulate wipe and emit SSD/filesystem advisory without writing bytes
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct ForecastArgs {
    /// Optional mount point path to filter forecast (e.g. `/`, `/home`, `C:\`)
    #[arg(long, value_name = "PATH")]
    pub mount: Option<String>,
    /// Lookback window in days for Junk Radar directory growth attribution (default: 30)
    #[arg(long, value_name = "N")]
    pub lookback_days: Option<u32>,
}

#[derive(Debug, Args)]
pub struct PoolsArgs {
    #[command(subcommand)]
    pub subcommand: Option<PoolsSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum PoolsSubcommand {
    /// Display ZFS and Btrfs pool status, capacity, scrub age, ARC stats, and snapshot retention advisories
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum McpTransportArg {
    /// Newline-delimited JSON-RPC 2.0 over stdin/stdout (default)
    #[default]
    Stdio,
    /// Opt-in MCP Spec 2025-06-18 Streamable HTTP + SSE (requires --bearer-token-env)
    StreamableHttp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum McpProfileArg {
    /// Health, cleanup, and disk essentials (12 tools)
    Core,
    /// Developer caches, worktrees, coding agents, sockets/ports, and AI models (15 tools)
    Dev,
    /// Persistence, secrets, MCP security, firewall, audit, quarantine, and PUP (14 tools)
    Security,
    /// Trash, snapshots, vault, partitions, SMART, backups, and storage pools (12 tools)
    Recovery,
    /// All 66 strictly read-only MCP tools (default)
    #[default]
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum McpClientArg {
    /// Configure all detected installed AI coding-agent clients (default)
    #[default]
    All,
    /// Claude Code (~/.claude.json) and Claude Desktop
    Claude,
    /// Cursor (~/.cursor/mcp.json)
    Cursor,
    /// OpenAI Codex (~/.codex/config.toml)
    Codex,
    /// Windsurf (~/.codeium/windsurf/mcp_config.json)
    Windsurf,
    /// Zed (~/.config/zed/settings.json)
    Zed,
    /// Antigravity (~/.gemini/antigravity/mcp_config.json)
    Antigravity,
}

#[derive(Debug, Subcommand)]
pub enum McpSubcommand {
    /// Configure installed AI coding-agent clients to launch Broomie's read-only MCP server (with CoW backup)
    Install(McpInstallArgs),
}

#[derive(Debug, Args)]
pub struct McpInstallArgs {
    /// Target AI coding-agent client (`claude`, `cursor`, `codex`, `windsurf`, `zed`, `antigravity`, or `all`)
    #[arg(long, value_enum, default_value_t = McpClientArg::All)]
    pub client: McpClientArg,
    /// Curated MCP toolset profile written into client configs (`core`, `dev`, `security`, `recovery`, or `full`)
    #[arg(long, value_enum, default_value_t = McpProfileArg::Full)]
    pub profile: McpProfileArg,
    /// Preview config changes without modifying any files or creating backups
    #[arg(long)]
    pub dry_run: bool,
    /// Remove Broomie's MCP server entry from client configs (creating CoW backups first)
    #[arg(long)]
    pub uninstall: bool,
}

#[derive(Debug, Args)]
pub struct McpServeArgs {
    #[command(subcommand)]
    pub command: Option<McpSubcommand>,
    /// Curated read-only MCP toolset profile (`core`, `dev`, `security`, `recovery`, or `full`)
    #[arg(long, value_enum, default_value_t = McpProfileArg::Full)]
    pub profile: McpProfileArg,
    /// MCP server transport (`stdio` or opt-in `streamable-http`)
    #[arg(long, value_enum, default_value_t = McpTransportArg::Stdio)]
    pub transport: McpTransportArg,
    /// Bind address for `--transport streamable-http`
    #[arg(long, default_value = "127.0.0.1:8787", value_name = "HOST:PORT")]
    pub bind: String,
    /// Environment variable holding the required Bearer token for `--transport streamable-http`
    #[arg(long, default_value = "BROOMIE_MCP_TOKEN", value_name = "ENV_VAR")]
    pub bearer_token_env: String,
    /// Explicit allowed HTTP Origin header value(s) for DNS-rebinding protection (repeatable)
    #[arg(long = "allowed-origin", value_name = "ORIGIN")]
    pub allowed_origins: Vec<String>,
}

#[derive(Debug, Args)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicySubcommand,
}

#[derive(Debug, Args)]
pub struct EnvelopeArgs {
    #[command(subcommand)]
    pub command: EnvelopeSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum EnvelopeSubcommand {
    /// List locally signed policy envelopes, Ed25519 verification status, and today's reclaimed bytes
    List,
    /// Sign a bounded local policy envelope with the user's Ed25519 key (strictly Safe + reversible)
    Sign {
        /// Unique envelope identifier (`[A-Za-z0-9_-]{1,64}`)
        #[arg(long, value_name = "ID")]
        id: String,
        /// Allowed CleanerCategory list (comma-separated or repeatable, e.g. `system,dev_global`)
        #[arg(long, value_name = "CATS", value_delimiter = ',', required = true)]
        categories: Vec<String>,
        /// Maximum daily reclaimed byte budget expressed in GiB (must be > 0)
        #[arg(long, value_name = "N")]
        max_gb_per_day: f64,
        /// Validity window in days from now (1..=365, default 30)
        #[arg(long, value_name = "D")]
        expires_days: Option<u32>,
        /// Require a verified PreMutationGuard snapshot/vault before any autonomous deletion
        #[arg(long)]
        require_snapshot: bool,
        /// Optional human-readable rationale embedded in the signed envelope
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
    },
    /// Verify a signed policy envelope JSON file against the local trusted Ed25519 public key
    Verify {
        /// Path to the signed policy envelope JSON file
        #[arg(value_name = "PATH")]
        path: PathBuf,
    },
    /// Simulate policy envelope execution in read-only mode enforcing all 6 hard invariants
    #[command(name = "dry-run")]
    DryRun {
        /// Envelope identifier to evaluate
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Revoke a policy envelope by ID so autonomous execution is immediately blocked
    Revoke {
        /// Envelope identifier to revoke
        #[arg(value_name = "ID")]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum PolicySubcommand {
    /// Validate a secret-free `policy.toml` or sandboxed `.broomie.toml` policy file (exits 3 when invalid)
    Validate {
        /// Path to `policy.toml` or `.broomie.toml`
        #[arg(value_name = "PATH")]
        path: PathBuf,
        /// Optional repository root directory for confining `.broomie.toml`
        #[arg(long, value_name = "DIR")]
        repo_root: Option<PathBuf>,
    },
    /// Diff a validated policy file against the active Broomie configuration
    Diff {
        /// Path to `policy.toml` or `.broomie.toml`
        #[arg(value_name = "PATH")]
        path: PathBuf,
        /// Optional repository root directory for confining `.broomie.toml`
        #[arg(long, value_name = "DIR")]
        repo_root: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct CiCleanArgs {
    /// Target free space watermark in GiB; cleanup stops once free space reaches this threshold
    #[arg(long, value_name = "N")]
    pub target_free_gb: f64,
    /// Simulate CI reclaim without deleting any files
    #[arg(long)]
    pub dry_run: bool,
    /// Generate Markdown summary and append to `$GITHUB_STEP_SUMMARY` when set (or print Markdown cleanly)
    #[arg(long)]
    pub github_summary: bool,
    /// Restrict reclaim to specific cleaner categories (repeatable or comma-separated)
    #[arg(long = "category", value_name = "CAT", value_delimiter = ',')]
    pub categories: Vec<String>,
}

#[derive(Debug, Args)]
pub struct FleetArgs {
    #[command(subcommand)]
    pub command: FleetSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum FleetSubcommand {
    /// Probe zero-port SSH homelab fleet status across configured targets
    Status {
        /// Path to `fleet.toml` inventory file (defaults to configured fleet inventory)
        #[arg(long, value_name = "PATH")]
        inventory: Option<PathBuf>,
        /// Filter targets by inventory tag
        #[arg(long, value_name = "TAG")]
        tag: Option<String>,
    },
    /// Collect signed cleanup proposals from reachable homelab fleet targets
    Proposals {
        /// Path to `fleet.toml` inventory file (defaults to configured fleet inventory)
        #[arg(long, value_name = "PATH")]
        inventory: Option<PathBuf>,
        /// Filter targets by inventory tag
        #[arg(long, value_name = "TAG")]
        tag: Option<String>,
    },
    /// Import SSH host targets from `~/.ssh/config` into `fleet.toml`
    #[command(name = "import-ssh")]
    ImportSsh {
        /// Path to `fleet.toml` inventory file (defaults to configured fleet inventory)
        #[arg(long, value_name = "PATH")]
        inventory: Option<PathBuf>,
    },
    /// Import Tailscale peers from `tailscale status --json` into `fleet.toml`
    #[command(name = "import-tailscale")]
    ImportTailscale {
        /// Path to `fleet.toml` inventory file (defaults to configured fleet inventory)
        #[arg(long, value_name = "PATH")]
        inventory: Option<PathBuf>,
    },
}

/// Parses human-readable byte sizes such as `1024`, `512K`, `100M`, `1G`, `2GiB`, or `10MB`.
pub fn parse_human_size(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("size cannot be empty".to_string());
    }

    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (num_part, unit_part) = trimmed.split_at(split_idx);
    if num_part.is_empty() {
        return Err(format!("invalid size '{raw}': missing numeric value"));
    }

    let value: u64 = num_part
        .parse()
        .map_err(|e| format!("invalid size '{raw}': {e}"))?;

    let unit = unit_part.trim().to_ascii_lowercase();
    let multiplier: u64 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kib" => 1024,
        "kb" => 1000,
        "m" | "mib" => 1024 * 1024,
        "mb" => 1000 * 1000,
        "g" | "gib" => 1024 * 1024 * 1024,
        "gb" => 1000 * 1000 * 1000,
        "t" | "tib" => 1024_u64.pow(4),
        "tb" => 1000_u64.pow(4),
        _ => {
            return Err(format!(
                "invalid size unit '{unit_part}' in '{raw}'; expected B, K/KiB, M/MiB, G/GiB, or T/TiB"
            ));
        }
    };

    value
        .checked_mul(multiplier)
        .ok_or_else(|| format!("size '{raw}' overflows u64"))
}

/// Maximum lookback duration accepted by `--since` (100 years in hours) to avoid chrono overflow.
pub const MAX_DURATION_HOURS: i64 = 24 * 365 * 100;

/// Parses lookback durations such as `24h`, `7d`, `30d`, or `2w` into whole hours.
pub fn parse_duration_hours(raw: &str) -> Result<i64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("duration cannot be empty".to_string());
    }

    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (num_part, unit_part) = trimmed.split_at(split_idx);
    if num_part.is_empty() {
        return Err(format!("invalid duration '{raw}': missing numeric value"));
    }

    let value: i64 = num_part
        .parse()
        .map_err(|e| format!("invalid duration '{raw}': {e}"))?;
    if value <= 0 {
        return Err(format!("duration '{raw}' must be greater than zero"));
    }

    let unit = unit_part.trim().to_ascii_lowercase();
    let hours_per_unit: i64 = match unit.as_str() {
        "" | "h" | "hr" | "hrs" | "hour" | "hours" => 1,
        "d" | "day" | "days" => 24,
        "w" | "wk" | "wks" | "week" | "weeks" => 24 * 7,
        _ => {
            return Err(format!(
                "invalid duration unit '{unit_part}' in '{raw}'; expected h, d, or w (e.g. 24h, 7d, 30d)"
            ));
        }
    };

    let hours = value
        .checked_mul(hours_per_unit)
        .ok_or_else(|| format!("duration '{raw}' overflows i64"))?;
    if hours > MAX_DURATION_HOURS {
        return Err(format!(
            "duration '{raw}' exceeds maximum allowed lookback of {MAX_DURATION_HOURS}h (100 years)"
        ));
    }
    Ok(hours)
}

#[derive(Debug, Args)]
pub struct IntegrationsArgs {
    #[command(subcommand)]
    pub command: IntegrationsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum IntegrationsSubcommand {
    /// Manage strictly user-scope file-manager context menus (Finder Quick Actions, Dolphin/Nautilus, Explorer HKCU)
    #[command(name = "context-menu")]
    ContextMenu(ContextMenuArgs),
}

#[derive(Debug, Args)]
pub struct ContextMenuArgs {
    #[command(subcommand)]
    pub command: ContextMenuSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum ContextMenuSubcommand {
    /// Install opt-in user-scope file-manager context menus (Deep Uninstall, Space Lens, Dedupe Folder)
    Install {
        /// Preview targets and locations without writing files or registry keys
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove Broomie user-scope file-manager context menus
    Uninstall {
        /// Preview removals without deleting files or registry keys
        #[arg(long)]
        dry_run: bool,
    },
    /// Inspect user-scope file-manager context menu installation status
    Status,
}
