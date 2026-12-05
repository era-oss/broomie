use std::path::PathBuf;

use broomie_core::analyzer::{DedupeAction, DiskColorMode};
use broomie_core::recovery::{ConflictPolicy, MediaCategory, ScanMode};
use broomie_core::{AutoStartMode, DeletionMode, ScanProfile};
use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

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
    /// Analyze disk usage tree and find large/old files
    Analyze(AnalyzeArgs),
    /// Find duplicate files (BLAKE3), media dupes (--media), broken files (--broken-files), bad extensions (--bad-extensions), empty dirs, and broken symlinks
    Dupes(DupesArgs),
    /// Launch the TUI directly on the live Resource Monitor tab
    Monitor,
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
    /// Run the read-only MCP server over stdio (JSON-RPC 2.0)
    Mcp,
    /// Manage or run the Broomie background daemon and detached jobs
    Daemon(DaemonArgs),
    /// Generate shell completion scripts
    Completions(CompletionsArgs),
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct AnalyticsArgs {
    /// Trailing lookback window in days
    #[arg(long, default_value_t = 30)]
    pub days: i64,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct HygieneArgs {
    #[command(subcommand)]
    pub command: HygieneSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum HygieneSubcommand {
    /// List configured auto-hygiene profiles
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Uninstall the OS background timer and disable the schedule for an auto-hygiene profile
    UninstallTimer {
        /// Hygiene profile name (defaults to "daily-safe")
        #[arg(long, default_value = "daily-safe")]
        profile: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect configured schedule, OS timer state, and included steps for a hygiene profile
    Status {
        /// Hygiene profile name (defaults to "dev-cache-sweep")
        #[arg(long, default_value = "dev-cache-sweep")]
        profile: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CleanArgs {
    /// Simulate cleaning without modifying files or running destructive commands
    #[arg(long)]
    pub dry_run: bool,
    /// Permanently delete files instead of moving them to Trash
    #[arg(long, conflicts_with = "shred")]
    pub permanent: bool,
    /// Overwrite regular files before permanently deleting them
    #[arg(long, conflicts_with = "permanent")]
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
    /// Scan and clean OS metadata debris on an explicit external volume or directory
    #[arg(long)]
    pub external: Option<PathBuf>,
    /// Write a deduplicated human-readable clean/dry-run preview ledger to PATH
    #[arg(long)]
    pub report_file: Option<PathBuf>,
    /// Load and verify a signed CleanupPlan JSON file instead of running a fresh scan
    #[arg(long, value_name = "FILE", conflicts_with_all = ["only", "profile", "external"])]
    pub apply_plan: Option<PathBuf>,
    /// Expected 64-hex SHA-256 digest to verify against the loaded CleanupPlan
    #[arg(long, value_name = "HEX", requires = "apply_plan")]
    pub verify_sha256: Option<String>,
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
pub struct PlanArgs {
    /// Scan profile scope for the generated plan
    #[arg(long, value_enum, default_value_t = ProfileArg::Quick)]
    pub profile: ProfileArg,
    /// Intended deletion mode recorded in the signed cleanup plan
    #[arg(long, value_enum, default_value_t = PlanModeArg::Trash)]
    pub mode: PlanModeArg,
    /// Atomically write the verified CleanupPlan JSON to FILE
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
    /// Output machine-readable JSON
    #[arg(long, global = true)]
    pub json: bool,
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
    /// Clean selected developer items (Trash by default, or DryRun with --dry-run)
    #[arg(long)]
    pub clean: bool,
    /// Simulate cleaning without deleting any files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip confirmation prompt when --clean is used interactively
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum DevSubcommand {
    /// Inspect local AI/LLM models, orphan blobs, and cross-runtime duplicates
    Models {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect or safely clean AI coding agent storage bloat (Cursor, Claude, Cline, Roo, Codex, Aider)
    AgentStorage {
        /// Clean or vacuum safe AI coding agent storage items (moves to Trash or vacuums SQLite)
        #[arg(long)]
        clean: bool,
        /// Simulate cleaning without modifying files or databases
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt when --clean is used
        #[arg(short = 'y', long)]
        yes: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect Git repositories for .git/objects bloat and orphaned worktrees
    Git {
        /// Root directory(ies) to scan for Git repositories (defaults to $HOME)
        #[arg(long, value_name = "DIR")]
        root: Vec<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect developer infrastructure (Xcode, Android/Gradle, toolchains, containers, VM disks)
    Infra {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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

#[derive(Debug, Args)]
pub struct AnalyzeArgs {
    /// Target directory or file path to analyze (defaults to current working directory)
    pub path: Option<PathBuf>,
    /// Maximum number of top entries and large files to display
    #[arg(long, default_value_t = 20)]
    pub top: usize,
    /// Minimum size threshold for large files (e.g., 100M, 1G, 512K)
    #[arg(long, default_value = "100M", value_parser = parse_human_size)]
    pub large: u64,
    /// Optional minimum file age in days
    #[arg(long)]
    pub age_days: Option<u64>,
    /// Inspect OS/APFS volume space breakdown (purgeable, local snapshots, container siblings, hidden)
    #[arg(long)]
    pub breakdown: bool,
    /// Display visual category, age bucket, or relative size tags alongside top entries
    #[arg(long, value_enum)]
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
    /// Specific saved snapshot ID to export with --export-ncdu
    #[arg(long, value_name = "ID", requires = "export_ncdu")]
    pub snapshot: Option<String>,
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
    /// Submit the disk scan to the background daemon as a detached job and return immediately
    #[arg(long)]
    pub detach: bool,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DedupeActionArg {
    Trash,
    Reflink,
    Hardlink,
}

impl From<DedupeActionArg> for DedupeAction {
    fn from(value: DedupeActionArg) -> Self {
        match value {
            DedupeActionArg::Trash => Self::Trash,
            DedupeActionArg::Reflink => Self::Reflink,
            DedupeActionArg::Hardlink => Self::Hardlink,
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
    /// Scan for structurally broken PNG, JPEG, ZIP, and PDF files
    #[arg(long)]
    pub broken_files: bool,
    /// Scan for files whose extension disagrees with their magic-byte signature
    #[arg(long)]
    pub bad_extensions: bool,
    /// Clean discovered duplicate groups (defaults to --action trash unless --action is set)
    #[arg(long)]
    pub clean: bool,
    /// Deduplication strategy for exact duplicate groups (trash, reflink, or hardlink; implies --clean)
    #[arg(long, value_enum)]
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
    Snapshot {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Install or uninstall the OS background Junk Radar snapshot timer
    InstallTimer {
        /// Snapshot interval in minutes
        #[arg(long, default_value_t = 60)]
        interval: u64,
        /// Uninstall the background timer instead of installing it
        #[arg(long)]
        uninstall: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
        /// Output detected events as newline-delimited JSON
        #[arg(long)]
        json: bool,
    },
    /// Show Sentinel background service status and active watch directories
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List recently recorded Sentinel uninstalled-app remnant events
    Events {
        /// Maximum number of recent events to display
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Install the opt-in OS background service for Sentinel (`broomie sentinel run`)
    Install {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Uninstall the OS background service for Sentinel
    Uninstall {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Enable a startup entry by ID
    Enable {
        /// Startup entry ID
        id: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Disable a startup entry by ID
    Disable {
        /// Startup entry ID
        id: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Enable Broomie to start automatically on OS login
    Enable {
        /// Launch target mode
        #[arg(long, value_enum, default_value_t = AutostartModeArg::Daemon)]
        mode: AutostartModeArg,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Disable Broomie OS login auto-start
    Disable {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Diff the live filesystem against a baseline snapshot and save the install trace
    Diff {
        /// Application name to associate with the install trace
        app_name: String,
        /// Path to baseline InstallSnapshot JSON file created by `uninstall trace start --out`
        #[arg(long, value_name = "FILE")]
        baseline: PathBuf,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List saved install traces
    List {
        /// Maximum number of install traces to display
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Delete a saved install trace by ID
    Delete {
        /// Install trace ID
        id: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Output machine-readable JSON (or NDJSON stream when combined with --watch)
    #[arg(long)]
    pub json: bool,
    /// Continuously sample and stream telemetry at a fixed interval
    #[arg(long)]
    pub watch: bool,
    /// Sampling interval in seconds when --watch is enabled (clamped to 1..=3600)
    #[arg(long, default_value_t = 2)]
    pub interval: u64,
    /// Optional maximum number of ticks to emit in --watch mode
    #[arg(long)]
    pub count: Option<usize>,
    /// Include live per-process and per-host network bandwidth telemetry
    #[arg(long)]
    pub bandwidth: bool,
    /// Opt-in packet-capable probe when sampling bandwidth (falls back safely if unavailable)
    #[arg(long)]
    pub packet_probe: bool,
    /// Include deep platform sensors (Apple Silicon power/thermals, Linux PSI, GPU/VRAM)
    #[arg(long)]
    pub sensors: bool,
    /// Include OS boot-time Gantt profiler breakdown
    #[arg(long)]
    pub boot: bool,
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
        /// Opt-in packet-capable probe (Linux CAP_NET_RAW; falls back safely when unavailable)
        #[arg(long)]
        packet_probe: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Sample deep platform sensors (Apple Silicon power/thermals, Linux PSI, GPU/VRAM)
    Sensors {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Profile OS boot phases and slowest startup services
    Boot {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct SmartArgs {
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CloudArgs {
    #[command(subcommand)]
    pub command: CloudSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CloudSubcommand {
    /// Show read-only local hydrated storage and placeholder summary across cloud providers
    Summary {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Evict local SSD blocks of aged hydrated cloud files without deleting authoritative cloud copies
    Dehydrate {
        /// Simulate cloud dehydration without evicting local file blocks
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
    Domains {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct AuditArgs {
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Audit developer secret and credential hygiene (strictly redacted; never prints raw secrets)
    Secrets {
        /// Maximum number of files to inspect
        #[arg(long, default_value_t = 500, value_name = "N")]
        max_files: usize,
        /// Remediate weak private SSH key permissions to 0600 inside ~/.ssh
        #[arg(long, value_name = "PATH")]
        fix_ssh: Option<PathBuf>,
        /// Simulate SSH permission fix without modifying file mode
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt when --fix-ssh is used
        #[arg(short = 'y', long)]
        yes: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Audit cross-platform application privacy permissions (Flatpak, TCC, ConsentStore)
    Permissions {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct ScrubArgs {
    /// File path(s) to inspect or scrub embedded metadata from (JPEG, PNG, WebP, PDF)
    #[arg(required = true, num_args = 1..)]
    pub paths: Vec<PathBuf>,
    /// Inspect embedded metadata only without modifying files
    #[arg(long)]
    pub inspect: bool,
    /// Simulate metadata scrubbing without modifying files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt when scrubbing files
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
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
    /// Skip interactive confirmation prompt when --apply is used
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// GitHub repository slug (`owner/repo`) to check for releases
    #[arg(long, default_value = "era-oss/broomie")]
    pub repo: String,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OutdatedArgs {
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
    /// Minimum release age in days required before upgrading (supply-chain cooldown)
    #[arg(long, value_name = "N")]
    pub min_age_days: Option<u32>,
    /// Opt-in pre-upgrade CoW/Time Machine snapshot hook before applying upgrades
    #[arg(long)]
    pub snapshot: bool,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Diff the current machine's installed packages against a baseline MachineBundle JSON file
    Diff {
        /// Path to baseline MachineBundle JSON file
        #[arg(value_name = "BASELINE_FILE")]
        baseline: PathBuf,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct OptimizeArgs {
    /// Output machine-readable JSON when scanning recommendations
    #[arg(long)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Option<OptimizeSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum OptimizeSubcommand {
    /// Apply a detected optimization recommendation by ID after reviewing its 4-part summary
    Apply(OptimizeApplyArgs),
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Maximum number of audit log entries to display (clamped to 1..=500)
    #[arg(long, default_value_t = 30)]
    pub limit: usize,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Stop the running background daemon
    Stop {
        /// Force shutdown even if background jobs or mutating tasks are active
        #[arg(long)]
        force: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect background daemon status and runtime diagnostics
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List active and recently finished background jobs
    Jobs {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Attach to a background job and stream its progress/result (Ctrl+C detaches cleanly)
    Attach {
        /// Background job ID (e.g., job-1)
        job_id: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Cancel a running background job by ID
    Cancel {
        /// Background job ID (e.g., job-1)
        job_id: String,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Print the self-describing JSON Schema for the daemon NDJSON IPC protocol
    Schema {
        /// Output machine-readable JSON (always JSON)
        #[arg(long)]
        json: bool,
    },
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List protected recovery vault entries
    List {
        /// Maximum number of vault entries to display
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Prune expired and over-quota recovery vault snapshots
    Prune {
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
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
    RepairMp4(RecoverRepairMp4Args),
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
    /// Simulate MP4 repair without writing output file
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RecoverSnapshotsArgs {
    #[command(subcommand)]
    pub command: RecoverSnapshotsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RecoverSnapshotsSubcommand {
    /// List discovered read-only snapshots (Snapper, Timeshift, ZFS, APFS, VSS)
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Browse entries inside a read-only snapshot
    Browse {
        /// Snapshot identifier (e.g. snapper:42)
        snapshot_id: String,
        /// Relative path inside the snapshot (defaults to root)
        rel_path: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct RecoverDrivesArgs {
    /// Inspect a specific block device or .img file (partitions, encryption, sector-0 hex)
    #[arg(long)]
    pub inspect: Option<PathBuf>,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RecoverScanArgs {
    /// Block device, volume, or .img file path to scan (read-only)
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
    /// Submit the scan to the background daemon as a detached job and return immediately
    #[arg(long)]
    pub detach: bool,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
    /// Preview export without writing files
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Show details and candidates for a saved recovery session
    Show {
        /// Recovery session ID
        session_id: String,
        /// Filter candidates by media category
        #[arg(long, value_enum)]
        category: Option<MediaCategoryArg>,
        /// Maximum number of candidates to display
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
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
