use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use broomie_core::analyzer::{
    BrokenFilesReport, BrowserExtensionInfo, BtrfsQgroupEntry, DiskSnapshotDiff, DiskTreeNode,
    DiskTreeScanExtras, DuplicateReport, FleetStatusReport, HiddenSpaceInsight, HygieneScanReport,
    InstalledApp, LargeFileEntry, LargeOldFilter, MachineBundle, McpSecurityReport,
    MediaDuplicateReport, PackageOwnershipReport, PersistenceAuditReport, PupFinding,
    PupScanReport, SecretHygieneReport, StartupEntry, UpgradePlan, UpgradePolicy,
    VolumeSpaceBreakdown, reconcile_volume_space,
};
use broomie_core::cleaners::{
    CleanItem, CleanerCategory, CleanerMlImportReport, CloudStorageSummary, DomainStorageEntry,
    GitHygieneReport, NixGcRootPinReport, ScanFilter,
};
use broomie_core::events::NetworkContextSnapshot;
use broomie_core::monitor::{
    AgentNode, AgentQuotaReport, AgentState, AgentUsageReport, BackupHealthReport,
    BootProfileReport, CausalForensicsGraph, DeepSensorsSnapshot, DiskForecastReport,
    DuplicateMcpAlert, HardwareHealthSnapshot, JunkReport, ListeningPortEntry, McpFirewallReport,
    NetworkAnomalyAlert, NetworkTimelineReport, PoolHealthReport, ProcessBandwidthSnapshot,
    ProcessSocketSummary, ResourceSnapshot, SentinelStatus, SleepBlockerEntry,
    SmartCareContextEvaluation, SmartCareSchedulePolicy, SmartPredictiveReport, SmartStoryReport,
    SmartTrendDelta, SocketConnectionRow, SocketInspectionSnapshot, SystemHealthScore,
    UsageTokenTotals, compute_health_score_with_hardware,
};
use broomie_core::platform::sandbox::path_starts_with;
use broomie_core::platform::{FileLockReport, PlatformProfile};
use broomie_core::recovery::{
    AuditUndoSession, LostPartitionReport, SnapshotInfo, TrashItem, TrashPermissionNotice,
};
use broomie_core::storage::{
    AuditChainVerificationReport, AuditRecord, DiskSnapshotSummary, InstallTraceRecord,
    QuarantineEntryRecord, SentinelEventRecord, SpaceReclaimedAnalytics, VaultEntryRecord,
};
use broomie_core::{
    AgentFlightSessionSummary, AiModelsVramReport, AutoStartStatus, BroomieError, CleanupPlan,
    CoreBackend, CoreCommand, CoreEvent, DeletionMode, ExplainerKind, OptimizationReport,
    PROPOSAL_DEFAULT_TTL_SECS, PlainEnglishExplanation, PolicyEnvelopeListReport,
    PolicyValidationReport, ProcessDetailSnapshot, ScanProfile, ScanSummary, SignedCleanupProposal,
    SmartCareReport, build_signed_cleanup_proposal,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::McpError;
use crate::protocol::{
    CallToolResult, ProgressNotificationParams, ProgressToken, ToolAnnotations, ToolDefinition,
};

/// Maximum number of root directories accepted by MCP root-list parameters
/// (`roots`, `project_roots`), bounding per-request filesystem walk fan-out.
pub const MAX_ROOT_LIST_ITEMS: usize = 64;
/// Maximum number of entries accepted by MCP package-list parameters
/// (`managers`, `pinned_packages`).
pub const MAX_PACKAGE_LIST_ITEMS: usize = 128;
/// Default per-tool MCP execution timeout when `BROOMIE_MCP_TOOL_TIMEOUT_SECS` is unset.
pub const DEFAULT_MCP_TOOL_TIMEOUT_SECS: u64 = 60;
/// Environment variable overriding per-tool MCP execution timeout in seconds (`0` disables timeout).
pub const ENV_MCP_TOOL_TIMEOUT_SECS: &str = "BROOMIE_MCP_TOOL_TIMEOUT_SECS";
/// Environment variable allowing sensitive roots (`/`, `/etc`, `/proc`, etc.) in read-only MCP path validation.
pub const ENV_MCP_ALLOW_SENSITIVE_PATHS: &str = "BROOMIE_MCP_ALLOW_SENSITIVE_PATHS";
/// Environment variable specifying OS-delimited allowed directory roots for read-only MCP path validation.
pub const ENV_MCP_ALLOWED_ROOTS: &str = "BROOMIE_MCP_ALLOWED_ROOTS";
/// Environment variable selecting the curated MCP toolset profile (`core|dev|security|recovery|full`).
pub const ENV_MCP_PROFILE: &str = "BROOMIE_MCP_PROFILE";

/// Curated read-only MCP toolset profiles (`--profile core|dev|security|recovery|full`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpProfile {
    /// Health, cleanup, and disk essentials (12 tools).
    Core,
    /// Developer caches, worktrees, coding agents, sockets/ports, and AI models (15 tools).
    Dev,
    /// Persistence, secrets, MCP supply-chain security, firewall, audit, quarantine, and PUP (14 tools).
    Security,
    /// Trash, snapshots, vault, partitions, SMART, backups, and storage pools (12 tools).
    Recovery,
    /// All 66 strictly read-only MCP tools (default for backward compatibility).
    #[default]
    Full,
}

impl McpProfile {
    /// Parses a profile name case-insensitively (`core`, `dev`, `security`, `recovery`, `full`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "core" => Some(Self::Core),
            "dev" => Some(Self::Dev),
            "security" => Some(Self::Security),
            "recovery" => Some(Self::Recovery),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    /// Canonical lowercase CLI/flag identifier for this profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Dev => "dev",
            Self::Security => "security",
            Self::Recovery => "recovery",
            Self::Full => "full",
        }
    }

    /// All 5 supported MCP profiles in canonical display order.
    pub const ALL: [Self; 5] = [
        Self::Core,
        Self::Dev,
        Self::Security,
        Self::Recovery,
        Self::Full,
    ];

    /// Returns `true` when `tool_name` (or its legacy/canonical alias) is permitted under this profile.
    #[must_use]
    pub fn allows_tool(self, tool_name: &str) -> bool {
        let canonical = normalize_tool_name(tool_name);
        match self {
            Self::Full => cached_tools().iter().any(|t| t.name == canonical),
            Self::Core => CORE_PROFILE_TOOLS.contains(&canonical),
            Self::Dev => DEV_PROFILE_TOOLS.contains(&canonical),
            Self::Security => SECURITY_PROFILE_TOOLS.contains(&canonical),
            Self::Recovery => RECOVERY_PROFILE_TOOLS.contains(&canonical),
        }
    }
}

impl std::str::FromStr for McpProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            format!("invalid MCP profile '{s}': expected core, dev, security, recovery, or full")
        })
    }
}

/// Configuration governing read-only path-jail validation across path-accepting MCP tools.
#[derive(Debug, Clone, Default)]
pub struct McpPathJailConfig {
    /// When `true`, skips default sensitive-root blocking (`BROOMIE_MCP_ALLOW_SENSITIVE_PATHS=1|true`).
    pub allow_sensitive_paths: bool,
    /// Optional allowlist of allowed root directories (`BROOMIE_MCP_ALLOWED_ROOTS`).
    /// When non-empty and `allow_sensitive_paths` is `false`, all target paths must resolve under one of these roots.
    pub allowed_roots: Vec<PathBuf>,
}

impl McpPathJailConfig {
    /// Reads path-jail configuration from process environment variables.
    pub fn from_env() -> Self {
        let allow_sensitive_paths = std::env::var(ENV_MCP_ALLOW_SENSITIVE_PATHS)
            .ok()
            .is_some_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
        let allowed_roots = std::env::var_os(ENV_MCP_ALLOWED_ROOTS)
            .map(|raw| {
                std::env::split_paths(&raw)
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            allow_sensitive_paths,
            allowed_roots,
        }
    }
}

/// Execution guardrails applied to every MCP tool invocation.
#[derive(Debug, Clone)]
pub struct McpExecutionOptions {
    /// Optional per-tool wall-clock execution limit (`None` disables the timeout).
    pub tool_timeout: Option<Duration>,
    /// Read-only path-jail validation settings.
    pub path_jail: McpPathJailConfig,
    /// Active curated MCP toolset profile (`full` by default).
    pub profile: McpProfile,
}

impl Default for McpExecutionOptions {
    fn default() -> Self {
        Self {
            tool_timeout: Some(Duration::from_secs(DEFAULT_MCP_TOOL_TIMEOUT_SECS)),
            path_jail: McpPathJailConfig::default(),
            profile: McpProfile::Full,
        }
    }
}

impl McpExecutionOptions {
    /// Reads per-tool timeout, path-jail, and profile settings from process environment variables.
    pub fn from_env() -> Self {
        let tool_timeout = match std::env::var(ENV_MCP_TOOL_TIMEOUT_SECS) {
            Ok(raw) => match raw.trim().parse::<u64>() {
                Ok(0) => None,
                Ok(secs) => Some(Duration::from_secs(secs)),
                Err(_) => Some(Duration::from_secs(DEFAULT_MCP_TOOL_TIMEOUT_SECS)),
            },
            Err(_) => Some(Duration::from_secs(DEFAULT_MCP_TOOL_TIMEOUT_SECS)),
        };
        let profile = std::env::var(ENV_MCP_PROFILE)
            .ok()
            .and_then(|raw| McpProfile::parse(&raw))
            .unwrap_or(McpProfile::Full);
        Self {
            tool_timeout,
            path_jail: McpPathJailConfig::from_env(),
            profile,
        }
    }
}

pub const TOOL_SYSTEM_HEALTH: &str = "broomie_system_health";
pub const TOOL_SCAN_JUNK: &str = "broomie_scan_junk";
pub const TOOL_LIST_AGENTS: &str = "broomie_list_agents";
pub const TOOL_JUNK_REPORT: &str = "broomie_junk_report";
pub const TOOL_FIND_LARGE_FILES: &str = "find_large_files";
pub const TOOL_SCAN_OPTIMIZATIONS: &str = "scan_optimizations";
pub const TOOL_SMART_CARE: &str = "broomie_smart_care";
pub const TOOL_SCAN_MEDIA_DUPLICATES: &str = "scan_media_duplicates";
pub const TOOL_SCAN_BROKEN_FILES: &str = "scan_broken_files";
pub const TOOL_LIST_TRASH: &str = "broomie_list_trash";
pub const TOOL_LIST_SNAPSHOTS: &str = "broomie_list_snapshots";
pub const TOOL_CLOUD_STORAGE_SUMMARY: &str = "broomie_cloud_storage_summary";
pub const TOOL_DIFF_DISK_SNAPSHOTS: &str = "broomie_diff_disk_snapshots";
pub const TOOL_LIST_BROWSER_EXTENSIONS: &str = "broomie_list_browser_extensions";
pub const TOOL_LIST_AI_MODELS: &str = "broomie_list_ai_models";
pub const TOOL_SCAN_AGENT_STORAGE: &str = "broomie_scan_agent_storage";
pub const TOOL_LIST_GIT_WORKTREES: &str = "broomie_list_git_worktrees";
pub const TOOL_DEV_INFRA_SUMMARY: &str = "broomie_dev_infra_summary";
pub const TOOL_AUDIT_PERSISTENCE: &str = "broomie_audit_persistence";
pub const TOOL_AUDIT_SECRET_HYGIENE: &str = "broomie_audit_secret_hygiene";
pub const TOOL_AUDIT_PERMISSIONS: &str = "broomie_audit_permissions";
pub const TOOL_PLAN_CLEANUP: &str = "broomie_plan_cleanup";
pub const TOOL_VOLUME_SPACE_BREAKDOWN: &str = "broomie_volume_space_breakdown";
pub const TOOL_PLAN_UNIVERSAL_UPGRADE: &str = "broomie_plan_universal_upgrade";
pub const TOOL_EXPORT_MACHINE_BUNDLE: &str = "broomie_export_machine_bundle";
pub const TOOL_SEARCH_LOST_PARTITIONS: &str = "broomie_search_lost_partitions";
pub const TOOL_SAMPLE_PROCESS_BANDWIDTH: &str = "broomie_sample_process_bandwidth";
pub const TOOL_SAMPLE_DEEP_SENSORS: &str = "broomie_sample_deep_sensors";
pub const TOOL_PROFILE_BOOT_TIME: &str = "broomie_profile_boot_time";
pub const TOOL_LIST_INSTALL_TRACES: &str = "broomie_list_install_traces";
pub const TOOL_LIST_VAULT_ENTRIES: &str = "broomie_list_vault_entries";
pub const TOOL_SPACE_RECLAIMED_ANALYTICS: &str = "broomie_space_reclaimed_analytics";
pub const TOOL_SMART_CARE_CONTEXT: &str = "broomie_smart_care_context";
pub const TOOL_LINT_CLEANERML: &str = "broomie_lint_cleanerml";
pub const TOOL_PACKAGE_DISK_OWNERSHIP: &str = "broomie_package_disk_ownership";
pub const TOOL_AGENT_USAGE_SUMMARY: &str = "broomie_agent_usage_summary";
pub const TOOL_MCP_SECURITY_AUDIT: &str = "broomie_mcp_security_audit";
pub const TOOL_PROPOSE_CLEANUP_PLAN: &str = "broomie_propose_cleanup_plan";
pub const TOOL_FILE_LOCKS: &str = "broomie_file_locks";
pub const TOOL_NETWORK_TIMELINE_SUMMARY: &str = "broomie_network_timeline_summary";
pub const TOOL_QUARANTINE_LIST: &str = "broomie_quarantine_list";
pub const TOOL_SCAN_DISK_TREE: &str = "broomie_scan_disk_tree";
pub const TOOL_FIND_EXACT_DUPLICATES: &str = "broomie_find_exact_duplicates";
pub const TOOL_LIST_APPS: &str = "broomie_list_apps";
pub const TOOL_CAUSAL_FORENSICS: &str = "broomie_causal_forensics";
pub const TOOL_AGENT_FLIGHT_SESSIONS: &str = "broomie_agent_flight_sessions";
pub const TOOL_MCP_FIREWALL: &str = "broomie_mcp_firewall";
pub const TOOL_HELPER_STATUS: &str = "broomie_helper_status";
pub const TOOL_SMART_STORY: &str = "broomie_smart_story";
pub const TOOL_LIST_AUDIT_LOGS: &str = "broomie_list_audit_logs";
pub const TOOL_VERIFY_AUDIT_CHAIN: &str = "broomie_verify_audit_chain";
pub const TOOL_BACKUP_HEALTH: &str = "broomie_backup_health";
pub const TOOL_GGUF_VRAM_ADVISOR: &str = "broomie_gguf_vram_advisor";
pub const TOOL_AGENT_QUOTAS: &str = "broomie_agent_quotas";
pub const TOOL_FORECAST_DISK: &str = "broomie_forecast_disk";
pub const TOOL_POOL_HEALTH: &str = "broomie_pool_health";
pub const TOOL_FLEET_STATUS: &str = "broomie_fleet_status";
pub const TOOL_POLICY_VALIDATE: &str = "broomie_policy_validate";
pub const TOOL_NIX_GCROOTS: &str = "broomie_nix_gcroots";
pub const TOOL_LIST_POLICY_ENVELOPES: &str = "broomie_list_policy_envelopes";
pub const TOOL_LIST_STARTUP: &str = "broomie_list_startup";
pub const TOOL_SAMPLE_SOCKETS: &str = "broomie_sample_sockets";
pub const TOOL_SAMPLE_SLEEP_BLOCKERS: &str = "broomie_sample_sleep_blockers";
pub const TOOL_INSPECT_PROCESS: &str = "broomie_inspect_process";
pub const TOOL_EXPLAIN_ENTITY: &str = "broomie_explain_entity";
pub const TOOL_SCAN_PUP: &str = "broomie_scan_pup";

// Optional `broomie_`-prefixed aliases accepted by `tools/call` for the 4 legacy unprefixed tools.
pub const TOOL_ALIAS_FIND_LARGE_FILES: &str = "broomie_find_large_files";
pub const TOOL_ALIAS_SCAN_OPTIMIZATIONS: &str = "broomie_scan_optimizations";
pub const TOOL_ALIAS_SCAN_MEDIA_DUPLICATES: &str = "broomie_scan_media_duplicates";
pub const TOOL_ALIAS_SCAN_BROKEN_FILES: &str = "broomie_scan_broken_files";

/// Normalizes a legacy unprefixed name or `broomie_*` alias to the canonical `tools/list` name.
#[must_use]
pub fn normalize_tool_name(name: &str) -> &str {
    match name {
        TOOL_ALIAS_FIND_LARGE_FILES => TOOL_FIND_LARGE_FILES,
        TOOL_ALIAS_SCAN_OPTIMIZATIONS => TOOL_SCAN_OPTIMIZATIONS,
        TOOL_ALIAS_SCAN_MEDIA_DUPLICATES => TOOL_SCAN_MEDIA_DUPLICATES,
        TOOL_ALIAS_SCAN_BROKEN_FILES => TOOL_SCAN_BROKEN_FILES,
        other => other,
    }
}

/// Returns the canonical `broomie_*` identifier for any tool (including the 4 legacy unprefixed names).
#[must_use]
pub fn canonical_broomie_tool_name(name: &str) -> &str {
    match name {
        TOOL_FIND_LARGE_FILES => TOOL_ALIAS_FIND_LARGE_FILES,
        TOOL_SCAN_OPTIMIZATIONS => TOOL_ALIAS_SCAN_OPTIMIZATIONS,
        TOOL_SCAN_MEDIA_DUPLICATES => TOOL_ALIAS_SCAN_MEDIA_DUPLICATES,
        TOOL_SCAN_BROKEN_FILES => TOOL_ALIAS_SCAN_BROKEN_FILES,
        other => other,
    }
}

const CORE_PROFILE_TOOLS: &[&str] = &[
    TOOL_SYSTEM_HEALTH,
    TOOL_SCAN_JUNK,
    TOOL_JUNK_REPORT,
    TOOL_SMART_CARE,
    TOOL_PLAN_CLEANUP,
    TOOL_PROPOSE_CLEANUP_PLAN,
    TOOL_SCAN_DISK_TREE,
    TOOL_FIND_LARGE_FILES,
    TOOL_SCAN_OPTIMIZATIONS,
    TOOL_EXPLAIN_ENTITY,
    TOOL_INSPECT_PROCESS,
    TOOL_SAMPLE_SLEEP_BLOCKERS,
];

const DEV_PROFILE_TOOLS: &[&str] = &[
    TOOL_LIST_AGENTS,
    TOOL_SCAN_AGENT_STORAGE,
    TOOL_AGENT_USAGE_SUMMARY,
    TOOL_AGENT_FLIGHT_SESSIONS,
    TOOL_AGENT_QUOTAS,
    TOOL_LIST_GIT_WORKTREES,
    TOOL_DEV_INFRA_SUMMARY,
    TOOL_LIST_AI_MODELS,
    TOOL_GGUF_VRAM_ADVISOR,
    TOOL_PACKAGE_DISK_OWNERSHIP,
    TOOL_NIX_GCROOTS,
    TOOL_SAMPLE_SOCKETS,
    TOOL_SAMPLE_PROCESS_BANDWIDTH,
    TOOL_FILE_LOCKS,
    TOOL_PLAN_UNIVERSAL_UPGRADE,
];

const SECURITY_PROFILE_TOOLS: &[&str] = &[
    TOOL_AUDIT_PERSISTENCE,
    TOOL_AUDIT_SECRET_HYGIENE,
    TOOL_AUDIT_PERMISSIONS,
    TOOL_MCP_SECURITY_AUDIT,
    TOOL_MCP_FIREWALL,
    TOOL_QUARANTINE_LIST,
    TOOL_LIST_AUDIT_LOGS,
    TOOL_VERIFY_AUDIT_CHAIN,
    TOOL_CAUSAL_FORENSICS,
    TOOL_NETWORK_TIMELINE_SUMMARY,
    TOOL_POLICY_VALIDATE,
    TOOL_LIST_POLICY_ENVELOPES,
    TOOL_SCAN_PUP,
    TOOL_LIST_STARTUP,
];

const RECOVERY_PROFILE_TOOLS: &[&str] = &[
    TOOL_LIST_TRASH,
    TOOL_LIST_SNAPSHOTS,
    TOOL_DIFF_DISK_SNAPSHOTS,
    TOOL_LIST_VAULT_ENTRIES,
    TOOL_SEARCH_LOST_PARTITIONS,
    TOOL_SMART_STORY,
    TOOL_BACKUP_HEALTH,
    TOOL_POOL_HEALTH,
    TOOL_FORECAST_DISK,
    TOOL_VOLUME_SPACE_BREAKDOWN,
    TOOL_SCAN_BROKEN_FILES,
    TOOL_LIST_INSTALL_TRACES,
];

const DEFAULT_DISK_TREE_MAX_DEPTH: usize = 4;
const MAX_DISK_TREE_DEPTH: i64 = 64;
const DEFAULT_EXACT_DUP_MIN_BYTES: u64 = 1024;
const MAX_EXACT_DUP_MIN_BYTES: i64 = 10_995_116_277_760;
const DEFAULT_CAUSAL_FORENSICS_HOURS: i64 = 24;
const MAX_CAUSAL_FORENSICS_HOURS: i64 = 24 * 30;
const DEFAULT_FLIGHT_SESSIONS_LIMIT: usize = 50;
const MAX_FLIGHT_SESSIONS_LIMIT: u64 = 500;
const DEFAULT_AUDIT_LOGS_LIMIT: usize = 100;

const DEFAULT_MIN_SIZE_MB: u64 = 100;
const DEFAULT_TOP_FILES: usize = 25;
const MAX_TOP_FILES: u64 = 200;
const DEFAULT_DISK_SNAPSHOT_LIMIT: usize = 25;
const MAX_DISK_SNAPSHOT_LIMIT: u64 = 200;
const BYTES_PER_MIB: u64 = 1024 * 1024;
const DEFAULT_MAX_HAMMING_DISTANCE: u32 = 6;
const MAX_HAMMING_DISTANCE: i64 = 16;
const DEFAULT_SENTINEL_EVENTS_LIMIT: usize = 10;
const DEFAULT_SECRET_AUDIT_MAX_FILES: usize = 200;
const MAX_SECRET_AUDIT_MAX_FILES: u64 = 2000;
const DEFAULT_PROCESS_BANDWIDTH_TOP: usize = 15;
const MAX_PROCESS_BANDWIDTH_TOP: u64 = 100;
const DEFAULT_INSTALL_TRACES_LIMIT: usize = 50;
const MAX_INSTALL_TRACES_LIMIT: u64 = 200;
const DEFAULT_VAULT_ENTRIES_LIMIT: usize = 100;
const MAX_VAULT_ENTRIES_LIMIT: u64 = 500;
const DEFAULT_ANALYTICS_DAYS: i64 = 30;
const MAX_ANALYTICS_DAYS: i64 = 365;
const DEFAULT_CLEANERML_SOURCE_LABEL: &str = "mcp-lint";
const MAX_CLEANERML_XML_BYTES: usize = 256 * 1024;
const DEFAULT_PACKAGE_OWNERSHIP_MAX_FILES: usize = 5_000;
const MAX_PACKAGE_OWNERSHIP_MAX_FILES: u64 = 50_000;
const DEFAULT_PAGINATION_LIMIT: usize = 200;
const MAX_PAGINATION_LIMIT: u64 = 1_000;
const MAX_FILE_LOCK_TARGET_PATHS: usize = 256;
const DEFAULT_NETWORK_TIMELINE_HOURS: i64 = 24;
const MAX_NETWORK_TIMELINE_HOURS: i64 = 24 * 30;
const DEFAULT_NETWORK_BUCKET_SECS: u32 = 3600;
const MIN_NETWORK_BUCKET_SECS: i64 = 60;
const MAX_NETWORK_BUCKET_SECS: i64 = 86_400;
const DEFAULT_QUARANTINE_LIST_LIMIT: usize = 100;
const MAX_QUARANTINE_LIST_LIMIT: u64 = 500;

fn ro_tool(
    name: &str,
    description: &str,
    input_schema: Value,
    output_schema: Value,
) -> ToolDefinition {
    ToolDefinition {
        name: name.to_string(),
        description: description.to_string(),
        input_schema,
        output_schema,
        annotations: ToolAnnotations::read_only(),
    }
}

fn empty_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false
    })
}

fn pagination_input_schema(max_limit: u64, default_limit: usize) -> Value {
    json!({
        "type": "object",
        "properties": {
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": max_limit,
                "description": format!("Maximum number of items to return, accepted range 1..={max_limit} (default: {default_limit}).")
            },
            "offset": {
                "type": "integer",
                "minimum": 0,
                "description": "Number of items to skip for pagination (default: 0)."
            }
        },
        "additionalProperties": false
    })
}

fn object_output_schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required
    })
}

fn paginated_output_schema(
    mut extra_props: Map<String, Value>,
    items_field: &str,
    extra_required: &[&str],
) -> Value {
    extra_props.insert(items_field.to_string(), json!({ "type": "array" }));
    extra_props.insert(
        "total".to_string(),
        json!({ "type": "integer", "minimum": 0 }),
    );
    extra_props.insert("has_more".to_string(), json!({ "type": "boolean" }));
    extra_props.insert(
        "offset".to_string(),
        json!({ "type": "integer", "minimum": 0 }),
    );
    extra_props.insert(
        "limit".to_string(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    let mut required: Vec<&str> = extra_required.to_vec();
    required.extend([items_field, "total", "has_more", "offset", "limit"]);
    object_output_schema(Value::Object(extra_props), &required)
}

/// Returns the cached slice of 66 strictly read-only canonical MCP tool descriptors.
pub(crate) fn cached_tools() -> &'static [ToolDefinition] {
    static TOOLS_CACHE: OnceLock<Vec<ToolDefinition>> = OnceLock::new();
    TOOLS_CACHE.get_or_init(build_tools)
}

/// Returns the cached slice of strictly read-only MCP tool descriptors for `profile`.
pub(crate) fn cached_tools_for_profile(profile: McpProfile) -> &'static [ToolDefinition] {
    static CORE_CACHE: OnceLock<Vec<ToolDefinition>> = OnceLock::new();
    static DEV_CACHE: OnceLock<Vec<ToolDefinition>> = OnceLock::new();
    static SECURITY_CACHE: OnceLock<Vec<ToolDefinition>> = OnceLock::new();
    static RECOVERY_CACHE: OnceLock<Vec<ToolDefinition>> = OnceLock::new();

    match profile {
        McpProfile::Full => cached_tools(),
        McpProfile::Core => CORE_CACHE.get_or_init(|| {
            cached_tools()
                .iter()
                .filter(|t| McpProfile::Core.allows_tool(&t.name))
                .cloned()
                .collect()
        }),
        McpProfile::Dev => DEV_CACHE.get_or_init(|| {
            cached_tools()
                .iter()
                .filter(|t| McpProfile::Dev.allows_tool(&t.name))
                .cloned()
                .collect()
        }),
        McpProfile::Security => SECURITY_CACHE.get_or_init(|| {
            cached_tools()
                .iter()
                .filter(|t| McpProfile::Security.allows_tool(&t.name))
                .cloned()
                .collect()
        }),
        McpProfile::Recovery => RECOVERY_CACHE.get_or_init(|| {
            cached_tools()
                .iter()
                .filter(|t| McpProfile::Recovery.allows_tool(&t.name))
                .cloned()
                .collect()
        }),
    }
}

/// Returns all 66 strictly read-only canonical MCP tool descriptors for `tools/list`.
pub fn list_tools() -> Vec<ToolDefinition> {
    cached_tools().to_vec()
}

/// Returns the strictly read-only MCP tool descriptors exposed by `profile`.
pub fn list_tools_for_profile(profile: McpProfile) -> Vec<ToolDefinition> {
    cached_tools_for_profile(profile).to_vec()
}

fn build_tools() -> Vec<ToolDefinition> {
    vec![
        ro_tool(
            TOOL_SYSTEM_HEALTH,
            "Inspect detected platform profile, live CPU/RAM/swap/disk/network/temperature telemetry, threshold-based health alerts, hidden disk-space insights, hardware health, predictive S.M.A.R.T. reports/trends, process network telemetry, uninstall sentinel status/events, and OS login auto-start status (read-only).",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "platform": { "type": "object" },
                    "resources": { "type": "object" },
                    "alerts": { "type": "array", "items": { "type": "string" } },
                    "health_score": { "type": "object" },
                    "hidden_space_insights": { "type": "array" },
                    "hardware_health": { "type": ["object", "null"] },
                    "predictive_smart": { "type": ["object", "null"] },
                    "process_network": { "type": "array" },
                    "sentinel_status": { "type": ["object", "null"] },
                    "recent_sentinel_events": { "type": "array" },
                    "auto_start": { "type": ["object", "null"] }
                }),
                &["platform", "resources", "alerts", "health_score"],
            ),
        ),
        ro_tool(
            TOOL_SCAN_JUNK,
            "Run a read-only scan for reclaimable system, browser, application, developer, and AI-agent caches without deleting any files.",
            json!({
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "enum": ["quick", "dev", "deep", "privacy"],
                        "description": "Scan profile scope: 'quick' (system/browser/app/privacy), 'dev' (toolchains/AI/stale projects), 'deep' (all categories), or 'privacy' (privacy cleaners only). Defaults to 'quick'."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of items to return, accepted range 1..=1000 (default: 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of items to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "profile": { "type": "string" },
                    "total_bytes": { "type": "integer", "minimum": 0 },
                    "selected_bytes": { "type": "integer", "minimum": 0 },
                    "duration_ms": { "type": "integer", "minimum": 0 },
                    "item_count": { "type": "integer", "minimum": 0 },
                    "total_count": { "type": "integer", "minimum": 0 },
                    "truncated": { "type": "boolean" }
                }))
                .unwrap_or_default(),
                "items",
                &["profile", "total_bytes", "selected_bytes", "item_count"],
            ),
        ),
        ro_tool(
            TOOL_LIST_AGENTS,
            "List detected coding-agent harness process trees and their health classifications (Active, TrueZombie, OrphanedHelper, Runaway) without killing processes.",
            json!({
                "type": "object",
                "properties": {
                    "anomalies_only": {
                        "type": "boolean",
                        "description": "When true, filter output to non-Active anomalies (TrueZombie, OrphanedHelper, Runaway). Defaults to false."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "captured_at": {},
                    "anomalies_only": { "type": "boolean" },
                    "total_agents": { "type": "integer", "minimum": 0 },
                    "active_count": { "type": "integer", "minimum": 0 },
                    "zombie_count": { "type": "integer", "minimum": 0 },
                    "orphan_count": { "type": "integer", "minimum": 0 },
                    "runaway_count": { "type": "integer", "minimum": 0 },
                    "roots": { "type": "array" }
                }),
                &["anomalies_only", "total_agents", "roots"],
            ),
        ),
        ro_tool(
            TOOL_JUNK_REPORT,
            "Generate a read-only Junk Radar report showing top disk-writing processes and hot-directory growth over a lookback window.",
            json!({
                "type": "object",
                "properties": {
                    "since": {
                        "type": "string",
                        "enum": ["24h", "7d", "30d"],
                        "description": "Lookback window for telemetry aggregation ('24h', '7d', or '30d'). Defaults to '7d'."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "since": { "type": "string" },
                    "since_hours": { "type": "integer" },
                    "top_writers": { "type": "array" },
                    "hot_directories": { "type": "array" }
                }),
                &["since", "since_hours", "top_writers", "hot_directories"],
            ),
        ),
        ro_tool(
            TOOL_FIND_LARGE_FILES,
            "Find large and optionally old files under a target directory (read-only).",
            json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory to scan (defaults to user home directory)"
                    },
                    "min_size_mb": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Minimum file size in MiB (default: 100)"
                    },
                    "min_age_days": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional minimum file age in days"
                    },
                    "top": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                        "description": "Maximum number of files to return (default: 25)"
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "root": { "type": "string" },
                    "min_size_bytes": { "type": "integer", "minimum": 0 },
                    "min_age_days": { "type": ["integer", "null"] },
                    "returned_count": { "type": "integer", "minimum": 0 },
                    "files": { "type": "array" }
                }),
                &["root", "min_size_bytes", "returned_count", "files"],
            ),
        ),
        ro_tool(
            TOOL_SCAN_OPTIMIZATIONS,
            "Inspect the host for system/storage optimization recommendations with root cause, evidence, impact, and expected outcome (read-only; never applies changes).",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "recommendations": { "type": "array" },
                    "total_findings": { "type": "integer", "minimum": 0 },
                    "total_estimated_reclaim_bytes": { "type": "integer", "minimum": 0 },
                    "total_estimated_ram_savings_bytes": { "type": "integer", "minimum": 0 },
                    "summary_counts": { "type": "object" }
                }),
                &["recommendations", "total_findings"],
            ),
        ),
        ro_tool(
            TOOL_SMART_CARE,
            "Run a unified read-only Smart Care assessment combining Safe reclaimable items, optimization findings, coding-agent anomalies, and SystemHealthScore (read-only; never modifies files).",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "safe_items": { "type": "array" },
                    "safe_bytes": { "type": "integer", "minimum": 0 },
                    "optimizations": { "type": "object" },
                    "health_score": { "type": "object" }
                }),
                &["safe_items", "safe_bytes", "optimizations", "health_score"],
            ),
        ),
        ro_tool(
            TOOL_SCAN_MEDIA_DUPLICATES,
            "Strictly read-only perceptual image/audio/video duplicate scanner (dHash + audio metadata tags + optional ffmpeg CLI frame hashes); returns ranked duplicate groups with highest-quality copy marked is_recommended_keep. Never modifies or deletes files.",
            json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory to scan (defaults to user home directory)"
                    },
                    "max_hamming_distance": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 16,
                        "description": "Maximum perceptual dHash Hamming distance for image matching, accepted range 0..=16 (default: 6)"
                    },
                    "include_video": {
                        "type": "boolean",
                        "description": "When true, also compute video frame hashes if ffmpeg is installed (default: false)"
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of duplicate groups to return, accepted range 1..=1000 (default: 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of duplicate groups to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "scanned_images": { "type": "integer", "minimum": 0 },
                    "scanned_audio": { "type": "integer", "minimum": 0 },
                    "scanned_video": { "type": "integer", "minimum": 0 },
                    "cache_hits": { "type": "integer", "minimum": 0 },
                    "video_skipped_no_ffmpeg": { "type": "boolean" },
                    "total_wasted_bytes": { "type": "integer", "minimum": 0 }
                }))
                .unwrap_or_default(),
                "groups",
                &["scanned_images", "total_wasted_bytes"],
            ),
        ),
        ro_tool(
            TOOL_SCAN_BROKEN_FILES,
            "Strictly read-only detector for structurally corrupted PNG/JPEG/ZIP/PDF files and magic-byte vs file-extension mismatches. Never modifies or deletes files.",
            json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory to scan (defaults to user home directory)"
                    },
                    "check_bad_extensions": {
                        "type": "boolean",
                        "description": "When true, also report files whose extension disagrees with their magic-byte signature (default: true)"
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of entries per result list to return, accepted range 1..=1000 (default: 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of entries to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "scanned_files": { "type": "integer", "minimum": 0 },
                    "bad_extensions": { "type": "array" },
                    "broken_total": { "type": "integer", "minimum": 0 },
                    "bad_extensions_total": { "type": "integer", "minimum": 0 }
                }))
                .unwrap_or_default(),
                "broken_files",
                &[
                    "scanned_files",
                    "bad_extensions",
                    "broken_total",
                    "bad_extensions_total",
                ],
            ),
        ),
        ro_tool(
            TOOL_LIST_TRASH,
            "Strictly read-only listing of OS Trash / Recycle Bin entries and Broomie audit-log undoable sessions (never restores or modifies files; guide users to `broomie recover undo` or GUI).",
            pagination_input_schema(MAX_PAGINATION_LIMIT, DEFAULT_PAGINATION_LIMIT),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "sessions": { "type": "array" },
                    "total_count": { "type": "integer", "minimum": 0 },
                    "truncated": { "type": "boolean" }
                }))
                .unwrap_or_default(),
                "items",
                &["sessions"],
            ),
        ),
        ro_tool(
            TOOL_LIST_SNAPSHOTS,
            "Strictly read-only listing of available point-in-time CoW/shadow snapshots (Btrfs/ZFS/APFS/VSS). Never mounts, browses raw devices, or restores files.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "snapshots": { "type": "array" }
                }),
                &["snapshots"],
            ),
        ),
        ro_tool(
            TOOL_CLOUD_STORAGE_SUMMARY,
            "Strictly read-only audit of synced cloud storage providers (iCloud, Dropbox, OneDrive, Google Drive) reporting hydrated local bytes, hydrated file counts, dataless placeholder counts, and sync cache sizes. Never dehydrates or modifies files.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "providers": { "type": "array" }
                }),
                &["providers"],
            ),
        ),
        ro_tool(
            TOOL_DIFF_DISK_SNAPSHOTS,
            "Strictly read-only disk-tree snapshot listing and temporal diffing. When 'before_id' is omitted, lists saved disk snapshots; when 'before_id' is provided, diffs it against 'after_id' (or the live filesystem under 'root') and returns top grown, shrunk, added, and removed paths. Never saves, deletes, or exports snapshots.",
            json!({
                "type": "object",
                "properties": {
                    "before_id": {
                        "type": "string",
                        "description": "Baseline disk snapshot ID to compare from. When omitted, lists saved disk snapshots instead."
                    },
                    "after_id": {
                        "type": "string",
                        "description": "Optional target disk snapshot ID to compare against (requires 'before_id'). Defaults to scanning the live directory."
                    },
                    "root": {
                        "type": "string",
                        "description": "Optional directory root filter when listing snapshots, or live scan root when diffing without 'after_id'."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                        "description": "Maximum number of saved snapshots to return when listing (default: 25)."
                    },
                    "max_entries": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                        "description": "Maximum number of entries per diff category (top_grew, top_shrunk, added_paths, removed_paths) when diffing (default: 25)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "mode": { "type": "string", "enum": ["list", "diff"] },
                    "snapshots": { "type": "array" },
                    "before_id": { "type": "string" },
                    "after_id": { "type": ["string", "null"] },
                    "net_delta_bytes": { "type": "integer" }
                }),
                &["mode"],
            ),
        ),
        ro_tool(
            TOOL_LIST_BROWSER_EXTENSIONS,
            "Strictly read-only inventory of installed browser extensions across Chrome, Edge, Brave, Firefox, Zen, and Safari with permission risk flags, optionally including a paginated browser domain storage summary (cookies, history, localStorage, IndexedDB, Service Workers). Never uninstalls extensions or clears browser data.",
            json!({
                "type": "object",
                "properties": {
                    "include_domains": {
                        "type": "boolean",
                        "description": "When true, also inspect read-only browser domain storage footprints and allowlist status. Defaults to false."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of extensions (and domains when include_domains=true) to return, accepted range 1..=1000 (default: 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of extensions (and domains when include_domains=true) to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "extension_count": { "type": "integer", "minimum": 0 },
                    "total_count": { "type": "integer", "minimum": 0 },
                    "truncated": { "type": "boolean" },
                    "flagged_extension_count": { "type": "integer", "minimum": 0 },
                    "include_domains": { "type": "boolean" },
                    "domain_storage": { "type": ["object", "null"] }
                }))
                .unwrap_or_default(),
                "extensions",
                &[
                    "extension_count",
                    "flagged_extension_count",
                    "include_domains",
                ],
            ),
        ),
        ro_tool(
            TOOL_LIST_AI_MODELS,
            "Strictly read-only inventory of local AI/LLM model weights (Ollama, HuggingFace, LM Studio, llama.cpp, vLLM), unreferenced orphan blobs, and cross-runtime duplicate clusters. Never deletes or deduplicates files.",
            pagination_input_schema(MAX_PAGINATION_LIMIT, DEFAULT_PAGINATION_LIMIT),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "total_count": { "type": "integer", "minimum": 0 },
                    "truncated": { "type": "boolean" },
                    "total_bytes": { "type": "integer", "minimum": 0 }
                }))
                .unwrap_or_default(),
                "models",
                &["total_bytes"],
            ),
        ),
        ro_tool(
            TOOL_SCAN_AGENT_STORAGE,
            "Strictly read-only scan of coding-agent storage footprints (Cursor state.vscdb, Claude Code transcripts, Cline/Roo checkpoints) and cleanup advisories. Never deletes or vacuums files.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "entries": { "type": "array" },
                    "total_bytes": { "type": "integer", "minimum": 0 }
                }),
                &["entries", "total_bytes"],
            ),
        ),
        ro_tool(
            TOOL_LIST_GIT_WORKTREES,
            "Strictly read-only scan for orphaned Git worktrees and bloated .git/objects directories under target root directories (defaults to user home directory). Never prunes or mutates repositories.",
            json!({
                "type": "object",
                "properties": {
                    "roots": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": MAX_ROOT_LIST_ITEMS,
                        "description": "Optional root directories to scan for Git repositories and orphaned worktrees (defaults to user home directory; at most 64 roots)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of repos and worktrees per list to return, accepted range 1..=1000 (default: 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of repos and worktrees to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "repos": { "type": "array" },
                    "total_orphaned_worktree_bytes": { "type": "integer", "minimum": 0 },
                    "total_bloated_git_bytes": { "type": "integer", "minimum": 0 },
                    "repos_total": { "type": "integer", "minimum": 0 },
                    "worktrees_total": { "type": "integer", "minimum": 0 }
                }))
                .unwrap_or_default(),
                "worktrees",
                &[
                    "repos",
                    "total_orphaned_worktree_bytes",
                    "total_bloated_git_bytes",
                ],
            ),
        ),
        ro_tool(
            TOOL_DEV_INFRA_SUMMARY,
            "Strictly read-only summary of developer infrastructure disk usage across Xcode/simulators, Android/Gradle caches, language toolchain stores, containers, and VM disk images. Never deletes artifacts or compacts disks.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "total_bytes": { "type": "integer", "minimum": 0 }
                }),
                &["total_bytes"],
            ),
        ),
        ro_tool(
            TOOL_AUDIT_PERSISTENCE,
            "Strictly read-only, 100% local OS persistence and binary trust audit (systemd, launchd, XDG autostart, cron, services, scheduled tasks) using local code-signature and package-owner verification. Never calls VirusTotal or modifies persistence entries.",
            json!({
                "type": "object",
                "properties": {
                    "hide_verified_os": {
                        "type": "boolean",
                        "description": "When true, omit entries verified as owned by OS packages or platform signatures from the returned entry list (summary counts still reflect all items). Defaults to true."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of persistence entries to return, accepted range 1..=1000 (default: 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of persistence entries to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "total_count": { "type": "integer", "minimum": 0 },
                    "verified_os_count": { "type": "integer", "minimum": 0 },
                    "verified_third_party_count": { "type": "integer", "minimum": 0 },
                    "unsigned_count": { "type": "integer", "minimum": 0 },
                    "invalid_sig_count": { "type": "integer", "minimum": 0 },
                    "missing_binary_count": { "type": "integer", "minimum": 0 }
                }))
                .unwrap_or_default(),
                "entries",
                &["total_count"],
            ),
        ),
        ro_tool(
            TOOL_AUDIT_SECRET_HYGIENE,
            "Strictly read-only, redacted audit for exposed API tokens/secrets in shell history and stale .env backups plus weak private SSH key permissions. Never emits raw secret values and never modifies files or permissions.",
            json!({
                "type": "object",
                "properties": {
                    "max_files": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 2000,
                        "description": "Maximum number of candidate files to inspect (default: 200)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of findings to return, accepted range 1..=1000 (default: 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of findings to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "scanned_files": { "type": "integer", "minimum": 0 },
                    "high_count": { "type": "integer", "minimum": 0 },
                    "medium_count": { "type": "integer", "minimum": 0 },
                    "low_count": { "type": "integer", "minimum": 0 }
                }))
                .unwrap_or_default(),
                "findings",
                &["scanned_files", "high_count", "medium_count", "low_count"],
            ),
        ),
        ro_tool(
            TOOL_AUDIT_PERMISSIONS,
            "Strictly read-only audit of OS application privacy permissions (macOS TCC, Windows ConsentStore, Linux Flatpak overrides). Never modifies or revokes permissions.",
            pagination_input_schema(MAX_PAGINATION_LIMIT, DEFAULT_PAGINATION_LIMIT),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "source_notes": { "type": "array", "items": { "type": "string" } }
                }))
                .unwrap_or_default(),
                "entries",
                &["source_notes"],
            ),
        ),
        ro_tool(
            TOOL_PLAN_CLEANUP,
            "Strictly read-only dry cleanup planner that builds a deterministic, SHA-256-verified CleanupPlan without modifying disk or executing deletions. Only non-destructive 'trash' and 'dry_run' deletion_mode values are permitted; use the returned apply_command_hint with `broomie clean --apply-plan` to execute.",
            json!({
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "enum": ["quick", "deep", "dev", "privacy"],
                        "description": "Scan profile scope: 'quick' (system/browser/app/privacy), 'dev' (toolchains/AI/stale projects), 'deep' (all categories), or 'privacy' (privacy cleaners only). Defaults to 'quick'."
                    },
                    "deletion_mode": {
                        "type": "string",
                        "enum": ["trash", "dry_run"],
                        "description": "Planned deletion mode ('trash' or 'dry_run'). Defaults to 'trash'. Destructive modes ('shred', 'permanent') are strictly rejected."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "plan_sha256": { "type": "string" },
                    "deletion_mode": { "type": "string" },
                    "items": { "type": "array" },
                    "total_bytes": { "type": "integer", "minimum": 0 },
                    "apply_command_hint": { "type": "string" }
                }),
                &[
                    "plan_sha256",
                    "deletion_mode",
                    "items",
                    "apply_command_hint",
                ],
            ),
        ),
        ro_tool(
            TOOL_VOLUME_SPACE_BREAKDOWN,
            "Strictly read-only volume space breakdown reconciling total, used, available, purgeable, APFS local snapshots, sibling container volumes, hidden-space reconciliation, Btrfs qgroups, and unreadable/hidden space for a target path (defaults to user home directory). Never modifies disk.",
            json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Target directory or volume path to inspect (defaults to user home directory)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "total_bytes": { "type": "integer", "minimum": 0 },
                    "used_bytes": { "type": "integer", "minimum": 0 },
                    "available_bytes": { "type": "integer", "minimum": 0 },
                    "qgroups": { "type": "array" }
                }),
                &["total_bytes", "used_bytes", "available_bytes", "qgroups"],
            ),
        ),
        ro_tool(
            TOOL_PLAN_UNIVERSAL_UPGRADE,
            "Strictly read-only universal package upgrade planner that previews available updates across detected package managers while respecting package pins and release-age cooldowns. Never installs or upgrades packages.",
            json!({
                "type": "object",
                "properties": {
                    "managers": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": MAX_PACKAGE_LIST_ITEMS,
                        "description": "Optional allow-list of package managers to include (e.g. ['brew', 'cargo', 'pacman']; at most 128 entries)."
                    },
                    "pinned_packages": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": MAX_PACKAGE_LIST_ITEMS,
                        "description": "Optional package names or manager-scoped specs (e.g. 'ripgrep' or 'brew:ripgrep') to mark as pinned (at most 128 entries)."
                    },
                    "min_release_age_days": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional supply-chain cooldown in whole days required before a release becomes eligible."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "candidates": { "type": "array" }
                }),
                &["candidates"],
            ),
        ),
        ro_tool(
            TOOL_EXPORT_MACHINE_BUNDLE,
            "Strictly read-only machine package inventory returning a declarative MachineBundle JSON payload directly in the MCP response without writing any files to disk.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "schema_version": { "type": "integer" },
                    "managers": { "type": "array" }
                }),
                &["schema_version", "managers"],
            ),
        ),
        ro_tool(
            TOOL_SEARCH_LOST_PARTITIONS,
            "Strictly read-only lost-partition discovery across a disk image or block source (GPT, backup GPT, MBR, and filesystem boot-sector signature scan). Validates that source_path exists and never writes to partition tables or media.",
            json!({
                "type": "object",
                "properties": {
                    "source_path": {
                        "type": "string",
                        "description": "Existing disk image file or raw device path to inspect read-only."
                    }
                },
                "required": ["source_path"],
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "source_path": { "type": "string" },
                    "candidates": { "type": "array" }
                }),
                &["source_path", "candidates"],
            ),
        ),
        ro_tool(
            TOOL_SAMPLE_PROCESS_BANDWIDTH,
            "Strictly read-only, zero-driver per-process and per-remote-host network bandwidth telemetry snapshot using kernel socket counters without loading packet-capture drivers.",
            json!({
                "type": "object",
                "properties": {
                    "top": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "description": "Maximum number of processes to return, accepted range 1..=100 (default: 15)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "processes": { "type": "array" }
                }),
                &["processes"],
            ),
        ),
        ro_tool(
            TOOL_SAMPLE_DEEP_SENSORS,
            "Strictly read-only deep hardware sensor snapshot covering Apple Silicon rootless sensors, Linux PSI stall metrics, and GPU/VRAM per-device and per-process telemetry.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "captured_at": {}
                }),
                &["captured_at"],
            ),
        ),
        ro_tool(
            TOOL_PROFILE_BOOT_TIME,
            "Strictly read-only OS boot-time profiler returning firmware, loader, kernel, userspace phase spans, slowest services, and critical-path chains without modifying boot configuration.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "phases": { "type": "array" },
                    "slowest_services": { "type": "array" }
                }),
                &["phases", "slowest_services"],
            ),
        ),
        ro_tool(
            TOOL_LIST_INSTALL_TRACES,
            "Strictly read-only listing of saved install-trace records (before/after filesystem install diffs). Never captures, diffs, saves, or deletes traces.",
            json!({
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                        "description": "Maximum number of install trace records to return, accepted range 1..=200 (default: 50)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "limit": { "type": "integer", "minimum": 1 },
                    "count": { "type": "integer", "minimum": 0 },
                    "traces": { "type": "array" }
                }),
                &["limit", "count", "traces"],
            ),
        ),
        ro_tool(
            TOOL_LIST_VAULT_ENTRIES,
            "Strictly read-only listing of Copy-on-Write recovery vault entries and expiry metadata. Never protects, restores, or prunes files.",
            json!({
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 500,
                        "description": "Maximum number of recovery vault entries to return, accepted range 1..=500 (default: 100)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "limit": { "type": "integer", "minimum": 1 },
                    "count": { "type": "integer", "minimum": 0 },
                    "entries": { "type": "array" }
                }),
                &["limit", "count", "entries"],
            ),
        ),
        ro_tool(
            TOOL_SPACE_RECLAIMED_ANALYTICS,
            "Strictly read-only aggregation of space reclaimed from cleanup audit logs over a trailing day window (daily buckets and per-cleaner totals). Never modifies audit logs.",
            json!({
                "type": "object",
                "properties": {
                    "days": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 365,
                        "description": "Trailing lookback window in days, accepted range 1..=365 (default: 30)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "total_reclaimed_bytes": { "type": "integer", "minimum": 0 },
                    "daily_buckets": { "type": "array" },
                    "by_cleaner": { "type": "array" }
                }),
                &["total_reclaimed_bytes"],
            ),
        ),
        ro_tool(
            TOOL_SMART_CARE_CONTEXT,
            "Strictly read-only evaluation of Smart Care scheduling context guards (battery power, quiet hours, active coding agents) and low-disk-space alerts. Never modifies schedules or runs cleanups.",
            json!({
                "type": "object",
                "properties": {
                    "policy_override": {
                        "type": "object",
                        "description": "Optional SmartCareSchedulePolicy override object (uses configured defaults when omitted).",
                        "properties": {
                            "enabled": { "type": "boolean" },
                            "interval_hours": { "type": "integer", "minimum": 1 },
                            "defer_on_battery": { "type": "boolean" },
                            "quiet_hours_start": { "type": ["integer", "null"], "minimum": 0, "maximum": 23 },
                            "quiet_hours_end": { "type": ["integer", "null"], "minimum": 0, "maximum": 23 },
                            "defer_when_agents_active": { "type": "boolean" },
                            "low_disk_alert_free_percent": { "type": "integer", "minimum": 0, "maximum": 100 }
                        },
                        "additionalProperties": false
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "should_run_now": { "type": "boolean" },
                    "defer_reasons": { "type": "array" }
                }),
                &["should_run_now", "defer_reasons"],
            ),
        ),
        ro_tool(
            TOOL_LINT_CLEANERML,
            "Strictly read-only static CleanerML XML parser and safety linter preview returning parsed rules, lint warnings, and rejected entries without writing or installing any files on disk.",
            json!({
                "type": "object",
                "properties": {
                    "xml": {
                        "type": "string",
                        "maxLength": 262144,
                        "description": "CleanerML XML document to statically parse and safety-lint (max 256 KiB)."
                    },
                    "source_label": {
                        "type": "string",
                        "description": "Optional source label included in the lint report (default: 'mcp-lint')."
                    }
                },
                "required": ["xml"],
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "source_label": { "type": "string" },
                    "accepted_rules": { "type": "array" },
                    "warnings": { "type": "array" }
                }),
                &["source_label", "warnings"],
            ),
        ),
        ro_tool(
            TOOL_PACKAGE_DISK_OWNERSHIP,
            "Strictly read-only package-aware disk ownership inspection mapping files under a directory to owning OS packages (pacman, dpkg, rpm) versus unpackaged files. Never modifies files or packages.",
            json!({
                "type": "object",
                "properties": {
                    "root": {
                        "type": "string",
                        "description": "Target directory path to inspect (defaults to user home directory)."
                    },
                    "max_files": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50000,
                        "description": "Maximum number of regular files to inspect, accepted range 1..=50000 (default: 5000)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "root": { "type": "string" },
                    "packaged_bytes": { "type": "integer", "minimum": 0 },
                    "unpackaged_bytes": { "type": "integer", "minimum": 0 }
                }),
                &["root", "packaged_bytes", "unpackaged_bytes"],
            ),
        ),
        ro_tool(
            TOOL_AGENT_USAGE_SUMMARY,
            "Strictly read-only summary of local AI coding-agent token, prompt-cache hit ratio, 5-hour rolling burn-rate, and estimated USD cost telemetry without persisting SQLite byte offsets or mutating logs.",
            json!({
                "type": "object",
                "properties": {
                    "harness": {
                        "type": "string",
                        "description": "Optional coding-agent harness identifier filter (e.g., 'claude', 'codex', 'opencode', 'cline', 'cursor', 'gemini', 'copilot')."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "totals": { "type": "object" },
                    "by_harness": { "type": "array" },
                    "statusline_compact": { "type": "string" }
                }),
                &["totals", "by_harness", "statusline_compact"],
            ),
        ),
        ro_tool(
            TOOL_MCP_SECURITY_AUDIT,
            "Strictly read-only offline audit of MCP server configurations, BLAKE3 entrypoint/schema pinning drift, tool/skill prompt-injection & Unicode steganography, and toxic data-flow chains. Never executes live schema probes or modifies configs.",
            json!({
                "type": "object",
                "properties": {
                    "project_roots": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": MAX_ROOT_LIST_ITEMS,
                        "description": "Optional project root directories to inspect for local .mcp.json and agent instruction/skill files (at most 64 roots)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "servers": { "type": "array" },
                    "findings": { "type": "array" }
                }),
                &["servers", "findings"],
            ),
        ),
        ro_tool(
            TOOL_PROPOSE_CLEANUP_PLAN,
            "Strictly read-only cleanup proposal handoff returning a SignedCleanupProposal JSON and an informational `broomie://plan/<hash>` URI (uri_resolvable: false, persisted: false, handoff_mode: \"file\") without writing to disk, creating proposal.key, persisting to telemetry.db, or executing deletions. Only non-destructive 'trash' and 'dry_run' deletion_mode values are permitted; save the returned JSON to a file and have a human verify it with `broomie plan verify <proposal.json>` and apply it with `broomie plan apply <proposal.json>`.",
            json!({
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "enum": ["quick", "dev", "deep", "privacy"],
                        "description": "Scan profile scope: 'quick' (system/browser/app/privacy), 'dev' (toolchains/AI/stale projects), 'deep' (all categories), or 'privacy' (privacy cleaners only). Defaults to 'quick'."
                    },
                    "deletion_mode": {
                        "type": "string",
                        "enum": ["trash", "dry_run"],
                        "description": "Proposed deletion mode ('trash' or 'dry_run'). Defaults to 'trash'. Destructive modes ('shred', 'permanent') are strictly rejected."
                    },
                    "summary": {
                        "type": "string",
                        "description": "Optional human-readable rationale included in the proposal payload."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "proposal_hash": { "type": "string" },
                    "uri": { "type": "string" },
                    "persisted": { "type": "boolean" },
                    "uri_resolvable": { "type": "boolean" },
                    "handoff_mode": { "type": "string" },
                    "apply_command_hint": { "type": "string" },
                    "verify_command_hint": { "type": "string" },
                    "handoff_note": { "type": "string" },
                    "plan": { "type": "object" }
                }),
                &[
                    "proposal_hash",
                    "uri",
                    "persisted",
                    "uri_resolvable",
                    "handoff_mode",
                    "apply_command_hint",
                    "verify_command_hint",
                    "plan",
                ],
            ),
        ),
        ro_tool(
            TOOL_FILE_LOCKS,
            "Strictly read-only user-space file lock and open-handle inspection (File Locksmith) identifying processes holding open descriptors, memory mappings, or locks on target paths. Never terminates processes, never modifies files, and never connects to broomie-helper.",
            json!({
                "type": "object",
                "properties": {
                    "target_paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": 256,
                        "description": "One or more file or directory paths to inspect for open handles and locks (1..=256 paths)."
                    }
                },
                "required": ["target_paths"],
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "used_helper": { "type": "boolean" },
                    "locks": { "type": "array" }
                }),
                &["used_helper", "locks"],
            ),
        ),
        ro_tool(
            TOOL_NETWORK_TIMELINE_SUMMARY,
            "Strictly read-only Network Time Machine rollup summary and network anomaly report (time buckets, top apps, top ASNs, top countries, and active anomaly alerts). Never exports PCAPs or modifies firewall/network state.",
            json!({
                "type": "object",
                "properties": {
                    "since_hours": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 720,
                        "description": "Trailing lookback window in hours, accepted range 1..=720 (default: 24)."
                    },
                    "bucket_secs": {
                        "type": "integer",
                        "minimum": 60,
                        "maximum": 86400,
                        "description": "Time-bucket width in seconds, accepted range 60..=86400 (default: 3600)."
                    },
                    "process_filter": {
                        "type": "string",
                        "description": "Optional process or application group substring filter."
                    },
                    "country_filter": {
                        "type": "string",
                        "description": "Optional ISO-3166-1 alpha-2 country code filter (e.g., 'US', 'DE')."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "buckets": { "type": "array" },
                    "anomaly_count": { "type": "integer", "minimum": 0 },
                    "anomalies": { "type": "array" }
                }),
                &["buckets", "anomaly_count", "anomalies"],
            ),
        ),
        ro_tool(
            TOOL_QUARANTINE_LIST,
            "Strictly read-only listing of encrypted quarantine vault metadata records (original path, BLAKE3 digest, rule ID, severity, status, timestamps). Never decrypts, restores, quarantines, or purges vault blobs.",
            json!({
                "type": "object",
                "properties": {
                    "status_filter": {
                        "type": "string",
                        "enum": ["quarantined", "restored", "purged"],
                        "description": "Optional lifecycle status filter ('quarantined', 'restored', or 'purged')."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 500,
                        "description": "Maximum number of quarantine metadata records to return, accepted range 1..=500 (default: 100)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "limit": { "type": "integer", "minimum": 1 },
                    "count": { "type": "integer", "minimum": 0 },
                    "entries": { "type": "array" }
                }),
                &["limit", "count", "entries"],
            ),
        ),
        ro_tool(
            TOOL_SCAN_DISK_TREE,
            "Strictly read-only hierarchical disk space usage tree scan (Space Lens) under a path-jailed directory, emitting optional notifications/progress updates when _meta.progressToken is supplied.",
            json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory to scan (defaults to user home directory)."
                    },
                    "max_depth": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 64,
                        "description": "Maximum directory tree depth to expand, accepted range 1..=64 (default: 4)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "root": { "type": "string" },
                    "max_depth": { "type": "integer", "minimum": 1 },
                    "tree": { "type": "object" },
                    "extras": { "type": ["object", "null"] }
                }),
                &["root", "max_depth", "tree"],
            ),
        ),
        ro_tool(
            TOOL_FIND_EXACT_DUPLICATES,
            "Strictly read-only BLAKE3 exact duplicate file scanner (and optional empty-directory/broken-symlink hygiene report). Never deletes or hardlinks files.",
            json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory to scan (defaults to user home directory)."
                    },
                    "min_size_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_EXACT_DUP_MIN_BYTES,
                        "description": "Minimum file size in bytes to consider (default: 1024)."
                    },
                    "include_empty_broken": {
                        "type": "boolean",
                        "description": "When true, also list empty directories and broken symlinks (default: false)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of duplicate groups to return, accepted range 1..=1000 (default: 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of duplicate groups to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "scanned_files": { "type": "integer", "minimum": 0 },
                    "total_wasted_bytes": { "type": "integer", "minimum": 0 },
                    "hygiene": { "type": "object" }
                }))
                .unwrap_or_default(),
                "groups",
                &["scanned_files", "total_wasted_bytes", "hygiene"],
            ),
        ),
        ro_tool(
            TOOL_LIST_APPS,
            "Strictly read-only inventory of installed desktop/system applications and bundles with estimated footprints. Never uninstalls applications or removes remnants.",
            pagination_input_schema(MAX_PAGINATION_LIMIT, DEFAULT_PAGINATION_LIMIT),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "app_count": { "type": "integer", "minimum": 0 }
                }))
                .unwrap_or_default(),
                "apps",
                &["app_count"],
            ),
        ),
        ro_tool(
            TOOL_CAUSAL_FORENSICS,
            "Strictly read-only causal forensics graph correlating processes, directories, remote hosts, agent flight sessions, and disk/bandwidth spikes over a trailing lookback window.",
            json!({
                "type": "object",
                "properties": {
                    "since_hours": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 720,
                        "description": "Trailing lookback window in hours, accepted range 1..=720 (default: 24)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "window_hours": { "type": "integer" },
                    "nodes": { "type": "array" },
                    "edges": { "type": "array" },
                    "spikes": { "type": "array" },
                    "total_attributed_growth_bytes": { "type": "integer", "minimum": 0 }
                }),
                &["window_hours", "nodes", "edges", "spikes"],
            ),
        ),
        ro_tool(
            TOOL_AGENT_FLIGHT_SESSIONS,
            "Strictly read-only listing of Agent Flight Recorder CoW checkpoint sessions and blast-radius summaries. Never captures checkpoints, rewinds workspaces, or terminates agents.",
            json!({
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 500,
                        "description": "Maximum number of flight sessions to return, accepted range 1..=500 (default: 50)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of flight sessions to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "count": { "type": "integer", "minimum": 0 }
                }))
                .unwrap_or_default(),
                "sessions",
                &["count"],
            ),
        ),
        ro_tool(
            TOOL_MCP_FIREWALL,
            "Strictly read-only evaluation of running MCP server subtrees against declared capability profiles and behavioral alerts. Never terminates servers or connects to helper sockets.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "inspected_mcp_count": { "type": "integer", "minimum": 0 },
                    "telemetry_mode": { "type": "string" },
                    "alerts": { "type": "array" }
                }),
                &["inspected_mcp_count", "telemetry_mode", "alerts"],
            ),
        ),
        ro_tool(
            TOOL_HELPER_STATUS,
            "Strictly read-only helper isolation & configuration status report. broomie-mcp never connects to broomie-helper sockets or installs services.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "opt_in_enabled": { "type": "boolean" },
                    "mcp_isolated": { "type": "boolean" },
                    "connected": { "type": "boolean" },
                    "service_name": { "type": "string" },
                    "read_only_backend": { "type": "boolean" },
                    "note": { "type": "string" }
                }),
                &[
                    "opt_in_enabled",
                    "mcp_isolated",
                    "connected",
                    "service_name",
                    "read_only_backend",
                    "note",
                ],
            ),
        ),
        ro_tool(
            TOOL_SMART_STORY,
            "Strictly read-only plain-English S.M.A.R.T. health narrative and SSD wear/lifetime estimate (never runs disk benchmarks).",
            json!({
                "type": "object",
                "properties": {
                    "device_id": {
                        "type": "string",
                        "description": "Optional OS block device identifier filter (e.g., '/dev/nvme0n1')."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "story_count": { "type": "integer", "minimum": 0 },
                    "stories": { "type": "array" }
                }),
                &["story_count", "stories"],
            ),
        ),
        ro_tool(
            TOOL_LIST_AUDIT_LOGS,
            "Strictly read-only listing of cleanup audit ledger records. Never appends, clears, or mutates audit logs.",
            pagination_input_schema(MAX_PAGINATION_LIMIT, DEFAULT_AUDIT_LOGS_LIMIT),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "count": { "type": "integer", "minimum": 0 }
                }))
                .unwrap_or_default(),
                "entries",
                &["count"],
            ),
        ),
        ro_tool(
            TOOL_VERIFY_AUDIT_CHAIN,
            "Strictly read-only cryptographic verification of the BLAKE3 audit log hash chain in telemetry.db.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "valid": { "type": "boolean" },
                    "verified_entries": { "type": "integer", "minimum": 0 },
                    "legacy_unhashed_entries": { "type": "integer", "minimum": 0 },
                    "first_broken_id": { "type": ["integer", "null"] },
                    "reason": { "type": ["string", "null"] }
                }),
                &["valid", "verified_entries", "legacy_unhashed_entries"],
            ),
        ),
        ro_tool(
            TOOL_BACKUP_HEALTH,
            "Strictly read-only audit of configured local/cloud backup providers, freshest backup age, stale locks, oversized caches, and readiness score (0..=100).",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "providers": { "type": "array" },
                    "freshest_backup_age_hours": { "type": ["number", "null"] },
                    "stale_providers": { "type": "array" },
                    "stale_locks": { "type": "array" },
                    "oversized_caches": { "type": "array" },
                    "readiness_score": { "type": "integer", "minimum": 0, "maximum": 100 }
                }),
                &["providers", "readiness_score"],
            ),
        ),
        ro_tool(
            TOOL_GGUF_VRAM_ADVISOR,
            "Strictly read-only local AI/GGUF/MLX model VRAM & unified-memory fit advisor assessing per-model memory fit (with selectable context window, KV-cache quant, and parallel slots) and redundant quantizations. Never deduplicates or deletes model files.",
            json!({
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_PAGINATION_LIMIT,
                        "description": format!("Maximum number of items to return, accepted range 1..={MAX_PAGINATION_LIMIT} (default: {DEFAULT_PAGINATION_LIMIT}).")
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of items to skip for pagination (default: 0)."
                    },
                    "context_length": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 2097152,
                        "description": "Optional target context window in tokens (e.g. 8192, 32768, 131072)."
                    },
                    "kv_cache_quant": {
                        "type": "string",
                        "enum": ["fp16", "q8_0", "q4_0"],
                        "description": "Optional KV-cache quantization format: fp16, q8_0, or q4_0 (default: fp16)."
                    },
                    "parallel_slots": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 64,
                        "description": "Optional OLLAMA_NUM_PARALLEL concurrent request slots (default: 1)."
                    },
                    "model_path": {
                        "type": "string",
                        "description": "Optional path to a specific GGUF file, .safetensors file, or MLX model directory."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "budget": { "type": "object" },
                    "redundant_groups": { "type": "array" }
                }))
                .unwrap_or_default(),
                "assessments",
                &["budget", "redundant_groups"],
            ),
        ),
        ro_tool(
            TOOL_AGENT_QUOTAS,
            "Strictly read-only evaluation of coding-agent workspace storage quotas, violations, and reclaimable candidate advisories. Never deletes files or mutates workspaces.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "harness_usages": { "type": "array" },
                    "violations": { "type": "array" },
                    "reclaim_candidates": { "type": "array" },
                    "protected_items": { "type": "array" },
                    "total_reclaimable_bytes": { "type": "integer", "minimum": 0 }
                }),
                &[
                    "harness_usages",
                    "violations",
                    "reclaim_candidates",
                    "total_reclaimable_bytes",
                ],
            ),
        ),
        ro_tool(
            TOOL_FORECAST_DISK,
            "Strictly read-only predictive disk-exhaustion forecast (Theil-Sen median slope + EWMA trend, ETA days remaining, confidence, top Junk Radar culprits, and Buy +N Days reclaim impact). Never modifies files or telemetry.",
            json!({
                "type": "object",
                "properties": {
                    "mount": {
                        "type": "string",
                        "description": "Optional mount point path to filter forecast (e.g. '/', '/home', 'C:\\')."
                    },
                    "lookback_days": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 365,
                        "description": "Lookback window in days for Junk Radar directory growth attribution (accepted range 1..=365, default: 30)."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "generated_at": { "type": "string" },
                    "volumes": { "type": "array" },
                    "soonest_exhaustion_mount": { "type": ["string", "null"] },
                    "min_days_remaining": { "type": ["number", "null"] }
                }),
                &["generated_at", "volumes"],
            ),
        ),
        ro_tool(
            TOOL_POOL_HEALTH,
            "Strictly read-only ZFS and Btrfs storage pool health inspection reporting pool status, capacity, unallocated space warnings, scrub age, error counters, ZFS ARC stats, and Sanoid-style snapshot retention advisories.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "generated_at": { "type": "string" },
                    "pools": { "type": "array" },
                    "zfs_arc": { "type": ["object", "null"] },
                    "retention_advisories": { "type": "array" },
                    "notes": { "type": "array", "items": { "type": "string" } }
                }),
                &["generated_at", "pools", "retention_advisories", "notes"],
            ),
        ),
        ro_tool(
            TOOL_FLEET_STATUS,
            "Strictly read-only zero-port SSH homelab fleet status summary across configured inventory targets (reports reachable/unreachable counts, per-node health scores, SMART/ZFS summaries, disk ETAs, and collected proposal metadata).",
            json!({
                "type": "object",
                "properties": {
                    "inventory_path": {
                        "type": "string",
                        "description": "Optional path to fleet.toml inventory file (defaults to configured fleet inventory)."
                    },
                    "tag": {
                        "type": "string",
                        "description": "Optional host tag filter."
                    }
                },
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "generated_at": { "type": "string" },
                    "total_hosts": { "type": "integer", "minimum": 0 },
                    "reachable_hosts": { "type": "integer", "minimum": 0 },
                    "structured_json_hosts": { "type": "integer", "minimum": 0 },
                    "agentless_fallback_hosts": { "type": "integer", "minimum": 0 },
                    "unreachable_hosts": { "type": "integer", "minimum": 0 },
                    "nodes": { "type": "array" },
                    "proposals": { "type": "array" }
                }),
                &[
                    "generated_at",
                    "total_hosts",
                    "reachable_hosts",
                    "nodes",
                    "proposals",
                ],
            ),
        ),
        ro_tool(
            TOOL_POLICY_VALIDATE,
            "Strictly read-only validator for secret-free Policy-as-Code (`policy.toml`) and sandboxed per-repo `.broomie.toml` files. Rejects secrets, HighRisk overrides, traversal, and symlink escapes.",
            json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to policy.toml or .broomie.toml file to validate."
                    },
                    "repo_root": {
                        "type": "string",
                        "description": "Optional repository root directory when validating a sandboxed .broomie.toml."
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "valid": { "type": "boolean" },
                    "scope": { "type": "string" },
                    "path": { "type": "string" },
                    "errors": { "type": "array", "items": { "type": "string" } },
                    "warnings": { "type": "array", "items": { "type": "string" } },
                    "effective": { "type": ["object", "null"] }
                }),
                &["valid", "scope", "path", "errors", "warnings"],
            ),
        ),
        ro_tool(
            TOOL_NIX_GCROOTS,
            "Strictly read-only attribution of Nix `/nix/var/nix/gcroots/auto` GC-root pins (`.direnv`, `.devenv`, `.devbox`, `lorri`, `result`) and pinned `/nix/store` byte footprints.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "gcroots_dir": { "type": "string" },
                    "pins": { "type": "array" },
                    "total_pinned_store_bytes": { "type": "integer", "minimum": 0 },
                    "dangling_pins": { "type": "integer", "minimum": 0 }
                }),
                &[
                    "gcroots_dir",
                    "pins",
                    "total_pinned_store_bytes",
                    "dangling_pins",
                ],
            ),
        ),
        ro_tool(
            TOOL_LIST_POLICY_ENVELOPES,
            "Strictly read-only inspector listing locally signed Two-Tier policy envelopes, Ed25519 verification/expiry/revocation status, allowed categories, daily reclaimed budget cap, and today's reclaimed bytes.",
            empty_input_schema(),
            object_output_schema(
                json!({
                    "generated_at_utc": { "type": "string" },
                    "default_mode": { "type": "string" },
                    "active_autonomous_enabled": { "type": "boolean" },
                    "trusted_pubkey_hex": { "type": ["string", "null"] },
                    "reclaimed_today_bytes": { "type": "integer", "minimum": 0 },
                    "envelopes": { "type": "array" }
                }),
                &[
                    "generated_at_utc",
                    "default_mode",
                    "active_autonomous_enabled",
                    "reclaimed_today_bytes",
                    "envelopes",
                ],
            ),
        ),
        ro_tool(
            TOOL_LIST_STARTUP,
            "Strictly read-only inventory of OS login startup items and user background services (XDG autostart, systemd --user units, macOS LaunchAgents, Windows Run keys/Startup folder). Never enables, disables, or modifies startup entries.",
            pagination_input_schema(MAX_PAGINATION_LIMIT, DEFAULT_PAGINATION_LIMIT),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "enabled_count": { "type": "integer", "minimum": 0 },
                    "disabled_count": { "type": "integer", "minimum": 0 }
                }))
                .unwrap_or_default(),
                "entries",
                &["enabled_count", "disabled_count"],
            ),
        ),
        ro_tool(
            TOOL_SAMPLE_SOCKETS,
            "Strictly read-only live snapshot of active TCP/UDP sockets, deduplicated listening dev ports, and optional local network interface/WiFi/neighbor context. Performs zero outbound network probes.",
            json!({
                "type": "object",
                "properties": {
                    "include_network_context": {
                        "type": "boolean",
                        "description": "When true (default), include local network interface, WiFi, and ARP neighbor context alongside socket and listening port tables."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": format!("Maximum number of socket connections to return, accepted range 1..={MAX_PAGINATION_LIMIT} (default: {DEFAULT_PAGINATION_LIMIT}).")
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of socket connection rows to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "listening_ports": { "type": "array" },
                    "network_context": { "type": ["object", "null"] }
                }))
                .unwrap_or_default(),
                "connections",
                &["listening_ports"],
            ),
        ),
        ro_tool(
            TOOL_SAMPLE_SLEEP_BLOCKERS,
            "Strictly read-only inspection of active OS sleep/idle power assertions blocking system sleep (macOS pmset assertions, Linux systemd-inhibit, Windows powercfg requests).",
            pagination_input_schema(MAX_PAGINATION_LIMIT, DEFAULT_PAGINATION_LIMIT),
            paginated_output_schema(Map::new(), "blockers", &[]),
        ),
        ro_tool(
            TOOL_INSPECT_PROCESS,
            "Strictly read-only deep single-PID process inspection reporting command line, executable path, working directory, CPU/RAM/disk I/O, open FD count, listening ports, and enriched remote endpoints. Never terminates or signals processes.",
            json!({
                "type": "object",
                "properties": {
                    "pid": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 4294967295_u64,
                        "description": "Target process ID (positive 32-bit integer) to inspect."
                    }
                },
                "required": ["pid"],
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "pid": { "type": "integer", "minimum": 1 },
                    "ppid": { "type": ["integer", "null"] },
                    "name": { "type": "string" },
                    "cmdline": { "type": "array", "items": { "type": "string" } },
                    "exe_path": { "type": ["string", "null"] },
                    "cwd": { "type": ["string", "null"] },
                    "user": { "type": ["string", "null"] },
                    "uptime_secs": { "type": "integer", "minimum": 0 },
                    "cpu_percent": { "type": "number" },
                    "mem_bytes": { "type": "integer", "minimum": 0 },
                    "listening_ports": { "type": "array", "items": { "type": "integer" } },
                    "remote_endpoints": { "type": "array", "items": { "type": "string" } },
                    "is_protected_system_pid": { "type": "boolean" }
                }),
                &[
                    "pid",
                    "name",
                    "cmdline",
                    "uptime_secs",
                    "cpu_percent",
                    "mem_bytes",
                ],
            ),
        ),
        ro_tool(
            TOOL_EXPLAIN_ENTITY,
            "Strictly read-only offline lookup in Broomie's embedded `explainer.toml` dictionary (and optional local override) explaining a process, persistence item, or cleaner in plain English with zero network or LLM calls.",
            json!({
                "type": "object",
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": ["process", "persistence", "cleaner"],
                        "description": "Entity domain to look up: 'process', 'persistence', or 'cleaner'."
                    },
                    "identifier": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 512,
                        "description": "Process name/path, persistence unit/label, or cleaner rule identifier."
                    },
                    "detail": {
                        "type": "string",
                        "maxLength": 1024,
                        "description": "Optional context snippet for the offline explanation formatter."
                    }
                },
                "required": ["kind", "identifier"],
                "additionalProperties": false
            }),
            object_output_schema(
                json!({
                    "kind": { "type": "string" },
                    "identifier": { "type": "string" },
                    "title": { "type": "string" },
                    "summary": { "type": "string" },
                    "category": { "type": "string" },
                    "safe_to_disable_or_clean": { "type": "boolean" },
                    "safety_notes": { "type": "string" },
                    "source": { "type": "string" },
                    "used_network": { "type": "boolean" }
                }),
                &[
                    "kind",
                    "identifier",
                    "title",
                    "summary",
                    "category",
                    "safe_to_disable_or_clean",
                    "safety_notes",
                    "source",
                    "used_network",
                ],
            ),
        ),
        ro_tool(
            TOOL_SCAN_PUP,
            "Strictly read-only offline scan of local PUP/adware hotspot directories (Downloads, Temp, persistence locations, browser extensions, and optional path-jailed custom roots) using embedded `pup_signatures.toml`. Never quarantines or deletes files.",
            json!({
                "type": "object",
                "properties": {
                    "custom_roots": {
                        "type": "array",
                        "maxItems": MAX_ROOT_LIST_ITEMS,
                        "items": { "type": "string" },
                        "description": format!("Optional path-jailed custom root directories to scan in addition to standard hotspots (max {MAX_ROOT_LIST_ITEMS}).")
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": format!("Maximum number of PUP findings to return, accepted range 1..={MAX_PAGINATION_LIMIT} (default: {DEFAULT_PAGINATION_LIMIT}).")
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of PUP findings to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            paginated_output_schema(
                serde_json::from_value(json!({
                    "scanned_hotspots": { "type": "array", "items": { "type": "string" } },
                    "scanned_files": { "type": "integer", "minimum": 0 },
                    "scanned_extensions": { "type": "integer", "minimum": 0 },
                    "rules_loaded": { "type": "integer", "minimum": 0 },
                    "cancelled": { "type": "boolean" }
                }))
                .unwrap_or_default(),
                "findings",
                &[
                    "scanned_hotspots",
                    "scanned_files",
                    "scanned_extensions",
                    "rules_loaded",
                    "cancelled",
                ],
            ),
        ),
    ]
}

/// Executes a read-only MCP tool by name against `backend`.
pub async fn call_tool(
    name: &str,
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
) -> CallToolResult {
    call_tool_cancellable(name, arguments, backend, CancellationToken::new()).await
}

/// Executes a read-only MCP tool by name against `backend` with cooperative cancellation.
pub async fn call_tool_cancellable(
    name: &str,
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> CallToolResult {
    match call_tool_rpc_cancellable(name, arguments, backend, cancel).await {
        Ok(res) => res,
        Err(err) => CallToolResult::err_message(err.to_string()),
    }
}

/// Executes a read-only MCP tool, preserving [`McpError::InvalidParams`] for JSON-RPC `-32602` mapping.
pub(crate) async fn call_tool_rpc_cancellable(
    name: &str,
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let options = McpExecutionOptions::from_env();
    call_tool_rpc_cancellable_with_options(name, arguments, backend, cancel, &options).await
}

/// Sink forwarding real-time `notifications/progress` JSON-RPC lines over stdout.
#[derive(Clone)]
pub struct McpProgressSink {
    tx: mpsc::Sender<String>,
    token: ProgressToken,
}

impl McpProgressSink {
    /// Creates a progress sink bound to an outbound JSON-RPC line channel and `_meta.progressToken`.
    pub fn new(tx: mpsc::Sender<String>, token: ProgressToken) -> Self {
        Self { tx, token }
    }

    /// Emits a `notifications/progress` notification without failing the calling tool if closed.
    pub async fn emit(&self, progress: u64, total: Option<u64>, message: Option<String>) {
        #[derive(Serialize)]
        struct BorrowedProgressNotification<'a> {
            jsonrpc: &'static str,
            method: &'static str,
            params: ProgressNotificationParams,
            #[serde(skip)]
            _marker: std::marker::PhantomData<&'a ()>,
        }
        let notification = BorrowedProgressNotification {
            jsonrpc: "2.0",
            method: "notifications/progress",
            params: ProgressNotificationParams {
                progress_token: self.token.clone(),
                progress,
                total,
                message,
            },
            _marker: std::marker::PhantomData,
        };
        if let Ok(line) = serde_json::to_string(&notification)
            && let Err(err) = self.tx.send(line).await
        {
            tracing::debug!(%err, "MCP progress channel closed before delivering notification");
        }
    }
}

/// Executes a read-only MCP tool with explicit timeout and read-only path-jail options.
pub async fn call_tool_rpc_cancellable_with_options(
    name: &str,
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    options: &McpExecutionOptions,
) -> Result<CallToolResult, McpError> {
    call_tool_rpc_cancellable_with_options_and_progress(
        name, arguments, backend, cancel, options, None,
    )
    .await
}

/// Executes a read-only MCP tool with explicit options and optional `notifications/progress` streaming.
pub async fn call_tool_rpc_cancellable_with_options_and_progress(
    name: &str,
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    options: &McpExecutionOptions,
    progress: Option<McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let started = Instant::now();
    if cancel.is_cancelled() {
        tracing::info!(
            target: "broomie_mcp::audit",
            tool = %name,
            read_only_backend = backend.is_read_only(),
            status = "cancelled",
            error_kind = "Cancelled",
            is_error = true,
            duration_ms = started.elapsed().as_millis() as u64,
            "mcp_tool_invocation"
        );
        return Ok(CallToolResult::err_message("Request cancelled"));
    }

    if !options.profile.allows_tool(name) {
        let is_known = McpProfile::Full.allows_tool(name);
        let msg = if is_known {
            format!(
                "Tool '{name}' is outside the active MCP profile '{}'. Restart with `--profile full` or a matching profile to access it.",
                options.profile.as_str()
            )
        } else {
            format!("Unknown or disallowed tool '{name}'. Only read-only tools are exposed.")
        };
        tracing::info!(
            target: "broomie_mcp::audit",
            tool = %name,
            profile = options.profile.as_str(),
            read_only_backend = backend.is_read_only(),
            status = if is_known { "profile_blocked" } else { "disallowed" },
            error_kind = "ToolBlocked",
            is_error = true,
            duration_ms = started.elapsed().as_millis() as u64,
            "mcp_tool_invocation"
        );
        return Ok(CallToolResult::err_message(msg));
    }

    let exec_cancel = cancel.child_token();
    let dispatch_fut = Box::pin(dispatch_tool(
        name,
        arguments,
        backend,
        exec_cancel.clone(),
        &options.path_jail,
        progress.as_ref(),
    ));
    let outcome = match options.tool_timeout {
        Some(limit) => match tokio::time::timeout(limit, dispatch_fut).await {
            Ok(res) => res,
            Err(_) => {
                exec_cancel.cancel();
                Err(McpError::Timeout {
                    tool: name.to_string(),
                    timeout_secs: limit.as_secs().max(1),
                })
            }
        },
        None => dispatch_fut.await,
    };

    let (status, error_kind, is_error) = match &outcome {
        Ok(res) => (
            if res.is_error { "tool_error" } else { "ok" },
            "none",
            res.is_error,
        ),
        Err(McpError::InvalidParams(_)) => ("invalid_params", "InvalidParams", true),
        Err(McpError::Timeout { .. }) => ("timeout", "Timeout", true),
        Err(McpError::Core(_)) => ("core_error", "Core", true),
        Err(McpError::MissingEvent(_)) => ("missing_event", "MissingEvent", true),
        Err(McpError::ResourceNotFound(_)) => ("not_found", "ResourceNotFound", true),
        Err(McpError::RateLimited { .. }) => ("rate_limited", "RateLimited", true),
        Err(McpError::Io(_)) => ("io_error", "Io", true),
        Err(McpError::Json(_)) => ("json_error", "Json", true),
    };
    tracing::info!(
        target: "broomie_mcp::audit",
        tool = %name,
        read_only_backend = backend.is_read_only(),
        status = status,
        error_kind = error_kind,
        is_error = is_error,
        duration_ms = started.elapsed().as_millis() as u64,
        "mcp_tool_invocation"
    );

    outcome
}

async fn dispatch_tool(
    name: &str,
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let fut: Pin<Box<dyn Future<Output = Result<CallToolResult, McpError>> + Send + '_>> =
        match name {
            TOOL_SYSTEM_HEALTH => Box::pin(handle_system_health(arguments, backend, cancel)),
            TOOL_SCAN_JUNK => Box::pin(handle_scan_junk(arguments, backend, cancel, progress)),
            TOOL_LIST_AGENTS => Box::pin(handle_list_agents(arguments, backend, cancel)),
            TOOL_JUNK_REPORT => Box::pin(handle_junk_report(arguments, backend, cancel)),
            TOOL_FIND_LARGE_FILES | TOOL_ALIAS_FIND_LARGE_FILES => Box::pin(
                handle_find_large_files(arguments, backend, cancel, path_jail, progress),
            ),
            TOOL_SCAN_OPTIMIZATIONS | TOOL_ALIAS_SCAN_OPTIMIZATIONS => Box::pin(
                handle_scan_optimizations(arguments, backend, cancel, progress),
            ),
            TOOL_SMART_CARE => Box::pin(handle_smart_care(arguments, backend, cancel, progress)),
            TOOL_SCAN_MEDIA_DUPLICATES | TOOL_ALIAS_SCAN_MEDIA_DUPLICATES => Box::pin(
                handle_scan_media_duplicates(arguments, backend, cancel, path_jail, progress),
            ),
            TOOL_SCAN_BROKEN_FILES | TOOL_ALIAS_SCAN_BROKEN_FILES => Box::pin(
                handle_scan_broken_files(arguments, backend, cancel, path_jail, progress),
            ),
            TOOL_LIST_TRASH => Box::pin(handle_list_trash(arguments, backend, cancel)),
            TOOL_LIST_SNAPSHOTS => Box::pin(handle_list_snapshots(arguments, backend, cancel)),
            TOOL_CLOUD_STORAGE_SUMMARY => {
                Box::pin(handle_cloud_storage_summary(arguments, backend, cancel))
            }
            TOOL_DIFF_DISK_SNAPSHOTS => Box::pin(handle_diff_disk_snapshots(
                arguments, backend, cancel, path_jail,
            )),
            TOOL_LIST_BROWSER_EXTENSIONS => {
                Box::pin(handle_list_browser_extensions(arguments, backend, cancel))
            }
            TOOL_LIST_AI_MODELS => Box::pin(handle_list_ai_models(arguments, backend, cancel)),
            TOOL_SCAN_AGENT_STORAGE => {
                Box::pin(handle_scan_agent_storage(arguments, backend, cancel))
            }
            TOOL_LIST_GIT_WORKTREES => Box::pin(handle_list_git_worktrees(
                arguments, backend, cancel, path_jail, progress,
            )),
            TOOL_DEV_INFRA_SUMMARY => {
                Box::pin(handle_dev_infra_summary(arguments, backend, cancel))
            }
            TOOL_AUDIT_PERSISTENCE => {
                Box::pin(handle_audit_persistence(arguments, backend, cancel))
            }
            TOOL_AUDIT_SECRET_HYGIENE => {
                Box::pin(handle_audit_secret_hygiene(arguments, backend, cancel))
            }
            TOOL_AUDIT_PERMISSIONS => {
                Box::pin(handle_audit_permissions(arguments, backend, cancel))
            }
            TOOL_PLAN_CLEANUP => {
                Box::pin(handle_plan_cleanup(arguments, backend, cancel, progress))
            }
            TOOL_VOLUME_SPACE_BREAKDOWN => Box::pin(handle_volume_space_breakdown(
                arguments, backend, cancel, path_jail, progress,
            )),
            TOOL_PLAN_UNIVERSAL_UPGRADE => {
                Box::pin(handle_plan_universal_upgrade(arguments, backend, cancel))
            }
            TOOL_EXPORT_MACHINE_BUNDLE => {
                Box::pin(handle_export_machine_bundle(arguments, backend, cancel))
            }
            TOOL_SEARCH_LOST_PARTITIONS => Box::pin(handle_search_lost_partitions(
                arguments, backend, cancel, path_jail, progress,
            )),
            TOOL_SAMPLE_PROCESS_BANDWIDTH => {
                Box::pin(handle_sample_process_bandwidth(arguments, backend, cancel))
            }
            TOOL_SAMPLE_DEEP_SENSORS => {
                Box::pin(handle_sample_deep_sensors(arguments, backend, cancel))
            }
            TOOL_PROFILE_BOOT_TIME => {
                Box::pin(handle_profile_boot_time(arguments, backend, cancel))
            }
            TOOL_LIST_INSTALL_TRACES => {
                Box::pin(handle_list_install_traces(arguments, backend, cancel))
            }
            TOOL_LIST_VAULT_ENTRIES => {
                Box::pin(handle_list_vault_entries(arguments, backend, cancel))
            }
            TOOL_SPACE_RECLAIMED_ANALYTICS => {
                Box::pin(handle_space_reclaimed_analytics(arguments, backend, cancel))
            }
            TOOL_SMART_CARE_CONTEXT => {
                Box::pin(handle_smart_care_context(arguments, backend, cancel))
            }
            TOOL_LINT_CLEANERML => Box::pin(handle_lint_cleanerml(arguments, backend, cancel)),
            TOOL_PACKAGE_DISK_OWNERSHIP => Box::pin(handle_package_disk_ownership(
                arguments, backend, cancel, path_jail, progress,
            )),
            TOOL_AGENT_USAGE_SUMMARY => {
                Box::pin(handle_agent_usage_summary(arguments, backend, cancel))
            }
            TOOL_MCP_SECURITY_AUDIT => Box::pin(handle_mcp_security_audit(
                arguments, backend, cancel, path_jail,
            )),
            TOOL_PROPOSE_CLEANUP_PLAN => Box::pin(handle_propose_cleanup_plan(
                arguments, backend, cancel, progress,
            )),
            TOOL_FILE_LOCKS => Box::pin(handle_file_locks(arguments, backend, cancel, path_jail)),
            TOOL_NETWORK_TIMELINE_SUMMARY => {
                Box::pin(handle_network_timeline_summary(arguments, backend, cancel))
            }
            TOOL_QUARANTINE_LIST => Box::pin(handle_quarantine_list(arguments, backend, cancel)),
            TOOL_SCAN_DISK_TREE => Box::pin(handle_scan_disk_tree(
                arguments, backend, cancel, path_jail, progress,
            )),
            TOOL_FIND_EXACT_DUPLICATES => Box::pin(handle_find_exact_duplicates(
                arguments, backend, cancel, path_jail, progress,
            )),
            TOOL_LIST_APPS => Box::pin(handle_list_apps(arguments, backend, cancel)),
            TOOL_CAUSAL_FORENSICS => Box::pin(handle_causal_forensics(arguments, backend, cancel)),
            TOOL_AGENT_FLIGHT_SESSIONS => {
                Box::pin(handle_agent_flight_sessions(arguments, backend, cancel))
            }
            TOOL_MCP_FIREWALL => Box::pin(handle_mcp_firewall(arguments, backend, cancel)),
            TOOL_HELPER_STATUS => Box::pin(handle_helper_status(arguments, backend)),
            TOOL_SMART_STORY => Box::pin(handle_smart_story(arguments, backend, cancel)),
            TOOL_LIST_AUDIT_LOGS => Box::pin(handle_list_audit_logs(arguments, backend, cancel)),
            TOOL_VERIFY_AUDIT_CHAIN => {
                Box::pin(handle_verify_audit_chain(arguments, backend, cancel))
            }
            TOOL_BACKUP_HEALTH => Box::pin(handle_backup_health(arguments, backend, cancel)),
            TOOL_GGUF_VRAM_ADVISOR => Box::pin(handle_gguf_vram_advisor(
                arguments, backend, cancel, path_jail,
            )),
            TOOL_AGENT_QUOTAS => Box::pin(handle_agent_quotas(arguments, backend, cancel)),
            TOOL_FORECAST_DISK => Box::pin(handle_forecast_disk(arguments, backend, cancel)),
            TOOL_POOL_HEALTH => Box::pin(handle_pool_health(arguments, backend, cancel)),
            TOOL_FLEET_STATUS => {
                Box::pin(handle_fleet_status(arguments, backend, cancel, path_jail))
            }
            TOOL_POLICY_VALIDATE => Box::pin(handle_policy_validate(
                arguments, backend, cancel, path_jail,
            )),
            TOOL_NIX_GCROOTS => Box::pin(handle_nix_gcroots(arguments, backend, cancel)),
            TOOL_LIST_POLICY_ENVELOPES => {
                Box::pin(handle_list_policy_envelopes(arguments, backend, cancel))
            }
            TOOL_LIST_STARTUP => Box::pin(handle_list_startup(arguments, backend, cancel)),
            TOOL_SAMPLE_SOCKETS => Box::pin(handle_sample_sockets(arguments, backend, cancel)),
            TOOL_SAMPLE_SLEEP_BLOCKERS => {
                Box::pin(handle_sample_sleep_blockers(arguments, backend, cancel))
            }
            TOOL_INSPECT_PROCESS => Box::pin(handle_inspect_process(arguments, backend, cancel)),
            TOOL_EXPLAIN_ENTITY => Box::pin(handle_explain_entity(arguments, backend, cancel)),
            TOOL_SCAN_PUP => Box::pin(handle_scan_pup(arguments, backend, cancel, path_jail)),
            other => Box::pin(std::future::ready(Ok(CallToolResult::err_message(
                format!("Unknown or disallowed tool '{other}'. Only read-only tools are exposed."),
            )))),
        };
    fut.await
}

pub(crate) async fn run_command(
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
    cancel: CancellationToken,
) -> Result<Vec<CoreEvent>, McpError> {
    run_command_with_progress(backend, cmd, cancel, None).await
}

fn is_transient_progress_event(ev: &CoreEvent) -> bool {
    matches!(
        ev,
        CoreEvent::ScanProgress { .. }
            | CoreEvent::CleanProgress { .. }
            | CoreEvent::RecoveryScanProgress { .. }
            | CoreEvent::RecoveryCandidateFound { .. }
            | CoreEvent::DiskImageProgress(_)
            | CoreEvent::DdrescueProgress(_)
            | CoreEvent::UpdateProgress(_)
    )
}

pub(crate) async fn run_command_with_progress(
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
    cancel: CancellationToken,
    progress: Option<&McpProgressSink>,
) -> Result<Vec<CoreEvent>, McpError> {
    let (tx, mut rx) = mpsc::channel::<CoreEvent>(64);

    let exec_fut = backend.execute(cmd, tx, cancel);
    let collect_fut = async move {
        let mut events = Vec::new();
        while let Some(ev) = rx.recv().await {
            if let Some(sink) = progress {
                forward_core_progress_event(&ev, sink).await;
            }
            if !is_transient_progress_event(&ev) {
                events.push(ev);
            }
        }
        events
    };

    let (exec_res, events) = tokio::join!(exec_fut, collect_fut);
    exec_res?;
    for ev in &events {
        if let CoreEvent::Error(msg) = ev {
            return Err(McpError::Core(BroomieError::Other(msg.clone())));
        }
    }
    Ok(events)
}

async fn forward_core_progress_event(ev: &CoreEvent, sink: &McpProgressSink) {
    match ev {
        CoreEvent::ScanProgress {
            module_id,
            scanned_files,
            found_bytes,
        } => {
            sink.emit(
                *scanned_files,
                None,
                Some(format!(
                    "{module_id}: {scanned_files} files ({found_bytes} bytes)"
                )),
            )
            .await;
        }
        CoreEvent::RecoveryScanProgress {
            session_id,
            progress,
        } => {
            let total = (progress.total_bytes > 0).then_some(progress.total_bytes);
            sink.emit(
                progress.bytes_scanned,
                total,
                Some(format!(
                    "recovery {session_id} [{}]: {} candidates",
                    progress.phase, progress.candidates_found
                )),
            )
            .await;
        }
        CoreEvent::CleanProgress {
            completed,
            total,
            freed_bytes,
        } => {
            sink.emit(
                *completed as u64,
                Some(*total as u64),
                Some(format!("{completed}/{total} ({freed_bytes} bytes)")),
            )
            .await;
        }
        CoreEvent::DiskImageProgress(p) => {
            sink.emit(p.bytes_done, Some(p.total_bytes), None).await;
        }
        CoreEvent::DdrescueProgress(p) => {
            sink.emit(p.bytes_rescued, Some(p.total_bytes), None).await;
        }
        CoreEvent::UpdateProgress(p) => {
            sink.emit(
                p.downloaded_bytes,
                p.total_bytes,
                Some(format!("{:?}", p.stage)),
            )
            .await;
        }
        _ => {}
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct PredictiveSmartOutput {
    reports: Vec<SmartPredictiveReport>,
    trends: Vec<SmartTrendDelta>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SystemHealthOutput {
    platform: PlatformProfile,
    resources: ResourceSnapshot,
    alerts: Vec<String>,
    health_score: SystemHealthScore,
    hidden_space_insights: Vec<HiddenSpaceInsight>,
    hardware_health: Option<HardwareHealthSnapshot>,
    predictive_smart: Option<PredictiveSmartOutput>,
    process_network: Vec<ProcessSocketSummary>,
    sentinel_status: Option<SentinelStatus>,
    recent_sentinel_events: Vec<SentinelEventRecord>,
    auto_start: Option<AutoStartStatus>,
}

pub(crate) async fn run_optional_command<T, F>(
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
    cancel: CancellationToken,
    label: &str,
    extract: F,
) -> Result<Option<T>, McpError>
where
    F: FnMut(CoreEvent) -> Option<T>,
{
    match run_command(backend, cmd, cancel).await {
        Ok(events) => Ok(events.into_iter().find_map(extract)),
        Err(McpError::Core(BroomieError::Cancelled)) => {
            Err(McpError::Core(BroomieError::Cancelled))
        }
        Err(err) => {
            tracing::debug!(%err, "{label} unavailable while checking system health");
            Ok(None)
        }
    }
}

async fn handle_system_health(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let _: EmptyArgs = parse_args(arguments, TOOL_SYSTEM_HEALTH)?;
    let output = collect_system_health_output(backend, cancel).await?;
    Ok(CallToolResult::ok_json(&output)?)
}

pub(crate) async fn collect_system_health_output(
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<SystemHealthOutput, McpError> {
    let platform_fut = async {
        let events = run_command(backend, CoreCommand::DetectPlatform, cancel.clone()).await?;
        Ok::<PlatformProfile, McpError>(
            events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::PlatformDetected(profile) => Some(*profile),
                    _ => None,
                })
                .unwrap_or_else(|| backend.profile()),
        )
    };

    let resources_fut = async {
        let events = run_command(backend, CoreCommand::SampleResources, cancel.clone()).await?;
        events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::ResourceTick(snap) => Some(*snap),
                _ => None,
            })
            .ok_or(McpError::MissingEvent("ResourceTick"))
    };

    let anomalies_fut = async {
        Ok::<usize, McpError>(
            run_optional_command(
                backend,
                CoreCommand::ScanAgents,
                cancel.clone(),
                "agent scan",
                |ev| match ev {
                    CoreEvent::AgentTick(snap) => {
                        Some(snap.zombie_count + snap.orphan_count + snap.runaway_count)
                    }
                    _ => None,
                },
            )
            .await?
            .unwrap_or(0),
        )
    };

    let hidden_fut = async {
        Ok::<Vec<HiddenSpaceInsight>, McpError>(
            run_optional_command(
                backend,
                CoreCommand::ListHiddenSpaceInsights,
                cancel.clone(),
                "hidden space insights",
                |ev| match ev {
                    CoreEvent::HiddenSpaceInsightsReady(insights) => Some(insights),
                    _ => None,
                },
            )
            .await?
            .unwrap_or_default(),
        )
    };

    let hardware_fut = run_optional_command(
        backend,
        CoreCommand::SampleHardwareHealth,
        cancel.clone(),
        "hardware health",
        |ev| match ev {
            CoreEvent::HardwareHealthReady(snapshot) => Some(snapshot),
            _ => None,
        },
    );

    let predictive_smart_fut = run_optional_command(
        backend,
        CoreCommand::SamplePredictiveSmart,
        cancel.clone(),
        "predictive SMART health",
        |ev| match ev {
            CoreEvent::PredictiveSmartReady { reports, trends } => {
                Some(PredictiveSmartOutput { reports, trends })
            }
            _ => None,
        },
    );

    let network_fut = async {
        Ok::<Vec<ProcessSocketSummary>, McpError>(
            run_optional_command(
                backend,
                CoreCommand::SampleProcessNetwork { top: 10 },
                cancel.clone(),
                "process network telemetry",
                |ev| match ev {
                    CoreEvent::ProcessNetworkReady(summaries) => Some(summaries),
                    _ => None,
                },
            )
            .await?
            .unwrap_or_default(),
        )
    };

    let sentinel_status_fut = run_optional_command(
        backend,
        CoreCommand::SentinelStatus,
        cancel.clone(),
        "sentinel status",
        |ev| match ev {
            CoreEvent::SentinelStatusReady(status) => Some(status),
            _ => None,
        },
    );

    let sentinel_events_fut = async {
        Ok::<Vec<SentinelEventRecord>, McpError>(
            run_optional_command(
                backend,
                CoreCommand::ListSentinelEvents {
                    limit: DEFAULT_SENTINEL_EVENTS_LIMIT,
                },
                cancel.clone(),
                "sentinel events",
                |ev| match ev {
                    CoreEvent::SentinelEventsReady(events) => Some(events),
                    _ => None,
                },
            )
            .await?
            .unwrap_or_default(),
        )
    };

    let auto_start_fut = run_optional_command(
        backend,
        CoreCommand::GetAutoStartStatus,
        cancel.clone(),
        "auto-start status",
        |ev| match ev {
            CoreEvent::AutoStartStatusReady(status) => Some(status),
            _ => None,
        },
    );

    let (
        platform,
        resources,
        anomalies,
        hidden_space_insights,
        hardware_health,
        predictive_smart,
        process_network,
        sentinel_status,
        recent_sentinel_events,
        auto_start,
    ) = tokio::try_join!(
        platform_fut,
        resources_fut,
        anomalies_fut,
        hidden_fut,
        hardware_fut,
        predictive_smart_fut,
        network_fut,
        sentinel_status_fut,
        sentinel_events_fut,
        auto_start_fut,
    )?;

    let alerts = compute_health_alerts(&resources);
    let health_score =
        compute_health_score_with_hardware(&resources, anomalies, hardware_health.as_ref());
    Ok(SystemHealthOutput {
        platform,
        resources,
        alerts,
        health_score,
        hidden_space_insights,
        hardware_health,
        predictive_smart,
        process_network,
        sentinel_status,
        recent_sentinel_events,
        auto_start,
    })
}

fn compute_health_alerts(resources: &ResourceSnapshot) -> Vec<String> {
    let mut alerts = Vec::new();

    if resources.cpu_total_percent >= 90.0 {
        alerts.push(format!(
            "High CPU usage: {:.1}%",
            resources.cpu_total_percent
        ));
    }

    if resources.mem_total_bytes > 0 {
        let mem_pct = (resources.mem_used_bytes as f64 / resources.mem_total_bytes as f64) * 100.0;
        if mem_pct >= 90.0 {
            alerts.push(format!("High memory usage: {mem_pct:.1}%"));
        }
    }

    if resources.swap_total_bytes > 0 {
        let swap_pct =
            (resources.swap_used_bytes as f64 / resources.swap_total_bytes as f64) * 100.0;
        if swap_pct >= 80.0 {
            alerts.push(format!("High swap usage: {swap_pct:.1}%"));
        }
    }

    for disk in &resources.disks {
        if disk.total_bytes > 0 {
            let free_pct = (disk.available_bytes as f64 / disk.total_bytes as f64) * 100.0;
            if free_pct < 10.0 {
                alerts.push(format!(
                    "Low disk space on {}: {:.1}% free",
                    disk.mount_point.display(),
                    free_pct
                ));
            }
        }
    }

    if let Some(temp) = resources.cpu_temp_celsius
        && temp >= 85.0
    {
        alerts.push(format!("High CPU temperature: {temp:.1}°C"));
    }

    if let Some(temp) = resources.gpu_temp_celsius
        && temp >= 85.0
    {
        alerts.push(format!("High GPU temperature: {temp:.1}°C"));
    }

    alerts
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanJunkArgs {
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ScanJunkOutput {
    profile: ScanProfile,
    total_bytes: u64,
    selected_bytes: u64,
    duration_ms: u64,
    item_count: usize,
    total_count: usize,
    total: usize,
    offset: usize,
    limit: usize,
    truncated: bool,
    has_more: bool,
    items: Vec<CleanItem>,
}

fn parse_scan_profile_and_filter(
    raw: Option<&str>,
    tool_name: &str,
) -> Result<(ScanProfile, Option<ScanFilter>), McpError> {
    match raw {
        None | Some("quick") => Ok((ScanProfile::Quick, None)),
        Some("dev") => Ok((ScanProfile::Dev, None)),
        Some("deep") => Ok((ScanProfile::Deep, None)),
        Some("privacy") => Ok((
            ScanProfile::Quick,
            Some(ScanFilter {
                categories: Some(vec![CleanerCategory::Privacy]),
                only_ids: None,
                include_elevation_locked: true,
            }),
        )),
        Some(other) => Err(McpError::InvalidParams(format!(
            "Invalid arguments for {tool_name}: invalid profile '{other}'; expected 'quick', 'deep', 'dev', or 'privacy'"
        ))),
    }
}

async fn handle_scan_junk(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: ScanJunkArgs = parse_args(arguments, TOOL_SCAN_JUNK)?;

    let (profile, filter) = parse_scan_profile_and_filter(args.profile.as_deref(), TOOL_SCAN_JUNK)?;
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_SCAN_JUNK)?;

    let events = run_command_with_progress(
        backend,
        CoreCommand::ScanCleaners {
            profile,
            filter,
            idle_days_override: None,
            include_recent_projects: false,
            sweep_days: None,
        },
        cancel,
        progress,
    )
    .await?;

    let summary: ScanSummary = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ScanCompleted(summary) => Some(summary),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("ScanCompleted"))?;

    let (items, total_count, truncated) = paginate_vec(summary.items, offset, limit);
    let output = ScanJunkOutput {
        profile: summary.profile,
        total_bytes: summary.total_bytes,
        selected_bytes: summary.selected_bytes,
        duration_ms: summary.duration_ms,
        item_count: items.len(),
        total_count,
        total: total_count,
        offset,
        limit,
        truncated,
        has_more: truncated,
        items,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListAgentsArgs {
    #[serde(default)]
    anomalies_only: Option<bool>,
}

#[derive(Debug, Serialize)]
struct ListAgentsOutput {
    captured_at: Value,
    anomalies_only: bool,
    total_agents: usize,
    active_count: usize,
    zombie_count: usize,
    orphan_count: usize,
    runaway_count: usize,
    returned_count: usize,
    roots: Vec<AgentNode>,
    duplicate_mcp_alerts: Vec<DuplicateMcpAlert>,
}

async fn handle_list_agents(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: ListAgentsArgs = parse_args(arguments, TOOL_LIST_AGENTS)?;

    let anomalies_only = args.anomalies_only.unwrap_or(false);
    let events = run_command(backend, CoreCommand::ScanAgents, cancel).await?;
    let snapshot = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentTick(snap) => Some(snap),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("AgentTick"))?;

    let roots = if anomalies_only {
        filter_anomalous_nodes(snapshot.roots)
    } else {
        snapshot.roots
    };

    let returned_count = count_nodes(&roots);
    let output = ListAgentsOutput {
        captured_at: serde_json::to_value(snapshot.captured_at)?,
        anomalies_only,
        total_agents: snapshot.total_agents,
        active_count: snapshot.active_count,
        zombie_count: snapshot.zombie_count,
        orphan_count: snapshot.orphan_count,
        runaway_count: snapshot.runaway_count,
        returned_count,
        roots,
        duplicate_mcp_alerts: snapshot.duplicate_mcp_alerts,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

fn filter_anomalous_nodes(nodes: Vec<AgentNode>) -> Vec<AgentNode> {
    let mut out = Vec::new();
    for mut node in nodes {
        let filtered_children = filter_anomalous_nodes(node.children);
        if node.state != AgentState::Active {
            node.children = filtered_children;
            out.push(node);
        } else {
            out.extend(filtered_children);
        }
    }
    out
}

fn count_nodes(nodes: &[AgentNode]) -> usize {
    nodes.iter().map(|n| 1 + count_nodes(&n.children)).sum()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JunkReportArgs {
    #[serde(default)]
    since: Option<String>,
}

#[derive(Debug, Serialize)]
struct JunkReportOutput {
    window: String,
    since_hours: i64,
    #[serde(flatten)]
    report: JunkReport,
}

async fn handle_junk_report(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: JunkReportArgs = parse_args(arguments, TOOL_JUNK_REPORT)?;

    let window = args.since.unwrap_or_else(|| "7d".to_string());
    let since_hours = match window.as_str() {
        "24h" => 24,
        "7d" => 168,
        "30d" => 720,
        other => {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_JUNK_REPORT}: invalid 'since' window '{other}'; expected '24h', '7d', or '30d'"
            )));
        }
    };

    let events = run_command(
        backend,
        CoreCommand::GenerateJunkReport { since_hours },
        cancel,
    )
    .await?;
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::JunkReportReady(report) => Some(report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("JunkReportReady"))?;

    let output = JunkReportOutput {
        window,
        since_hours,
        report,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

#[cfg(unix)]
const SENSITIVE_UNIX_ROOTS: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/etc",
    "/boot",
    "/root",
    "/run",
    "/var/run",
    "/var/db",
    "/private/etc",
    "/private/var/run",
    "/private/var/db",
    "/System",
    "/Library/Keychains",
];

/// Strips macOS's `/System/Volumes/Data` firmlink overlay prefix so sensitive-root matching
/// evaluates the logical volume path (`/Users/alice`, `/etc/passwd`) rather than falsely
/// classifying every data-volume path as belonging to `/System`.
#[cfg(any(unix, test))]
fn strip_macos_data_volume_prefix(path: &Path) -> Option<PathBuf> {
    let rel = path.strip_prefix("/System/Volumes/Data").ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    Some(Path::new("/").join(rel))
}

#[cfg(any(unix, test))]
fn effective_unix_resolved_path(resolved: &Path, is_macos: bool) -> std::borrow::Cow<'_, Path> {
    if is_macos && let Some(stripped) = strip_macos_data_volume_prefix(resolved) {
        return std::borrow::Cow::Owned(stripped);
    }
    std::borrow::Cow::Borrowed(resolved)
}

#[cfg(any(windows, test))]
fn is_sensitive_windows_path_str(raw: &str) -> bool {
    let lowered = raw.replace('/', "\\").to_ascii_lowercase();
    if lowered.starts_with("\\\\.\\")
        || lowered.starts_with("\\\\?\\globalroot")
        || lowered.starts_with("\\\\?\\physicaldrive")
        || lowered.starts_with("\\\\?\\volume{")
        || lowered.starts_with("\\??\\")
    {
        return true;
    }
    let mut collapsed = String::with_capacity(lowered.len());
    let mut prev_sep = false;
    for ch in lowered.chars() {
        if ch == '\\' {
            if !prev_sep {
                collapsed.push('\\');
            }
            prev_sep = true;
        } else {
            collapsed.push(ch);
            prev_sep = false;
        }
    }
    if collapsed.starts_with("\\.\\")
        || collapsed.starts_with("\\?\\globalroot")
        || collapsed.starts_with("\\?\\physicaldrive")
        || collapsed.starts_with("\\?\\volume{")
        || collapsed.starts_with("\\??\\")
    {
        return true;
    }
    collapsed.contains("\\windows\\system32\\config")
        || collapsed.contains("\\windows\\system32\\drivers\\etc")
}

/// Absolute, `.`/`..`-collapsed form of `raw` without touching the filesystem.
fn lexical_absolute(raw: &Path) -> PathBuf {
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(raw)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if out.parent().is_some() {
                    out.pop();
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn resolve_with_symlink_depth(raw: &Path, depth: u8) -> Result<PathBuf, McpError> {
    if depth > 16 {
        return Err(McpError::InvalidParams(
            "Path exceeds maximum symlink indirection depth (16)".to_string(),
        ));
    }
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(raw)
    };

    let mut current = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if current.parent().is_some() {
                    current.pop();
                }
            }
            Component::Normal(seg) => {
                current.push(seg);
                if let Ok(canon) = std::fs::canonicalize(&current) {
                    current = canon;
                } else if let Ok(target) = std::fs::read_link(&current) {
                    let next_raw = if target.is_absolute() {
                        target
                    } else {
                        let mut parent = current.clone();
                        parent.pop();
                        parent.join(target)
                    };
                    current = resolve_with_symlink_depth(&next_raw, depth + 1)?;
                }
            }
        }
    }
    Ok(current)
}

#[cfg(unix)]
fn is_sensitive_unix_path(
    requested: &Path,
    resolved: &Path,
    home_path: &Path,
    is_explicit: bool,
    is_macos: bool,
) -> bool {
    let effective_requested = effective_unix_resolved_path(requested, is_macos);
    let effective_resolved = effective_unix_resolved_path(resolved, is_macos);
    if effective_requested.parent().is_none() || effective_resolved.parent().is_none() {
        return true;
    }
    for root in SENSITIVE_UNIX_ROOTS {
        if *root == "/root"
            && !is_explicit
            && let Ok(canon_home) = resolve_with_symlink_depth(home_path, 0)
            && canon_home == resolved
        {
            continue;
        }
        if path_starts_with(&effective_requested, Path::new(root))
            || path_starts_with(&effective_resolved, Path::new(root))
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `requested` targets an OS-protected location.
///
/// The comparison runs on the *lexical* path the caller asked for, not on its canonical form:
/// macOS exposes `/home`, `/tmp`, `/var` and `/Users` as firmlinks that resolve to
/// `/System/Volumes/Data/...`, so canonicalizing first makes every user path look like it lives
/// under the protected `/System` root. `resolved` is still used for the `/root` home exemption.
fn is_sensitive_resolved_path(
    requested: &Path,
    resolved: &Path,
    home_path: &Path,
    is_explicit: bool,
) -> bool {
    if requested.parent().is_none() || resolved.parent().is_none() {
        return true;
    }
    #[cfg(unix)]
    {
        if is_sensitive_unix_path(
            requested,
            resolved,
            home_path,
            is_explicit,
            cfg!(target_os = "macos"),
        ) {
            return true;
        }
    }
    #[cfg(windows)]
    {
        // Unused on this branch; both are `Copy`, so `drop` would be a no-op lint error.
        let _ = (home_path, is_explicit);
        if is_sensitive_windows_path_str(&requested.to_string_lossy())
            || is_sensitive_windows_path_str(&resolved.to_string_lossy())
        {
            return true;
        }
    }
    false
}

fn validate_read_only_path_with_config(
    raw: &Path,
    is_explicit: bool,
    home_path: &Path,
    field: &str,
    tool_name: &str,
    config: &McpPathJailConfig,
) -> Result<PathBuf, McpError> {
    if raw.to_string_lossy().contains('\0') {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {tool_name}: '{field}' contains invalid NUL byte"
        )));
    }
    let resolved = resolve_with_symlink_depth(raw, 0)?;
    let lexical = lexical_absolute(raw);

    if !config.allow_sensitive_paths {
        let mut normalized_allowed = Vec::new();
        for allowed in &config.allowed_roots {
            normalized_allowed.push(resolve_with_symlink_depth(allowed, 0)?);
        }
        if !normalized_allowed.is_empty() {
            let matching_root = normalized_allowed
                .iter()
                .find(|allowed| path_starts_with(&resolved, allowed));
            let Some(allowed_root) = matching_root else {
                return Err(McpError::InvalidParams(format!(
                    "Invalid arguments for {tool_name}: '{field}' path '{}' is outside configured BROOMIE_MCP_ALLOWED_ROOTS",
                    raw.display()
                )));
            };
            if allowed_root.parent().is_none()
                && is_sensitive_resolved_path(&lexical, &resolved, home_path, is_explicit)
            {
                return Err(McpError::InvalidParams(format!(
                    "Invalid arguments for {tool_name}: '{field}' path '{}' resolves to a restricted sensitive location",
                    raw.display()
                )));
            }
        } else if is_sensitive_resolved_path(&lexical, &resolved, home_path, is_explicit) {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {tool_name}: '{field}' path '{}' resolves to a restricted sensitive location (set BROOMIE_MCP_ALLOW_SENSITIVE_PATHS=1 to override)",
                raw.display()
            )));
        }
    }

    let is_direct_symlink =
        std::fs::symlink_metadata(raw).is_ok_and(|m| m.file_type().is_symlink());
    Ok(if is_direct_symlink {
        resolved
    } else {
        raw.to_path_buf()
    })
}

async fn validate_read_only_path_async(
    raw: PathBuf,
    is_explicit: bool,
    home_path: PathBuf,
    field: &'static str,
    tool_name: &'static str,
    config: &McpPathJailConfig,
) -> Result<PathBuf, McpError> {
    let config = config.clone();
    tokio::task::spawn_blocking(move || {
        validate_read_only_path_with_config(
            &raw,
            is_explicit,
            &home_path,
            field,
            tool_name,
            &config,
        )
    })
    .await
    .map_err(|err| {
        McpError::Core(BroomieError::Other(format!(
            "path validation task failed: {err}"
        )))
    })?
}

async fn validate_read_only_paths_async(
    raws: Vec<PathBuf>,
    is_explicit: bool,
    home_path: PathBuf,
    field: &'static str,
    tool_name: &'static str,
    config: &McpPathJailConfig,
) -> Result<Vec<PathBuf>, McpError> {
    let config = config.clone();
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::with_capacity(raws.len());
        for raw in raws {
            out.push(validate_read_only_path_with_config(
                &raw,
                is_explicit,
                &home_path,
                field,
                tool_name,
                &config,
            )?);
        }
        Ok(out)
    })
    .await
    .map_err(|err| {
        McpError::Core(BroomieError::Other(format!(
            "path validation task failed: {err}"
        )))
    })?
}

async fn resolve_scan_root(
    path: Option<String>,
    backend: &Arc<dyn CoreBackend>,
    tool_name: &'static str,
    path_jail: &McpPathJailConfig,
) -> Result<PathBuf, McpError> {
    let home = backend.paths().home;
    match path {
        Some(p) => {
            if p.trim().is_empty() {
                return Err(McpError::InvalidParams(format!(
                    "Invalid arguments for {tool_name}: 'path' must not be empty"
                )));
            }
            validate_read_only_path_async(
                PathBuf::from(p),
                true,
                home,
                "path",
                tool_name,
                path_jail,
            )
            .await
        }
        None => {
            validate_read_only_path_async(home.clone(), false, home, "path", tool_name, path_jail)
                .await
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindLargeFilesArgs {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    min_size_mb: Option<i64>,
    #[serde(default)]
    min_age_days: Option<i64>,
    #[serde(default)]
    top: Option<i64>,
}

#[derive(Debug, Serialize)]
struct FindLargeFilesOutput {
    root: PathBuf,
    min_size_bytes: u64,
    min_age_days: Option<u64>,
    top: usize,
    count: usize,
    files: Vec<LargeFileEntry>,
}

async fn handle_find_large_files(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: FindLargeFilesArgs =
        serde_json::from_value(Value::Object(arguments)).map_err(|err| {
            McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_FIND_LARGE_FILES}: {err}"
            ))
        })?;

    let root = resolve_scan_root(args.path, backend, TOOL_FIND_LARGE_FILES, path_jail).await?;

    let min_size_mb = match args.min_size_mb {
        None => DEFAULT_MIN_SIZE_MB,
        Some(v) if v >= 1 => v as u64,
        Some(_) => {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_FIND_LARGE_FILES}: 'min_size_mb' must be at least 1"
            )));
        }
    };
    let min_size_bytes = min_size_mb.checked_mul(BYTES_PER_MIB).ok_or_else(|| {
        McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_FIND_LARGE_FILES}: 'min_size_mb' overflows byte count"
        ))
    })?;

    let min_age_days = match args.min_age_days {
        None => None,
        Some(v) if v >= 0 => Some(v as u64),
        Some(_) => {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_FIND_LARGE_FILES}: 'min_age_days' must be at least 0"
            )));
        }
    };

    let top = parse_positive_bounded_usize(args.top, "top", TOOL_FIND_LARGE_FILES, MAX_TOP_FILES)?
        .unwrap_or(DEFAULT_TOP_FILES);

    let events = run_command_with_progress(
        backend,
        CoreCommand::FindLargeOld {
            root: root.clone(),
            filter: LargeOldFilter {
                min_size_bytes,
                min_age_days,
                top,
                include_cloud_placeholders: false,
            },
        },
        cancel,
        progress,
    )
    .await?;

    let files = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::LargeOldReady(files) => Some(files),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("LargeOldReady"))?;

    let output = FindLargeFilesOutput {
        root,
        min_size_bytes,
        min_age_days,
        top,
        count: files.len(),
        files,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

async fn handle_scan_optimizations(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let _: EmptyArgs = parse_args(arguments, TOOL_SCAN_OPTIMIZATIONS)?;

    let events =
        run_command_with_progress(backend, CoreCommand::ScanOptimizations, cancel, progress)
            .await?;
    let report: OptimizationReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::OptimizationsReady(report) => Some(report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("OptimizationsReady"))?;

    Ok(CallToolResult::ok_json(&report)?)
}

async fn handle_smart_care(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let _: EmptyArgs = parse_args(arguments, TOOL_SMART_CARE)?;

    let events =
        run_command_with_progress(backend, CoreCommand::RunSmartCareScan, cancel, progress).await?;
    let report: SmartCareReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartCareReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("SmartCareReady"))?;

    Ok(CallToolResult::ok_json(&report)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanMediaDuplicatesArgs {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    max_hamming_distance: Option<i64>,
    #[serde(default)]
    include_video: Option<bool>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ScanMediaDuplicatesOutput {
    #[serde(flatten)]
    report: MediaDuplicateReport,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_scan_media_duplicates(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: ScanMediaDuplicatesArgs =
        serde_json::from_value(Value::Object(arguments)).map_err(|err| {
            McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_SCAN_MEDIA_DUPLICATES}: {err}"
            ))
        })?;

    let root = resolve_scan_root(args.path, backend, TOOL_SCAN_MEDIA_DUPLICATES, path_jail).await?;
    let max_hamming_distance = parse_bounded_i64(
        args.max_hamming_distance,
        "max_hamming_distance",
        TOOL_SCAN_MEDIA_DUPLICATES,
        0,
        MAX_HAMMING_DISTANCE,
    )?
    .map_or(DEFAULT_MAX_HAMMING_DISTANCE, |v| v as u32);
    let include_video = args.include_video.unwrap_or(false);
    let (limit, offset) =
        parse_pagination_args(args.limit, args.offset, TOOL_SCAN_MEDIA_DUPLICATES)?;

    let events = run_command_with_progress(
        backend,
        CoreCommand::FindMediaDuplicates {
            root,
            max_hamming_distance,
            include_video,
        },
        cancel,
        progress,
    )
    .await?;
    let mut report: MediaDuplicateReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::MediaDuplicatesReady(report) => Some(report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("MediaDuplicatesReady"))?;

    let all_groups = std::mem::take(&mut report.groups);
    let (groups, total, has_more) = paginate_vec(all_groups, offset, limit);
    report.groups = groups;

    Ok(CallToolResult::ok_json(&ScanMediaDuplicatesOutput {
        report,
        total,
        has_more,
        offset,
        limit,
    })?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanBrokenFilesArgs {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    check_bad_extensions: Option<bool>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ScanBrokenFilesOutput {
    #[serde(flatten)]
    report: BrokenFilesReport,
    broken_total: usize,
    bad_extensions_total: usize,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_scan_broken_files(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: ScanBrokenFilesArgs =
        serde_json::from_value(Value::Object(arguments)).map_err(|err| {
            McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_SCAN_BROKEN_FILES}: {err}"
            ))
        })?;

    let root = resolve_scan_root(args.path, backend, TOOL_SCAN_BROKEN_FILES, path_jail).await?;
    let check_bad_extensions = args.check_bad_extensions.unwrap_or(true);
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_SCAN_BROKEN_FILES)?;

    let events = run_command_with_progress(
        backend,
        CoreCommand::ScanBrokenFiles {
            root,
            check_bad_extensions,
        },
        cancel,
        progress,
    )
    .await?;
    let mut report: BrokenFilesReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::BrokenFilesReady(report) => Some(report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("BrokenFilesReady"))?;

    let all_broken = std::mem::take(&mut report.broken_files);
    let all_bad = std::mem::take(&mut report.bad_extensions);
    let (broken_files, broken_total, broken_more) = paginate_vec(all_broken, offset, limit);
    let (bad_extensions, bad_extensions_total, bad_more) = paginate_vec(all_bad, offset, limit);
    report.broken_files = broken_files;
    report.bad_extensions = bad_extensions;

    Ok(CallToolResult::ok_json(&ScanBrokenFilesOutput {
        report,
        broken_total,
        bad_extensions_total,
        total: broken_total.saturating_add(bad_extensions_total),
        has_more: broken_more || bad_more,
        offset,
        limit,
    })?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PaginationArgs {
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ListTrashOutput {
    sessions: Vec<AuditUndoSession>,
    items: Vec<TrashItem>,
    total_count: usize,
    total: usize,
    offset: usize,
    limit: usize,
    truncated: bool,
    has_more: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    permission_notices: Vec<TrashPermissionNotice>,
}

async fn handle_list_trash(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: PaginationArgs = parse_args(arguments, TOOL_LIST_TRASH)?;
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_LIST_TRASH)?;

    let events = run_command(backend, CoreCommand::ScanTrashAndAuditUndo, cancel).await?;
    let (sessions, all_items, permission_notices) = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::TrashUndoReady {
                sessions,
                items,
                permission_notices,
            } => Some((sessions, items, permission_notices)),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("TrashUndoReady"))?;

    let (items, total_count, truncated) = paginate_vec(all_items, offset, limit);
    Ok(CallToolResult::ok_json(&ListTrashOutput {
        sessions,
        items,
        total_count,
        total: total_count,
        offset,
        limit,
        truncated,
        has_more: truncated,
        permission_notices,
    })?)
}

#[derive(Debug, Serialize)]
struct ListSnapshotsOutput {
    snapshots: Vec<SnapshotInfo>,
}

async fn handle_list_snapshots(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let _: EmptyArgs = serde_json::from_value(Value::Object(arguments)).map_err(|err| {
        McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_LIST_SNAPSHOTS}: {err}"
        ))
    })?;

    let events = run_command(backend, CoreCommand::ListSnapshots, cancel).await?;
    let snapshots = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SnapshotsReady(snapshots) => Some(snapshots),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("SnapshotsReady"))?;

    Ok(CallToolResult::ok_json(&ListSnapshotsOutput { snapshots })?)
}

async fn handle_cloud_storage_summary(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let _: EmptyArgs = serde_json::from_value(Value::Object(arguments)).map_err(|err| {
        McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_CLOUD_STORAGE_SUMMARY}: {err}"
        ))
    })?;

    let events = run_command(backend, CoreCommand::ScanCloudStorage, cancel).await?;
    let summary: CloudStorageSummary = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CloudStorageReady(summary) => Some(*summary),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("CloudStorageReady"))?;

    Ok(CallToolResult::ok_json(&summary)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffDiskSnapshotsArgs {
    #[serde(default)]
    before_id: Option<String>,
    #[serde(default)]
    after_id: Option<String>,
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    max_entries: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ListDiskSnapshotsOutput {
    mode: &'static str,
    root: Option<PathBuf>,
    limit: usize,
    count: usize,
    snapshots: Vec<DiskSnapshotSummary>,
}

#[derive(Debug, Serialize)]
struct DiffDiskSnapshotsOutput {
    mode: &'static str,
    before_id: String,
    after_id: Option<String>,
    root: Option<PathBuf>,
    max_entries: usize,
    #[serde(flatten)]
    diff: DiskSnapshotDiff,
}

fn parse_optional_non_empty(
    value: Option<String>,
    field: &str,
    tool_name: &str,
) -> Result<Option<String>, McpError> {
    match value {
        Some(s) => {
            if s.trim().is_empty() {
                return Err(McpError::InvalidParams(format!(
                    "Invalid arguments for {tool_name}: '{field}' must not be empty"
                )));
            }
            Ok(Some(s))
        }
        None => Ok(None),
    }
}

fn parse_non_negative_usize(
    value: Option<i64>,
    field: &str,
    tool_name: &str,
) -> Result<usize, McpError> {
    match value {
        None => Ok(0),
        Some(v) if v >= 0 => usize::try_from(v).map_err(|_| {
            McpError::InvalidParams(format!(
                "Invalid arguments for {tool_name}: '{field}' is out of range"
            ))
        }),
        Some(_) => Err(McpError::InvalidParams(format!(
            "Invalid arguments for {tool_name}: '{field}' must be at least 0"
        ))),
    }
}

fn parse_pagination_args(
    limit: Option<i64>,
    offset: Option<i64>,
    tool_name: &str,
) -> Result<(usize, usize), McpError> {
    let limit = parse_positive_bounded_usize(limit, "limit", tool_name, MAX_PAGINATION_LIMIT)?
        .unwrap_or(DEFAULT_PAGINATION_LIMIT);
    let offset = parse_non_negative_usize(offset, "offset", tool_name)?;
    Ok((limit, offset))
}

fn paginate_vec<T>(mut items: Vec<T>, offset: usize, limit: usize) -> (Vec<T>, usize, bool) {
    let total_count = items.len();
    if offset >= total_count {
        return (Vec::new(), total_count, false);
    }
    let end = offset.saturating_add(limit).min(total_count);
    let truncated = end < total_count;
    let page = items.drain(offset..end).collect();
    (page, total_count, truncated)
}

fn parse_bounded_i64(
    value: Option<i64>,
    field: &str,
    tool_name: &str,
    min: i64,
    max: i64,
) -> Result<Option<i64>, McpError> {
    match value {
        None => Ok(None),
        Some(v) if (min..=max).contains(&v) => Ok(Some(v)),
        Some(v) => Err(McpError::InvalidParams(format!(
            "Invalid arguments for {tool_name}: '{field}' must be between {min} and {max} (got {v})"
        ))),
    }
}

fn parse_positive_bounded_usize(
    value: Option<i64>,
    field: &str,
    tool_name: &str,
    max: u64,
) -> Result<Option<usize>, McpError> {
    let max_i64 = i64::try_from(max).unwrap_or(i64::MAX);
    match parse_bounded_i64(value, field, tool_name, 1, max_i64)? {
        None => Ok(None),
        Some(v) => usize::try_from(v).map(Some).map_err(|_| {
            McpError::InvalidParams(format!(
                "Invalid arguments for {tool_name}: '{field}' must be between 1 and {max} (got {v})"
            ))
        }),
    }
}

async fn handle_diff_disk_snapshots(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
) -> Result<CallToolResult, McpError> {
    let args: DiffDiskSnapshotsArgs =
        serde_json::from_value(Value::Object(arguments)).map_err(|err| {
            McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_DIFF_DISK_SNAPSHOTS}: {err}"
            ))
        })?;

    let before_id =
        parse_optional_non_empty(args.before_id, "before_id", TOOL_DIFF_DISK_SNAPSHOTS)?;
    let after_id = parse_optional_non_empty(args.after_id, "after_id", TOOL_DIFF_DISK_SNAPSHOTS)?;
    let home = backend.paths().home;
    let root = match parse_optional_non_empty(args.root, "root", TOOL_DIFF_DISK_SNAPSHOTS)? {
        Some(raw_root) => Some(
            validate_read_only_path_async(
                PathBuf::from(raw_root),
                true,
                home,
                "root",
                TOOL_DIFF_DISK_SNAPSHOTS,
                path_jail,
            )
            .await?,
        ),
        None => None,
    };
    let parsed_limit = parse_positive_bounded_usize(
        args.limit,
        "limit",
        TOOL_DIFF_DISK_SNAPSHOTS,
        MAX_DISK_SNAPSHOT_LIMIT,
    )?;
    let parsed_max_entries = parse_positive_bounded_usize(
        args.max_entries,
        "max_entries",
        TOOL_DIFF_DISK_SNAPSHOTS,
        MAX_DISK_SNAPSHOT_LIMIT,
    )?;

    match before_id {
        None => {
            if after_id.is_some() {
                return Err(McpError::InvalidParams(format!(
                    "Invalid arguments for {TOOL_DIFF_DISK_SNAPSHOTS}: 'after_id' requires 'before_id'"
                )));
            }
            let limit = parsed_limit
                .or(parsed_max_entries)
                .unwrap_or(DEFAULT_DISK_SNAPSHOT_LIMIT);
            let events = run_command(
                backend,
                CoreCommand::ListDiskSnapshots {
                    root: root.clone(),
                    limit,
                },
                cancel,
            )
            .await?;
            let snapshots = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::DiskSnapshotsReady(snapshots) => Some(snapshots),
                    _ => None,
                })
                .ok_or(McpError::MissingEvent("DiskSnapshotsReady"))?;

            let output = ListDiskSnapshotsOutput {
                mode: "list",
                root,
                limit,
                count: snapshots.len(),
                snapshots,
            };
            Ok(CallToolResult::ok_json(&output)?)
        }
        Some(before_id) => {
            let max_entries = parsed_max_entries
                .or(parsed_limit)
                .unwrap_or(DEFAULT_DISK_SNAPSHOT_LIMIT);
            let events = run_command(
                backend,
                CoreCommand::DiffDiskSnapshots {
                    before_id: before_id.clone(),
                    after_id: after_id.clone(),
                    root: root.clone(),
                    max_entries,
                },
                cancel,
            )
            .await?;
            let diff = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::DiskSnapshotDiffReady(diff) => Some(*diff),
                    _ => None,
                })
                .ok_or(McpError::MissingEvent("DiskSnapshotDiffReady"))?;

            let output = DiffDiskSnapshotsOutput {
                mode: "diff",
                before_id,
                after_id,
                root,
                max_entries,
                diff,
            };
            Ok(CallToolResult::ok_json(&output)?)
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListBrowserExtensionsArgs {
    #[serde(default)]
    include_domains: Option<bool>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct BrowserDomainStorageSummary {
    domain_count: usize,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
    total_bytes: u64,
    allowlisted_count: usize,
    suggested_login_count: usize,
    domains: Vec<DomainStorageEntry>,
}

#[derive(Debug, Serialize)]
struct ListBrowserExtensionsOutput {
    extension_count: usize,
    total_count: usize,
    total: usize,
    offset: usize,
    limit: usize,
    truncated: bool,
    has_more: bool,
    flagged_extension_count: usize,
    include_domains: bool,
    extensions: Vec<BrowserExtensionInfo>,
    domain_storage: Option<BrowserDomainStorageSummary>,
}

async fn handle_list_browser_extensions(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: ListBrowserExtensionsArgs = parse_args(arguments, TOOL_LIST_BROWSER_EXTENSIONS)?;
    let include_domains = args.include_domains.unwrap_or(false);
    let (limit, offset) =
        parse_pagination_args(args.limit, args.offset, TOOL_LIST_BROWSER_EXTENSIONS)?;

    let extensions_fut = async {
        let events =
            run_command(backend, CoreCommand::ListBrowserExtensions, cancel.clone()).await?;
        events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::BrowserExtensionsReady(extensions) => Some(extensions),
                _ => None,
            })
            .ok_or(McpError::MissingEvent("BrowserExtensionsReady"))
    };

    let (all_extensions, domain_storage) = if include_domains {
        let domains_fut = async {
            let events = run_command(
                backend,
                CoreCommand::InspectBrowserDomainStorage,
                cancel.clone(),
            )
            .await?;
            let all_domains = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::BrowserDomainStorageReady(entries) => Some(entries),
                    _ => None,
                })
                .ok_or(McpError::MissingEvent("BrowserDomainStorageReady"))?;

            let total_bytes = all_domains
                .iter()
                .fold(0_u64, |acc, d| acc.saturating_add(d.total_bytes));
            let allowlisted_count = all_domains.iter().filter(|d| d.is_allowlisted).count();
            let suggested_login_count = all_domains.iter().filter(|d| d.is_suggested_login).count();
            let (domains, total_domains, domains_has_more) =
                paginate_vec(all_domains, offset, limit);

            Ok::<Option<BrowserDomainStorageSummary>, McpError>(Some(BrowserDomainStorageSummary {
                domain_count: domains.len(),
                total: total_domains,
                has_more: domains_has_more,
                offset,
                limit,
                total_bytes,
                allowlisted_count,
                suggested_login_count,
                domains,
            }))
        };
        tokio::try_join!(extensions_fut, domains_fut)?
    } else {
        (extensions_fut.await?, None)
    };

    let flagged_extension_count = all_extensions
        .iter()
        .filter(|ext| !ext.risk_flags.is_empty())
        .count();
    let (extensions, total_count, truncated) = paginate_vec(all_extensions, offset, limit);

    let output = ListBrowserExtensionsOutput {
        extension_count: extensions.len(),
        total_count,
        total: total_count,
        offset,
        limit,
        truncated,
        has_more: truncated,
        flagged_extension_count,
        include_domains,
        extensions,
        domain_storage,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

fn parse_args<T: serde::de::DeserializeOwned>(
    arguments: Map<String, Value>,
    tool_name: &str,
) -> Result<T, McpError> {
    serde_json::from_value(Value::Object(arguments))
        .map_err(|err| McpError::InvalidParams(format!("Invalid arguments for {tool_name}: {err}")))
}

async fn run_empty_command_json<T, F>(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    tool_name: &str,
    cmd: CoreCommand,
    expected_event: &'static str,
    extract: F,
) -> Result<CallToolResult, McpError>
where
    T: Serialize,
    F: FnMut(CoreEvent) -> Option<T>,
{
    let _: EmptyArgs = parse_args(arguments, tool_name)?;
    let events = run_command(backend, cmd, cancel).await?;
    let payload = events
        .into_iter()
        .find_map(extract)
        .ok_or(McpError::MissingEvent(expected_event))?;
    Ok(CallToolResult::ok_json(&payload)?)
}

#[derive(Debug, Serialize)]
struct ListAiModelsOutput {
    #[serde(flatten)]
    inventory: broomie_core::cleaners::AiModelInventory,
    total_count: usize,
    total: usize,
    offset: usize,
    limit: usize,
    truncated: bool,
    has_more: bool,
}

async fn handle_list_ai_models(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: PaginationArgs = parse_args(arguments, TOOL_LIST_AI_MODELS)?;
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_LIST_AI_MODELS)?;

    let events = run_command(backend, CoreCommand::ScanAiModels, cancel).await?;
    let mut inventory = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AiModelsReady(inventory) => Some(*inventory),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("AiModelsReady"))?;

    let all_models = std::mem::take(&mut inventory.models);
    let (models, total_count, truncated) = paginate_vec(all_models, offset, limit);
    inventory.models = models;

    let output = ListAiModelsOutput {
        inventory,
        total_count,
        total: total_count,
        offset,
        limit,
        truncated,
        has_more: truncated,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

async fn handle_scan_agent_storage(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json(
        arguments,
        backend,
        cancel,
        TOOL_SCAN_AGENT_STORAGE,
        CoreCommand::ScanAgentStorage,
        "AgentStorageReady",
        |ev| match ev {
            CoreEvent::AgentStorageReady(report) => Some(*report),
            _ => None,
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListGitWorktreesArgs {
    #[serde(default)]
    roots: Option<Vec<String>>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ListGitWorktreesOutput {
    #[serde(flatten)]
    report: GitHygieneReport,
    repos_total: usize,
    worktrees_total: usize,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_list_git_worktrees(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: ListGitWorktreesArgs = parse_args(arguments, TOOL_LIST_GIT_WORKTREES)?;
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_LIST_GIT_WORKTREES)?;
    let home = backend.paths().home;
    let raw_roots = validate_non_empty_string_list(
        args.roots,
        "roots",
        TOOL_LIST_GIT_WORKTREES,
        MAX_ROOT_LIST_ITEMS,
    )?;
    let roots = validate_read_only_paths_async(
        raw_roots.into_iter().map(PathBuf::from).collect(),
        true,
        home,
        "roots",
        TOOL_LIST_GIT_WORKTREES,
        path_jail,
    )
    .await?;

    let events = run_command_with_progress(
        backend,
        CoreCommand::ScanGitHygiene { roots },
        cancel,
        progress,
    )
    .await?;
    let mut report: GitHygieneReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::GitHygieneReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("GitHygieneReady"))?;

    let all_repos = std::mem::take(&mut report.repos);
    let all_worktrees = std::mem::take(&mut report.worktrees);
    let (repos, repos_total, repos_more) = paginate_vec(all_repos, offset, limit);
    let (worktrees, worktrees_total, worktrees_more) = paginate_vec(all_worktrees, offset, limit);
    report.repos = repos;
    report.worktrees = worktrees;

    Ok(CallToolResult::ok_json(&ListGitWorktreesOutput {
        report,
        repos_total,
        worktrees_total,
        total: repos_total.saturating_add(worktrees_total),
        has_more: repos_more || worktrees_more,
        offset,
        limit,
    })?)
}

async fn handle_dev_infra_summary(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json(
        arguments,
        backend,
        cancel,
        TOOL_DEV_INFRA_SUMMARY,
        CoreCommand::ScanDevInfra,
        "DevInfraReady",
        |ev| match ev {
            CoreEvent::DevInfraReady(inventory) => Some(*inventory),
            _ => None,
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditPersistenceArgs {
    #[serde(default)]
    hide_verified_os: Option<bool>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct AuditPersistenceOutput {
    #[serde(flatten)]
    report: PersistenceAuditReport,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_audit_persistence(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: AuditPersistenceArgs = parse_args(arguments, TOOL_AUDIT_PERSISTENCE)?;
    let hide_verified_os = args.hide_verified_os.unwrap_or(true);
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_AUDIT_PERSISTENCE)?;

    // Strictly local audit only: NEVER dispatches LookupVirusTotalHash.
    let events = run_command(
        backend,
        CoreCommand::AuditPersistence { hide_verified_os },
        cancel,
    )
    .await?;
    let mut report: PersistenceAuditReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PersistenceAuditReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("PersistenceAuditReady"))?;

    let all_entries = std::mem::take(&mut report.entries);
    let (entries, total, has_more) = paginate_vec(all_entries, offset, limit);
    report.entries = entries;

    Ok(CallToolResult::ok_json(&AuditPersistenceOutput {
        report,
        total,
        has_more,
        offset,
        limit,
    })?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditSecretHygieneArgs {
    #[serde(default)]
    max_files: Option<i64>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct AuditSecretHygieneOutput {
    #[serde(flatten)]
    report: SecretHygieneReport,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_audit_secret_hygiene(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: AuditSecretHygieneArgs = parse_args(arguments, TOOL_AUDIT_SECRET_HYGIENE)?;
    let max_files = parse_positive_bounded_usize(
        args.max_files,
        "max_files",
        TOOL_AUDIT_SECRET_HYGIENE,
        MAX_SECRET_AUDIT_MAX_FILES,
    )?
    .unwrap_or(DEFAULT_SECRET_AUDIT_MAX_FILES);
    let (limit, offset) =
        parse_pagination_args(args.limit, args.offset, TOOL_AUDIT_SECRET_HYGIENE)?;

    let events = run_command(
        backend,
        CoreCommand::AuditSecretHygiene { max_files },
        cancel,
    )
    .await?;
    let mut report: SecretHygieneReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SecretHygieneReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("SecretHygieneReady"))?;

    let all_findings = std::mem::take(&mut report.findings);
    let (findings, total, has_more) = paginate_vec(all_findings, offset, limit);
    report.findings = findings;

    Ok(CallToolResult::ok_json(&AuditSecretHygieneOutput {
        report,
        total,
        has_more,
        offset,
        limit,
    })?)
}

#[derive(Debug, Serialize)]
struct AuditPermissionsOutput {
    #[serde(flatten)]
    report: broomie_core::analyzer::PrivacyPermissionsReport,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_audit_permissions(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: PaginationArgs = parse_args(arguments, TOOL_AUDIT_PERMISSIONS)?;
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_AUDIT_PERMISSIONS)?;

    let events = run_command(backend, CoreCommand::AuditPrivacyPermissions, cancel).await?;
    let mut report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PrivacyPermissionsReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("PrivacyPermissionsReady"))?;

    let all_entries = std::mem::take(&mut report.entries);
    let (entries, total, has_more) = paginate_vec(all_entries, offset, limit);
    report.entries = entries;

    Ok(CallToolResult::ok_json(&AuditPermissionsOutput {
        report,
        total,
        has_more,
        offset,
        limit,
    })?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanCleanupArgs {
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    deletion_mode: Option<String>,
}

#[derive(Debug, Serialize)]
struct PlanCleanupOutput {
    #[serde(flatten)]
    plan: CleanupPlan,
    apply_command_hint: String,
}

async fn handle_plan_cleanup(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: PlanCleanupArgs = parse_args(arguments, TOOL_PLAN_CLEANUP)?;

    let (profile, filter) =
        parse_scan_profile_and_filter(args.profile.as_deref(), TOOL_PLAN_CLEANUP)?;

    let deletion_mode = match args.deletion_mode.as_deref() {
        None | Some("trash") => DeletionMode::Trash,
        Some("dry_run") => DeletionMode::DryRun,
        Some(other) => {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_PLAN_CLEANUP}: disallowed deletion_mode '{other}'; only 'trash' and 'dry_run' are permitted from MCP"
            )));
        }
    };

    let events = run_command_with_progress(
        backend,
        CoreCommand::GenerateCleanupPlan {
            profile,
            deletion_mode,
            filter,
        },
        cancel,
        progress,
    )
    .await?;
    let plan: CleanupPlan = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanupPlanReady(plan) => Some(*plan),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("CleanupPlanReady"))?;

    let apply_command_hint = format!(
        "broomie clean --apply-plan <plan.json> --verify-sha256 {}",
        plan.plan_sha256
    );
    let output = PlanCleanupOutput {
        plan,
        apply_command_hint,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VolumeSpaceBreakdownArgs {
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Serialize)]
struct VolumeSpaceBreakdownToolOutput {
    #[serde(flatten)]
    breakdown: VolumeSpaceBreakdown,
    qgroups: Vec<BtrfsQgroupEntry>,
}

async fn handle_volume_space_breakdown(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: VolumeSpaceBreakdownArgs = parse_args(arguments, TOOL_VOLUME_SPACE_BREAKDOWN)?;
    let root =
        resolve_scan_root(args.path, backend, TOOL_VOLUME_SPACE_BREAKDOWN, path_jail).await?;

    let events = run_command_with_progress(
        backend,
        CoreCommand::InspectVolumeSpaceBreakdown {
            root,
            scanned_bytes: 0,
            cloud_apparent_bytes: 0,
        },
        cancel,
        progress,
    )
    .await?;
    let mut breakdown: VolumeSpaceBreakdown = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::VolumeSpaceBreakdownReady(breakdown) => Some(*breakdown),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("VolumeSpaceBreakdownReady"))?;

    if breakdown.reconciliation.is_none() {
        breakdown.reconciliation = Some(reconcile_volume_space(
            breakdown.used_bytes,
            breakdown.scanned_bytes,
            breakdown.scanned_bytes,
            breakdown.apfs_local_snapshots_bytes,
            breakdown.purgeable_bytes,
            breakdown.container_other_volumes_bytes,
            0,
            breakdown.unreadable_or_hidden_bytes,
            breakdown.cloud_placeholder_apparent_bytes,
        ));
    }

    let qgroups = breakdown
        .btrfs_audit
        .as_ref()
        .map(|audit| audit.qgroups.clone())
        .unwrap_or_default();

    let output = VolumeSpaceBreakdownToolOutput { breakdown, qgroups };
    Ok(CallToolResult::ok_json(&output)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanUniversalUpgradeArgs {
    #[serde(default)]
    managers: Option<Vec<String>>,
    #[serde(default)]
    pinned_packages: Option<Vec<String>>,
    #[serde(default)]
    min_release_age_days: Option<i64>,
}

/// Validates an optional string-list parameter: every entry must be non-blank and
/// the list must contain at most `max_items` entries (bounding per-request work).
fn validate_non_empty_string_list(
    values: Option<Vec<String>>,
    field: &str,
    tool_name: &str,
    max_items: usize,
) -> Result<Vec<String>, McpError> {
    let mut out = Vec::new();
    if let Some(items) = values {
        if items.len() > max_items {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {tool_name}: '{field}' accepts at most {max_items} entries (got {})",
                items.len()
            )));
        }
        out.reserve(items.len());
        for item in items {
            if item.trim().is_empty() {
                return Err(McpError::InvalidParams(format!(
                    "Invalid arguments for {tool_name}: '{field}' entries must not be empty"
                )));
            }
            out.push(item);
        }
    }
    Ok(out)
}

async fn handle_plan_universal_upgrade(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: PlanUniversalUpgradeArgs = parse_args(arguments, TOOL_PLAN_UNIVERSAL_UPGRADE)?;
    let has_override = args.managers.is_some()
        || args.pinned_packages.is_some()
        || args.min_release_age_days.is_some();

    let included_managers = validate_non_empty_string_list(
        args.managers,
        "managers",
        TOOL_PLAN_UNIVERSAL_UPGRADE,
        MAX_PACKAGE_LIST_ITEMS,
    )?;
    let pinned_packages = validate_non_empty_string_list(
        args.pinned_packages,
        "pinned_packages",
        TOOL_PLAN_UNIVERSAL_UPGRADE,
        MAX_PACKAGE_LIST_ITEMS,
    )?;
    let min_release_age_days = match args.min_release_age_days {
        None => 0,
        Some(v) if v >= 0 => u32::try_from(v).map_err(|_| {
            McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_PLAN_UNIVERSAL_UPGRADE}: 'min_release_age_days' is out of range"
            ))
        })?,
        Some(_) => {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_PLAN_UNIVERSAL_UPGRADE}: 'min_release_age_days' must be at least 0"
            )));
        }
    };

    let policy_override = has_override.then_some(UpgradePolicy {
        pinned_packages,
        min_release_age_days,
        pre_upgrade_snapshot: false,
        included_managers,
        excluded_managers: Vec::new(),
        skipped_versions: Default::default(),
        include_skipped: false,
    });

    // Strictly read-only preview: NEVER dispatches ApplyUniversalUpgrade.
    let events = run_command(
        backend,
        CoreCommand::PlanUniversalUpgrade { policy_override },
        cancel,
    )
    .await?;
    let plan: UpgradePlan = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::UniversalUpgradePlanReady(plan) => Some(*plan),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("UniversalUpgradePlanReady"))?;

    Ok(CallToolResult::ok_json(&plan)?)
}

async fn handle_export_machine_bundle(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    // Strictly in-memory MCP response: NEVER passes out_path: Some(_).
    run_empty_command_json::<MachineBundle, _>(
        arguments,
        backend,
        cancel,
        TOOL_EXPORT_MACHINE_BUNDLE,
        CoreCommand::ExportMachineBundle { out_path: None },
        "MachineBundleReady",
        |ev| match ev {
            CoreEvent::MachineBundleReady { bundle, .. } => Some(*bundle),
            _ => None,
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchLostPartitionsArgs {
    source_path: String,
}

async fn handle_search_lost_partitions(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: SearchLostPartitionsArgs = parse_args(arguments, TOOL_SEARCH_LOST_PARTITIONS)?;
    if args.source_path.trim().is_empty() {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_SEARCH_LOST_PARTITIONS}: 'source_path' must not be empty"
        )));
    }
    let home = backend.paths().home;
    let source_path = validate_read_only_path_async(
        PathBuf::from(args.source_path),
        true,
        home,
        "source_path",
        TOOL_SEARCH_LOST_PARTITIONS,
        path_jail,
    )
    .await?;
    let exists = {
        let probe_path = source_path.clone();
        tokio::task::spawn_blocking(move || probe_path.exists())
            .await
            .map_err(|err| {
                McpError::Core(BroomieError::Other(format!(
                    "source path existence check task failed: {err}"
                )))
            })?
    };
    if !exists {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_SEARCH_LOST_PARTITIONS}: 'source_path' does not exist: {}",
            source_path.display()
        )));
    }

    let events = run_command_with_progress(
        backend,
        CoreCommand::SearchLostPartitions { source_path },
        cancel,
        progress,
    )
    .await?;
    let report: LostPartitionReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::LostPartitionsReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("LostPartitionsReady"))?;

    Ok(CallToolResult::ok_json(&report)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SampleProcessBandwidthArgs {
    #[serde(default)]
    top: Option<i64>,
}

async fn handle_sample_process_bandwidth(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: SampleProcessBandwidthArgs = parse_args(arguments, TOOL_SAMPLE_PROCESS_BANDWIDTH)?;
    let top = parse_positive_bounded_usize(
        args.top,
        "top",
        TOOL_SAMPLE_PROCESS_BANDWIDTH,
        MAX_PROCESS_BANDWIDTH_TOP,
    )?
    .unwrap_or(DEFAULT_PROCESS_BANDWIDTH_TOP);

    // Always zero-driver safe in MCP: never enables packet capture probes.
    let events = run_command(
        backend,
        CoreCommand::SampleProcessBandwidth {
            enable_packet_probe: Some(false),
        },
        cancel,
    )
    .await?;
    let mut snapshot: ProcessBandwidthSnapshot = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ProcessBandwidthReady(snapshot) => Some(*snapshot),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("ProcessBandwidthReady"))?;

    snapshot.processes.truncate(top);
    Ok(CallToolResult::ok_json(&snapshot)?)
}

async fn handle_sample_deep_sensors(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json::<DeepSensorsSnapshot, _>(
        arguments,
        backend,
        cancel,
        TOOL_SAMPLE_DEEP_SENSORS,
        CoreCommand::SampleDeepSensors,
        "DeepSensorsReady",
        |ev| match ev {
            CoreEvent::DeepSensorsReady(snapshot) => Some(*snapshot),
            _ => None,
        },
    )
    .await
}

async fn handle_profile_boot_time(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json::<BootProfileReport, _>(
        arguments,
        backend,
        cancel,
        TOOL_PROFILE_BOOT_TIME,
        CoreCommand::ProfileBootTime,
        "BootProfileReady",
        |ev| match ev {
            CoreEvent::BootProfileReady(report) => Some(*report),
            _ => None,
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitArgs {
    #[serde(default)]
    limit: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ListInstallTracesOutput {
    limit: usize,
    count: usize,
    traces: Vec<InstallTraceRecord>,
}

async fn handle_list_install_traces(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: LimitArgs = parse_args(arguments, TOOL_LIST_INSTALL_TRACES)?;
    let limit = parse_positive_bounded_usize(
        args.limit,
        "limit",
        TOOL_LIST_INSTALL_TRACES,
        MAX_INSTALL_TRACES_LIMIT,
    )?
    .unwrap_or(DEFAULT_INSTALL_TRACES_LIMIT);

    // Strictly read-only listing: NEVER dispatches DiffAndSaveInstallTrace or DeleteInstallTrace.
    let events = run_command(backend, CoreCommand::ListInstallTraces { limit }, cancel).await?;
    let traces: Vec<InstallTraceRecord> = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::InstallTracesReady(records) => Some(records),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("InstallTracesReady"))?;

    let output = ListInstallTracesOutput {
        limit,
        count: traces.len(),
        traces,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

#[derive(Debug, Serialize)]
struct ListVaultEntriesOutput {
    limit: usize,
    count: usize,
    entries: Vec<VaultEntryRecord>,
}

async fn handle_list_vault_entries(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: LimitArgs = parse_args(arguments, TOOL_LIST_VAULT_ENTRIES)?;
    let limit = parse_positive_bounded_usize(
        args.limit,
        "limit",
        TOOL_LIST_VAULT_ENTRIES,
        MAX_VAULT_ENTRIES_LIMIT,
    )?
    .unwrap_or(DEFAULT_VAULT_ENTRIES_LIMIT);

    // Strictly read-only listing: NEVER dispatches ProtectFileInVault, RestoreVaultEntry, or PruneVaultExpired.
    let events = run_command(backend, CoreCommand::ListVaultEntries { limit }, cancel).await?;
    let entries: Vec<VaultEntryRecord> = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::VaultEntriesReady(records) => Some(records),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("VaultEntriesReady"))?;

    let output = ListVaultEntriesOutput {
        limit,
        count: entries.len(),
        entries,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpaceReclaimedAnalyticsArgs {
    #[serde(default)]
    days: Option<i64>,
}

async fn handle_space_reclaimed_analytics(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: SpaceReclaimedAnalyticsArgs = parse_args(arguments, TOOL_SPACE_RECLAIMED_ANALYTICS)?;
    let days = parse_bounded_i64(
        args.days,
        "days",
        TOOL_SPACE_RECLAIMED_ANALYTICS,
        1,
        MAX_ANALYTICS_DAYS,
    )?
    .unwrap_or(DEFAULT_ANALYTICS_DAYS);

    let events = run_command(
        backend,
        CoreCommand::GetSpaceReclaimedAnalytics { days },
        cancel,
    )
    .await?;
    let analytics: SpaceReclaimedAnalytics = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SpaceReclaimedAnalyticsReady(analytics) => Some(*analytics),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("SpaceReclaimedAnalyticsReady"))?;

    Ok(CallToolResult::ok_json(&analytics)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct SmartCarePolicyOverrideArgs {
    enabled: bool,
    interval_hours: u64,
    defer_on_battery: bool,
    quiet_hours_start: Option<u8>,
    quiet_hours_end: Option<u8>,
    defer_when_agents_active: bool,
    low_disk_alert_free_percent: u8,
}

impl Default for SmartCarePolicyOverrideArgs {
    fn default() -> Self {
        let d = SmartCareSchedulePolicy::default();
        Self {
            enabled: d.enabled,
            interval_hours: d.interval_hours,
            defer_on_battery: d.defer_on_battery,
            quiet_hours_start: d.quiet_hours_start,
            quiet_hours_end: d.quiet_hours_end,
            defer_when_agents_active: d.defer_when_agents_active,
            low_disk_alert_free_percent: d.low_disk_alert_free_percent,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SmartCareContextArgs {
    #[serde(default)]
    policy_override: Option<SmartCarePolicyOverrideArgs>,
}

async fn handle_smart_care_context(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: SmartCareContextArgs = parse_args(arguments, TOOL_SMART_CARE_CONTEXT)?;
    let policy_override = if let Some(ov) = args.policy_override {
        if ov.interval_hours < 1 {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_SMART_CARE_CONTEXT}: 'policy_override.interval_hours' must be at least 1"
            )));
        }
        if ov.quiet_hours_start.is_some_and(|h| h > 23) {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_SMART_CARE_CONTEXT}: 'policy_override.quiet_hours_start' must be in 0..=23"
            )));
        }
        if ov.quiet_hours_end.is_some_and(|h| h > 23) {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_SMART_CARE_CONTEXT}: 'policy_override.quiet_hours_end' must be in 0..=23"
            )));
        }
        if ov.low_disk_alert_free_percent > 100 {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_SMART_CARE_CONTEXT}: 'policy_override.low_disk_alert_free_percent' must be in 0..=100"
            )));
        }
        Some(SmartCareSchedulePolicy {
            enabled: ov.enabled,
            interval_hours: ov.interval_hours,
            defer_on_battery: ov.defer_on_battery,
            quiet_hours_start: ov.quiet_hours_start,
            quiet_hours_end: ov.quiet_hours_end,
            defer_when_agents_active: ov.defer_when_agents_active,
            low_disk_alert_free_percent: ov.low_disk_alert_free_percent,
        })
    } else {
        None
    };

    let events = run_command(
        backend,
        CoreCommand::EvaluateSmartCareContext { policy_override },
        cancel,
    )
    .await?;
    let evaluation: SmartCareContextEvaluation = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartCareContextReady(eval) => Some(*eval),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("SmartCareContextReady"))?;

    Ok(CallToolResult::ok_json(&evaluation)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LintCleanerMlArgs {
    xml: String,
    #[serde(default)]
    source_label: Option<String>,
}

async fn handle_lint_cleanerml(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: LintCleanerMlArgs = parse_args(arguments, TOOL_LINT_CLEANERML)?;
    if args.xml.trim().is_empty() {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_LINT_CLEANERML}: 'xml' must not be empty"
        )));
    }
    if args.xml.len() > MAX_CLEANERML_XML_BYTES {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_LINT_CLEANERML}: 'xml' exceeds maximum allowed size of {MAX_CLEANERML_XML_BYTES} bytes"
        )));
    }
    let source_label =
        parse_optional_non_empty(args.source_label, "source_label", TOOL_LINT_CLEANERML)?
            .unwrap_or_else(|| DEFAULT_CLEANERML_SOURCE_LABEL.to_string());

    // Strictly read-only static XML parse + safety linter preview: NEVER dispatches InstallCommunityRulePack.
    let events = run_command(
        backend,
        CoreCommand::ImportCleanerMlXml {
            source_label,
            xml: args.xml,
        },
        cancel,
    )
    .await?;
    let report: CleanerMlImportReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanerMlImported(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("CleanerMlImported"))?;

    Ok(CallToolResult::ok_json(&report)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageDiskOwnershipArgs {
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    max_files: Option<i64>,
}

async fn handle_package_disk_ownership(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: PackageDiskOwnershipArgs = parse_args(arguments, TOOL_PACKAGE_DISK_OWNERSHIP)?;
    let home = backend.paths().home;
    let root = match parse_optional_non_empty(args.root, "root", TOOL_PACKAGE_DISK_OWNERSHIP)? {
        Some(raw_root) => {
            validate_read_only_path_async(
                PathBuf::from(raw_root),
                true,
                home,
                "root",
                TOOL_PACKAGE_DISK_OWNERSHIP,
                path_jail,
            )
            .await?
        }
        None => {
            validate_read_only_path_async(
                home.clone(),
                false,
                home,
                "root",
                TOOL_PACKAGE_DISK_OWNERSHIP,
                path_jail,
            )
            .await?
        }
    };
    let max_files = parse_positive_bounded_usize(
        args.max_files,
        "max_files",
        TOOL_PACKAGE_DISK_OWNERSHIP,
        MAX_PACKAGE_OWNERSHIP_MAX_FILES,
    )?
    .unwrap_or(DEFAULT_PACKAGE_OWNERSHIP_MAX_FILES);

    let events = run_command_with_progress(
        backend,
        CoreCommand::InspectPackageDiskOwnership { root, max_files },
        cancel,
        progress,
    )
    .await?;
    let report: PackageOwnershipReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PackageOwnershipReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("PackageOwnershipReady"))?;

    Ok(CallToolResult::ok_json(&report)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentUsageSummaryArgs {
    #[serde(default)]
    harness: Option<String>,
}

#[derive(Debug, Serialize)]
struct AgentUsageSummaryOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    harness_filter: Option<String>,
    #[serde(flatten)]
    report: AgentUsageReport,
}

/// Report fields that `AgentUsageReport` only provides as cross-harness aggregates
/// (no per-harness breakdown exists), so they cannot be honestly filtered by harness.
const AGENT_USAGE_CROSS_HARNESS_FIELDS: [&str; 3] =
    ["rolling_window", "by_day", "unpriced_model_count"];

/// Builds the `harness`-filtered agent usage output. Cross-harness-only aggregates are
/// replaced with `null` and listed in `unavailable_with_harness_filter` (with an
/// explanatory `harness_filter_note`) instead of mixing all-harness figures with
/// single-harness totals.
fn agent_usage_filtered_output(output: &AgentUsageSummaryOutput) -> Result<Value, McpError> {
    let mut value = serde_json::to_value(output)?;
    if let Some(obj) = value.as_object_mut() {
        for field in AGENT_USAGE_CROSS_HARNESS_FIELDS {
            obj.insert(field.to_string(), Value::Null);
        }
        obj.insert(
            "unavailable_with_harness_filter".to_string(),
            json!(AGENT_USAGE_CROSS_HARNESS_FIELDS),
        );
        obj.insert(
            "harness_filter_note".to_string(),
            Value::String(
                "rolling_window, by_day and unpriced_model_count are only computed across all harnesses and are omitted (null) when a harness filter is applied; call without 'harness' to see them.".to_string(),
            ),
        );
    }
    Ok(value)
}

async fn handle_agent_usage_summary(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: AgentUsageSummaryArgs = parse_args(arguments, TOOL_AGENT_USAGE_SUMMARY)?;
    let harness_filter =
        parse_optional_non_empty(args.harness, "harness", TOOL_AGENT_USAGE_SUMMARY)?;

    // Strictly read-only: never persists byte offsets to telemetry.db.
    let events = run_command(
        backend,
        CoreCommand::ScanAgentUsage {
            persist_offsets: false,
        },
        cancel,
    )
    .await?;
    let mut report: AgentUsageReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentUsageReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("AgentUsageReady"))?;

    if let Some(ref harness) = harness_filter {
        let needle = harness.trim();
        report
            .by_harness
            .retain(|entry| entry.harness_id.eq_ignore_ascii_case(needle));
        report
            .by_project
            .retain(|entry| entry.harness_id.eq_ignore_ascii_case(needle));
        report
            .mcp_bloat_alerts
            .retain(|alert| alert.harness_id.eq_ignore_ascii_case(needle));

        let mut input_tokens = 0_u64;
        let mut output_tokens = 0_u64;
        let mut cache_create_tokens = 0_u64;
        let mut cache_read_tokens = 0_u64;
        let mut estimated_usd = 0.0_f64;
        let mut file_count = 0_usize;

        for entry in &report.by_harness {
            input_tokens = input_tokens.saturating_add(entry.totals.input_tokens);
            output_tokens = output_tokens.saturating_add(entry.totals.output_tokens);
            cache_create_tokens =
                cache_create_tokens.saturating_add(entry.totals.cache_create_tokens);
            cache_read_tokens = cache_read_tokens.saturating_add(entry.totals.cache_read_tokens);
            estimated_usd += entry.totals.estimated_usd;
            file_count = file_count.saturating_add(entry.file_count);
        }

        let total_tokens = input_tokens
            .saturating_add(output_tokens)
            .saturating_add(cache_create_tokens)
            .saturating_add(cache_read_tokens);
        let prompt_denom = input_tokens
            .saturating_add(cache_create_tokens)
            .saturating_add(cache_read_tokens);
        let prompt_cache_hit_ratio_pct = if prompt_denom == 0 {
            0.0
        } else {
            (cache_read_tokens as f64 / prompt_denom as f64) * 100.0
        };

        report.totals = UsageTokenTotals {
            input_tokens,
            output_tokens,
            cache_create_tokens,
            cache_read_tokens,
            total_tokens,
            prompt_cache_hit_ratio_pct,
            estimated_usd,
        };
        report.files_scanned = file_count;
        report.files_cache_hit = report.files_cache_hit.min(file_count);
        report.statusline_compact =
            format!("{needle}: ${estimated_usd:.2} | {prompt_cache_hit_ratio_pct:.0}% cache");
    }

    let filtered = harness_filter.is_some();
    let output = AgentUsageSummaryOutput {
        harness_filter,
        report,
    };
    if filtered {
        return Ok(CallToolResult::ok_json(&agent_usage_filtered_output(
            &output,
        )?)?);
    }
    Ok(CallToolResult::ok_json(&output)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpSecurityAuditArgs {
    #[serde(default)]
    project_roots: Option<Vec<String>>,
}

async fn handle_mcp_security_audit(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
) -> Result<CallToolResult, McpError> {
    let args: McpSecurityAuditArgs = parse_args(arguments, TOOL_MCP_SECURITY_AUDIT)?;
    let home = backend.paths().home;
    let raw_roots = validate_non_empty_string_list(
        args.project_roots,
        "project_roots",
        TOOL_MCP_SECURITY_AUDIT,
        MAX_ROOT_LIST_ITEMS,
    )?;
    let project_roots = validate_read_only_paths_async(
        raw_roots.into_iter().map(PathBuf::from).collect(),
        true,
        home,
        "project_roots",
        TOOL_MCP_SECURITY_AUDIT,
        path_jail,
    )
    .await?;

    // Strictly offline/read-only: NEVER sets probe_live_schemas: true and NEVER exposes verify_live.
    let events = run_command(
        backend,
        CoreCommand::AuditMcpSecurity {
            probe_live_schemas: false,
            project_roots,
        },
        cancel,
    )
    .await?;
    let report: McpSecurityReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::McpSecurityAuditReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("McpSecurityAuditReady"))?;

    Ok(CallToolResult::ok_json(&report)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposeCleanupPlanArgs {
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    deletion_mode: Option<String>,
    #[serde(default)]
    summary: Option<String>,
}

#[derive(Debug, Serialize)]
struct ProposeCleanupPlanOutput {
    #[serde(flatten)]
    proposal: SignedCleanupProposal,
    /// Always `false`: MCP is strictly read-only and never writes the proposal to telemetry.db.
    persisted: bool,
    /// Always `false` while `persisted == false`: `broomie://plan/<hash>` is informational only.
    uri_resolvable: bool,
    /// Explicit handoff transport contract: callers save the JSON to a file for `broomie plan verify/apply`.
    handoff_mode: &'static str,
    apply_command_hint: String,
    verify_command_hint: String,
    handoff_note: String,
}

/// Placeholder file name used in proposal hand-off hints.
const PROPOSAL_FILE_PLACEHOLDER: &str = "<proposal.json>";

async fn handle_propose_cleanup_plan(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: ProposeCleanupPlanArgs = parse_args(arguments, TOOL_PROPOSE_CLEANUP_PLAN)?;

    let (profile, filter) =
        parse_scan_profile_and_filter(args.profile.as_deref(), TOOL_PROPOSE_CLEANUP_PLAN)?;

    let deletion_mode = match args.deletion_mode.as_deref() {
        None | Some("trash") => DeletionMode::Trash,
        Some("dry_run") => DeletionMode::DryRun,
        Some(other) => {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_PROPOSE_CLEANUP_PLAN}: disallowed deletion_mode '{other}'; only 'trash' and 'dry_run' are permitted from MCP"
            )));
        }
    };

    let summary = parse_optional_non_empty(args.summary, "summary", TOOL_PROPOSE_CLEANUP_PLAN)?
        .unwrap_or_default();

    // Strictly read-only proposal handoff: never writes disk, proposal.key, or telemetry.db.
    // Standard profiles invoke ProposeSignedCleanupPlan(persist: false); filtered profiles (e.g. "privacy")
    // compose GenerateCleanupPlan(filter) + build_signed_cleanup_proposal in memory without disk mutation.
    let proposal: SignedCleanupProposal = if filter.is_some() {
        let events = run_command_with_progress(
            backend,
            CoreCommand::GenerateCleanupPlan {
                profile,
                deletion_mode,
                filter,
            },
            cancel,
            progress,
        )
        .await?;
        let plan: CleanupPlan = events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::CleanupPlanReady(plan) => Some(*plan),
                _ => None,
            })
            .ok_or(McpError::MissingEvent("CleanupPlanReady"))?;
        let summary_text = if summary.trim().is_empty() {
            format!(
                "Proposed {:?} privacy cleanup of {} item(s) ({} bytes)",
                deletion_mode,
                plan.items.len(),
                plan.selected_bytes
            )
        } else {
            summary
        };
        build_signed_cleanup_proposal(
            &backend.paths(),
            plan,
            deletion_mode,
            "broomie_mcp",
            summary_text,
            PROPOSAL_DEFAULT_TTL_SECS,
        )?
    } else {
        let events = run_command_with_progress(
            backend,
            CoreCommand::ProposeSignedCleanupPlan {
                profile,
                deletion_mode,
                summary,
                persist: false,
            },
            cancel,
            progress,
        )
        .await?;
        events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::SignedCleanupProposalReady(proposal) => Some(*proposal),
                _ => None,
            })
            .ok_or(McpError::MissingEvent("SignedCleanupProposalReady"))?
    };

    // The proposal is NOT persisted (persist: false), so `broomie plan apply <uri>` can never
    // resolve it. Hand off via the file-based flow: the CLI accepts the serialized
    // SignedCleanupProposal JSON positionally and re-verifies it against proposal.key +
    // SafetyGuard before applying.
    let apply_command_hint = format!("broomie plan apply {PROPOSAL_FILE_PLACEHOLDER}");
    let verify_command_hint = format!("broomie plan verify {PROPOSAL_FILE_PLACEHOLDER}");
    let handoff_note = format!(
        "Proposal {uri} was not persisted (MCP is strictly read-only; uri_resolvable: false, handoff_mode: \"file\") and cannot be resolved or applied by URI. \
         Save this JSON object verbatim to a file (e.g. {PROPOSAL_FILE_PLACEHOLDER}), review and verify it with \
         `{verify_command_hint}`, then a human may apply it with `{apply_command_hint}` \
         (add `--dry-run` to preview). Apply refuses proposals that do not verify.",
        uri = proposal.uri,
    );
    let output = ProposeCleanupPlanOutput {
        proposal,
        persisted: false,
        uri_resolvable: false,
        handoff_mode: "file",
        apply_command_hint,
        verify_command_hint,
        handoff_note,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileLocksArgs {
    target_paths: Vec<String>,
}

async fn handle_file_locks(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
) -> Result<CallToolResult, McpError> {
    let args: FileLocksArgs = parse_args(arguments, TOOL_FILE_LOCKS)?;
    if args.target_paths.is_empty() {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_FILE_LOCKS}: 'target_paths' must contain at least 1 path"
        )));
    }
    if args.target_paths.len() > MAX_FILE_LOCK_TARGET_PATHS {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_FILE_LOCKS}: 'target_paths' exceeds maximum of {MAX_FILE_LOCK_TARGET_PATHS} paths"
        )));
    }

    let home = backend.paths().home;
    let mut raw_target_paths = Vec::with_capacity(args.target_paths.len());
    for raw in args.target_paths {
        if raw.trim().is_empty() {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_FILE_LOCKS}: 'target_paths' entries must not be empty"
            )));
        }
        raw_target_paths.push(PathBuf::from(raw));
    }
    let target_paths = validate_read_only_paths_async(
        raw_target_paths,
        true,
        home,
        "target_paths",
        TOOL_FILE_LOCKS,
        path_jail,
    )
    .await?;

    // Strictly read-only user-space lock inspection (RealCoreBackend skips helper IPC when read_only == true).
    let events = run_command(
        backend,
        CoreCommand::InspectFileLocks { target_paths },
        cancel,
    )
    .await?;
    let report: FileLockReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::FileLocksReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("FileLocksReady"))?;

    Ok(CallToolResult::ok_json(&report)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkTimelineSummaryArgs {
    #[serde(default)]
    since_hours: Option<i64>,
    #[serde(default)]
    bucket_secs: Option<i64>,
    #[serde(default)]
    process_filter: Option<String>,
    #[serde(default)]
    country_filter: Option<String>,
}

#[derive(Debug, Serialize)]
struct NetworkTimelineSummaryOutput {
    #[serde(flatten)]
    timeline: NetworkTimelineReport,
    anomaly_count: usize,
    anomalies: Vec<NetworkAnomalyAlert>,
}

async fn handle_network_timeline_summary(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: NetworkTimelineSummaryArgs = parse_args(arguments, TOOL_NETWORK_TIMELINE_SUMMARY)?;
    let since_hours = parse_bounded_i64(
        args.since_hours,
        "since_hours",
        TOOL_NETWORK_TIMELINE_SUMMARY,
        1,
        MAX_NETWORK_TIMELINE_HOURS,
    )?
    .unwrap_or(DEFAULT_NETWORK_TIMELINE_HOURS);
    let bucket_secs = parse_bounded_i64(
        args.bucket_secs,
        "bucket_secs",
        TOOL_NETWORK_TIMELINE_SUMMARY,
        MIN_NETWORK_BUCKET_SECS,
        MAX_NETWORK_BUCKET_SECS,
    )?
    .map_or(DEFAULT_NETWORK_BUCKET_SECS, |v| v as u32);
    let process_filter = parse_optional_non_empty(
        args.process_filter,
        "process_filter",
        TOOL_NETWORK_TIMELINE_SUMMARY,
    )?;
    let country_filter = parse_optional_non_empty(
        args.country_filter,
        "country_filter",
        TOOL_NETWORK_TIMELINE_SUMMARY,
    )?;

    let timeline_fut = async {
        let events = run_command(
            backend,
            CoreCommand::SampleNetworkTimeline {
                since_hours,
                bucket_secs,
                process_filter,
                country_filter,
            },
            cancel.clone(),
        )
        .await?;
        events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::NetworkTimelineReady(report) => Some(*report),
                _ => None,
            })
            .ok_or(McpError::MissingEvent("NetworkTimelineReady"))
    };

    let anomalies_fut = async {
        let events =
            run_command(backend, CoreCommand::SampleNetworkAnomalies, cancel.clone()).await?;
        events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::NetworkAnomaliesReady(alerts) => Some(alerts),
                _ => None,
            })
            .ok_or(McpError::MissingEvent("NetworkAnomaliesReady"))
    };

    let (timeline, anomalies) = tokio::try_join!(timeline_fut, anomalies_fut)?;
    let output = NetworkTimelineSummaryOutput {
        timeline,
        anomaly_count: anomalies.len(),
        anomalies,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantineListArgs {
    #[serde(default)]
    status_filter: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

#[derive(Debug, Serialize)]
struct QuarantineListOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    status_filter: Option<String>,
    limit: usize,
    count: usize,
    entries: Vec<QuarantineEntryRecord>,
}

async fn handle_quarantine_list(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: QuarantineListArgs = parse_args(arguments, TOOL_QUARANTINE_LIST)?;
    let status_filter = match args.status_filter {
        None => None,
        Some(raw) => match raw.trim() {
            "quarantined" | "restored" | "purged" => Some(raw.trim().to_string()),
            other => {
                return Err(McpError::InvalidParams(format!(
                    "Invalid arguments for {TOOL_QUARANTINE_LIST}: invalid 'status_filter' '{other}'; expected 'quarantined', 'restored', or 'purged'"
                )));
            }
        },
    };
    let limit = parse_positive_bounded_usize(
        args.limit,
        "limit",
        TOOL_QUARANTINE_LIST,
        MAX_QUARANTINE_LIST_LIMIT,
    )?
    .unwrap_or(DEFAULT_QUARANTINE_LIST_LIMIT);

    // Strictly read-only metadata listing: NEVER dispatches QuarantineFile, RestoreQuarantinedFile, or PurgeQuarantinedFile.
    let events = run_command(
        backend,
        CoreCommand::ListQuarantineEntries {
            status_filter: status_filter.clone(),
            limit,
        },
        cancel,
    )
    .await?;
    let entries: Vec<QuarantineEntryRecord> = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::QuarantineEntriesReady(entries) => Some(entries),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("QuarantineEntriesReady"))?;

    let output = QuarantineListOutput {
        status_filter,
        limit,
        count: entries.len(),
        entries,
    };
    Ok(CallToolResult::ok_json(&output)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanDiskTreeArgs {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    max_depth: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ScanDiskTreeOutput {
    root: PathBuf,
    max_depth: usize,
    tree: DiskTreeNode,
    extras: Option<DiskTreeScanExtras>,
}

async fn handle_scan_disk_tree(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: ScanDiskTreeArgs = parse_args(arguments, TOOL_SCAN_DISK_TREE)?;
    let root = resolve_scan_root(args.path, backend, TOOL_SCAN_DISK_TREE, path_jail).await?;
    let max_depth = parse_positive_bounded_usize(
        args.max_depth,
        "max_depth",
        TOOL_SCAN_DISK_TREE,
        MAX_DISK_TREE_DEPTH as u64,
    )?
    .unwrap_or(DEFAULT_DISK_TREE_MAX_DEPTH);

    let events = run_command_with_progress(
        backend,
        CoreCommand::ScanDisk {
            root: root.clone(),
            max_depth: Some(max_depth),
        },
        cancel,
        progress,
    )
    .await?;

    let mut tree: Option<DiskTreeNode> = None;
    let mut extras: Option<DiskTreeScanExtras> = None;
    for ev in events {
        match ev {
            CoreEvent::DiskTreeReady(t) => tree = Some(t),
            CoreEvent::DiskTreeExtrasReady(ex) => extras = Some(ex),
            _ => {}
        }
    }
    let tree = tree.ok_or(McpError::MissingEvent("DiskTreeReady"))?;

    Ok(CallToolResult::ok_json(&ScanDiskTreeOutput {
        root,
        max_depth,
        tree,
        extras,
    })?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindExactDuplicatesArgs {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    min_size_bytes: Option<i64>,
    #[serde(default)]
    include_empty_broken: Option<bool>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct FindExactDuplicatesOutput {
    #[serde(flatten)]
    duplicates: DuplicateReport,
    hygiene: HygieneScanReport,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_find_exact_duplicates(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
    progress: Option<&McpProgressSink>,
) -> Result<CallToolResult, McpError> {
    let args: FindExactDuplicatesArgs = parse_args(arguments, TOOL_FIND_EXACT_DUPLICATES)?;
    let root = resolve_scan_root(args.path, backend, TOOL_FIND_EXACT_DUPLICATES, path_jail).await?;
    let min_size_bytes = parse_bounded_i64(
        args.min_size_bytes,
        "min_size_bytes",
        TOOL_FIND_EXACT_DUPLICATES,
        1,
        MAX_EXACT_DUP_MIN_BYTES,
    )?
    .map_or(DEFAULT_EXACT_DUP_MIN_BYTES, |v| v as u64);
    let include_empty_broken = args.include_empty_broken.unwrap_or(false);
    let (limit, offset) =
        parse_pagination_args(args.limit, args.offset, TOOL_FIND_EXACT_DUPLICATES)?;

    let events = run_command_with_progress(
        backend,
        CoreCommand::FindDuplicates {
            root,
            min_size_bytes,
            include_empty_broken,
        },
        cancel,
        progress,
    )
    .await?;

    let (mut duplicates, hygiene) = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DuplicatesReady {
                duplicates,
                hygiene,
            } => Some((duplicates, hygiene)),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("DuplicatesReady"))?;

    let all_groups = std::mem::take(&mut duplicates.groups);
    let (groups, total, has_more) = paginate_vec(all_groups, offset, limit);
    duplicates.groups = groups;

    Ok(CallToolResult::ok_json(&FindExactDuplicatesOutput {
        duplicates,
        hygiene,
        total,
        has_more,
        offset,
        limit,
    })?)
}

#[derive(Debug, Serialize)]
struct ListAppsOutput {
    app_count: usize,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
    apps: Vec<InstalledApp>,
}

async fn handle_list_apps(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: PaginationArgs = parse_args(arguments, TOOL_LIST_APPS)?;
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_LIST_APPS)?;

    let events = run_command(backend, CoreCommand::ListInstalledApps, cancel).await?;
    let all_apps = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::UninstallerReady { apps, .. } => Some(apps),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("UninstallerReady"))?;

    let (apps, total, has_more) = paginate_vec(all_apps, offset, limit);
    Ok(CallToolResult::ok_json(&ListAppsOutput {
        app_count: apps.len(),
        total,
        has_more,
        offset,
        limit,
        apps,
    })?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CausalForensicsArgs {
    #[serde(default)]
    since_hours: Option<i64>,
}

async fn handle_causal_forensics(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: CausalForensicsArgs = parse_args(arguments, TOOL_CAUSAL_FORENSICS)?;
    let since_hours = parse_bounded_i64(
        args.since_hours,
        "since_hours",
        TOOL_CAUSAL_FORENSICS,
        1,
        MAX_CAUSAL_FORENSICS_HOURS,
    )?
    .unwrap_or(DEFAULT_CAUSAL_FORENSICS_HOURS);

    let events = run_command(
        backend,
        CoreCommand::BuildCausalForensicsGraph { since_hours },
        cancel,
    )
    .await?;
    let graph: CausalForensicsGraph = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CausalForensicsReady(graph) => Some(*graph),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("CausalForensicsReady"))?;

    Ok(CallToolResult::ok_json(&graph)?)
}

#[derive(Debug, Serialize)]
struct AgentFlightSessionsOutput {
    count: usize,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
    sessions: Vec<AgentFlightSessionSummary>,
}

async fn handle_agent_flight_sessions(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: PaginationArgs = parse_args(arguments, TOOL_AGENT_FLIGHT_SESSIONS)?;
    let limit = parse_positive_bounded_usize(
        args.limit,
        "limit",
        TOOL_AGENT_FLIGHT_SESSIONS,
        MAX_FLIGHT_SESSIONS_LIMIT,
    )?
    .unwrap_or(DEFAULT_FLIGHT_SESSIONS_LIMIT);
    let offset = parse_non_negative_usize(args.offset, "offset", TOOL_AGENT_FLIGHT_SESSIONS)?;
    if offset >= MAX_FLIGHT_SESSIONS_LIMIT as usize {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_AGENT_FLIGHT_SESSIONS}: 'offset' must be less than {MAX_FLIGHT_SESSIONS_LIMIT}"
        )));
    }
    let fetch_limit =
        (MAX_FLIGHT_SESSIONS_LIMIT as usize).min(offset.saturating_add(limit).saturating_add(1));

    let events = run_command(
        backend,
        CoreCommand::ListAgentFlightSessions { limit: fetch_limit },
        cancel,
    )
    .await?;
    let all_sessions = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AgentFlightSessionsReady(sessions) => Some(sessions),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("AgentFlightSessionsReady"))?;

    let (sessions, total, has_more) = paginate_vec(all_sessions, offset, limit);
    Ok(CallToolResult::ok_json(&AgentFlightSessionsOutput {
        count: sessions.len(),
        total,
        has_more,
        offset,
        limit,
        sessions,
    })?)
}

async fn handle_mcp_firewall(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json::<McpFirewallReport, _>(
        arguments,
        backend,
        cancel,
        TOOL_MCP_FIREWALL,
        CoreCommand::SampleMcpFirewall,
        "McpFirewallReady",
        |ev| match ev {
            CoreEvent::McpFirewallReady(report) => Some(*report),
            _ => None,
        },
    )
    .await
}

#[derive(Debug, Serialize)]
struct HelperStatusOutput {
    opt_in_enabled: bool,
    mcp_isolated: bool,
    connected: bool,
    service_name: &'static str,
    read_only_backend: bool,
    note: &'static str,
}

async fn handle_helper_status(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
) -> Result<CallToolResult, McpError> {
    let _: EmptyArgs = parse_args(arguments, TOOL_HELPER_STATUS)?;
    let cfg = backend.config();
    let profile = backend.profile();
    let service_name = match profile.os {
        broomie_core::platform::OsKind::Linux(_) => "broomie-helper.service",
        broomie_core::platform::OsKind::MacOs { .. } => "dev.broomie.helper",
        broomie_core::platform::OsKind::Windows { .. } => "BroomieHelper",
    };
    let note = if cfg.helper_opt_in_enabled {
        "Helper opt-in is enabled in config, but broomie-mcp never connects to broomie-helper sockets in read-only mode."
    } else {
        "Helper opt-in is disabled in config and broomie-mcp never connects to broomie-helper sockets."
    };

    Ok(CallToolResult::ok_json(&HelperStatusOutput {
        opt_in_enabled: cfg.helper_opt_in_enabled,
        mcp_isolated: true,
        connected: false,
        service_name,
        read_only_backend: backend.is_read_only(),
        note,
    })?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SmartStoryArgs {
    #[serde(default)]
    device_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct SmartStoryOutput {
    story_count: usize,
    stories: Vec<SmartStoryReport>,
}

async fn handle_smart_story(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: SmartStoryArgs = parse_args(arguments, TOOL_SMART_STORY)?;
    let device_id = parse_optional_non_empty(args.device_id, "device_id", TOOL_SMART_STORY)?;

    // Strictly read-only: NEVER permits run_benchmark: true or benchmark_dir writes.
    let events = run_command(
        backend,
        CoreCommand::ProbeSmartStoryAndBenchmark {
            device_id,
            run_benchmark: false,
            benchmark_dir: None,
        },
        cancel,
    )
    .await?;

    let stories = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartStoryAndBenchmarkReady { stories, .. } => Some(stories),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("SmartStoryAndBenchmarkReady"))?;

    Ok(CallToolResult::ok_json(&SmartStoryOutput {
        story_count: stories.len(),
        stories,
    })?)
}

#[derive(Debug, Serialize)]
struct ListAuditLogsOutput {
    count: usize,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
    entries: Vec<AuditRecord>,
}

async fn handle_list_audit_logs(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: PaginationArgs = parse_args(arguments, TOOL_LIST_AUDIT_LOGS)?;
    let limit = parse_positive_bounded_usize(
        args.limit,
        "limit",
        TOOL_LIST_AUDIT_LOGS,
        MAX_PAGINATION_LIMIT,
    )?
    .unwrap_or(DEFAULT_AUDIT_LOGS_LIMIT);
    let offset = parse_non_negative_usize(args.offset, "offset", TOOL_LIST_AUDIT_LOGS)?;
    let fetch_limit = offset.saturating_add(limit).saturating_add(1);

    let events = run_command(
        backend,
        CoreCommand::ListAuditLogs { limit: fetch_limit },
        cancel,
    )
    .await?;
    let mut all_entries = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AuditLogsReady(entries) => Some(entries),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("AuditLogsReady"))?;

    for entry in &mut all_entries {
        if let Some(ref mut err_msg) = entry.error_msg {
            *err_msg = broomie_core::redact_diagnostic_text(err_msg, true);
        }
    }

    let (entries, total, has_more) = paginate_vec(all_entries, offset, limit);
    Ok(CallToolResult::ok_json(&ListAuditLogsOutput {
        count: entries.len(),
        total,
        has_more,
        offset,
        limit,
        entries,
    })?)
}

async fn handle_verify_audit_chain(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json::<AuditChainVerificationReport, _>(
        arguments,
        backend,
        cancel,
        TOOL_VERIFY_AUDIT_CHAIN,
        CoreCommand::VerifyAuditChain,
        "AuditChainVerified",
        |ev| match ev {
            CoreEvent::AuditChainVerified(report) => Some(report),
            _ => None,
        },
    )
    .await
}

async fn handle_backup_health(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json::<BackupHealthReport, _>(
        arguments,
        backend,
        cancel,
        TOOL_BACKUP_HEALTH,
        CoreCommand::AuditBackups,
        "BackupsAudited",
        |ev| match ev {
            CoreEvent::BackupsAudited(report) => Some(*report),
            _ => None,
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GgufVramAdvisorArgs {
    limit: Option<i64>,
    offset: Option<i64>,
    context_length: Option<u64>,
    kv_cache_quant: Option<String>,
    parallel_slots: Option<u64>,
    model_path: Option<String>,
}

#[derive(Debug, Serialize)]
struct GgufVramAdvisorOutput {
    #[serde(flatten)]
    report: AiModelsVramReport,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_gguf_vram_advisor(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
) -> Result<CallToolResult, McpError> {
    let args: GgufVramAdvisorArgs = parse_args(arguments, TOOL_GGUF_VRAM_ADVISOR)?;
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_GGUF_VRAM_ADVISOR)?;
    let kv_cache_quant = match args.kv_cache_quant.as_deref() {
        Some(raw) => broomie_core::cleaners::KvCacheQuant::parse(raw).ok_or_else(|| {
            McpError::InvalidParams(format!(
                "invalid kv_cache_quant '{raw}' (expected fp16, q8_0, or q4_0)"
            ))
        })?,
        None => broomie_core::cleaners::KvCacheQuant::Fp16,
    };
    let parallel_slots = args.parallel_slots.unwrap_or(1).clamp(1, 64);
    let model_path = match args.model_path.as_deref() {
        Some(raw) => {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/"));
            Some(
                validate_read_only_path_async(
                    PathBuf::from(raw),
                    false,
                    home,
                    "model_path",
                    TOOL_GGUF_VRAM_ADVISOR,
                    path_jail,
                )
                .await?,
            )
        }
        None => None,
    };

    let cmd = if args.context_length.is_none()
        && args.kv_cache_quant.is_none()
        && args.parallel_slots.is_none()
        && model_path.is_none()
    {
        CoreCommand::AssessAiModelsVramFit
    } else {
        CoreCommand::AssessAiModelsVramFitWithOptions {
            options: broomie_core::cleaners::VramCalculationOptions {
                context_length: args.context_length,
                kv_cache_quant,
                parallel_slots,
            },
            model_path,
        }
    };

    let events = run_command(backend, cmd, cancel).await?;
    let mut report: AiModelsVramReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AiModelsVramAssessed(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("AiModelsVramAssessed"))?;

    let all_assessments = std::mem::take(&mut report.assessments);
    let (assessments, total, has_more) = paginate_vec(all_assessments, offset, limit);
    report.assessments = assessments;

    Ok(CallToolResult::ok_json(&GgufVramAdvisorOutput {
        report,
        total,
        has_more,
        offset,
        limit,
    })?)
}

async fn handle_agent_quotas(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json::<AgentQuotaReport, _>(
        arguments,
        backend,
        cancel,
        TOOL_AGENT_QUOTAS,
        CoreCommand::EvaluateAgentQuotas,
        "AgentQuotasEvaluated",
        |ev| match ev {
            CoreEvent::AgentQuotasEvaluated(report) => Some(*report),
            _ => None,
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForecastDiskArgs {
    #[serde(default)]
    mount: Option<String>,
    #[serde(default)]
    lookback_days: Option<i64>,
}

async fn handle_forecast_disk(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: ForecastDiskArgs = parse_args(arguments, TOOL_FORECAST_DISK)?;
    let mount = parse_optional_non_empty(args.mount, "mount", TOOL_FORECAST_DISK)?;
    if let Some(ref m) = mount
        && m.contains('\0')
    {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_FORECAST_DISK}: 'mount' contains invalid NUL byte"
        )));
    }
    let lookback_days = parse_bounded_i64(
        args.lookback_days,
        "lookback_days",
        TOOL_FORECAST_DISK,
        1,
        365,
    )?
    .map(|v| v as u32);

    let events = run_command(
        backend,
        CoreCommand::ForecastDiskExhaustion {
            mount,
            lookback_days,
        },
        cancel,
    )
    .await?;
    let report: DiskForecastReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DiskForecastReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("DiskForecastReady"))?;
    Ok(CallToolResult::ok_json(&report)?)
}

async fn handle_pool_health(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json::<PoolHealthReport, _>(
        arguments,
        backend,
        cancel,
        TOOL_POOL_HEALTH,
        CoreCommand::InspectStoragePools,
        "StoragePoolsInspected",
        |ev| match ev {
            CoreEvent::StoragePoolsInspected(report) => Some(*report),
            _ => None,
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FleetStatusArgs {
    #[serde(default)]
    inventory_path: Option<String>,
    #[serde(default)]
    tag: Option<String>,
}

async fn handle_fleet_status(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
) -> Result<CallToolResult, McpError> {
    let args: FleetStatusArgs = parse_args(arguments, TOOL_FLEET_STATUS)?;
    let home = backend.paths().home;
    let inventory_path =
        match parse_optional_non_empty(args.inventory_path, "inventory_path", TOOL_FLEET_STATUS)? {
            Some(raw) => Some(
                validate_read_only_path_async(
                    PathBuf::from(raw),
                    true,
                    home,
                    "inventory_path",
                    TOOL_FLEET_STATUS,
                    path_jail,
                )
                .await?,
            ),
            None => None,
        };
    let tag = parse_optional_non_empty(args.tag, "tag", TOOL_FLEET_STATUS)?;

    let events = run_command(
        backend,
        CoreCommand::RunFleetStatus {
            inventory_path,
            tag,
        },
        cancel,
    )
    .await?;
    let report: FleetStatusReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::FleetStatusReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("FleetStatusReady"))?;
    Ok(CallToolResult::ok_json(&report)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyValidateArgs {
    path: String,
    #[serde(default)]
    repo_root: Option<String>,
}

async fn handle_policy_validate(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
) -> Result<CallToolResult, McpError> {
    let args: PolicyValidateArgs = parse_args(arguments, TOOL_POLICY_VALIDATE)?;
    if args.path.trim().is_empty() {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_POLICY_VALIDATE}: 'path' must not be empty"
        )));
    }
    let home = backend.paths().home;
    let path = validate_read_only_path_async(
        PathBuf::from(args.path),
        true,
        home.clone(),
        "path",
        TOOL_POLICY_VALIDATE,
        path_jail,
    )
    .await?;
    let repo_root =
        match parse_optional_non_empty(args.repo_root, "repo_root", TOOL_POLICY_VALIDATE)? {
            Some(raw) => Some(
                validate_read_only_path_async(
                    PathBuf::from(raw),
                    true,
                    home,
                    "repo_root",
                    TOOL_POLICY_VALIDATE,
                    path_jail,
                )
                .await?,
            ),
            None => None,
        };

    let events = run_command(
        backend,
        CoreCommand::ValidatePolicyCode { path, repo_root },
        cancel,
    )
    .await?;
    let report: PolicyValidationReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PolicyCodeValidated(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("PolicyCodeValidated"))?;
    Ok(CallToolResult::ok_json(&report)?)
}

async fn handle_nix_gcroots(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json::<NixGcRootPinReport, _>(
        arguments,
        backend,
        cancel,
        TOOL_NIX_GCROOTS,
        CoreCommand::InspectNixGcRoots,
        "NixGcRootsInspected",
        |ev| match ev {
            CoreEvent::NixGcRootsInspected(report) => Some(*report),
            _ => None,
        },
    )
    .await
}

async fn handle_list_policy_envelopes(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json::<PolicyEnvelopeListReport, _>(
        arguments,
        backend,
        cancel,
        TOOL_LIST_POLICY_ENVELOPES,
        CoreCommand::InspectPolicyEnvelopes,
        "PolicyEnvelopesListed",
        |ev| match ev {
            CoreEvent::PolicyEnvelopesListed(report) => Some(*report),
            _ => None,
        },
    )
    .await
}

#[derive(Debug, Serialize)]
struct ListStartupOutput {
    entries: Vec<StartupEntry>,
    enabled_count: usize,
    disabled_count: usize,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_list_startup(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: PaginationArgs = parse_args(arguments, TOOL_LIST_STARTUP)?;
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_LIST_STARTUP)?;
    let events = run_command(backend, CoreCommand::ListStartup, cancel).await?;
    let all_entries = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::StartupListReady(entries) => Some(entries),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("StartupListReady"))?;
    let enabled_count = all_entries.iter().filter(|e| e.enabled).count();
    let disabled_count = all_entries.len().saturating_sub(enabled_count);
    let (entries, total, has_more) = paginate_vec(all_entries, offset, limit);
    let out = ListStartupOutput {
        entries,
        enabled_count,
        disabled_count,
        total,
        has_more,
        offset,
        limit,
    };
    Ok(CallToolResult::ok_json(&out)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SampleSocketsArgs {
    #[serde(default)]
    include_network_context: Option<bool>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct SampleSocketsOutput {
    connections: Vec<SocketConnectionRow>,
    listening_ports: Vec<ListeningPortEntry>,
    network_context: Option<NetworkContextSnapshot>,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_sample_sockets(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: SampleSocketsArgs = parse_args(arguments, TOOL_SAMPLE_SOCKETS)?;
    let include_ctx = args.include_network_context.unwrap_or(true);
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_SAMPLE_SOCKETS)?;

    let sock_events =
        run_command(backend, CoreCommand::SampleSocketInspection, cancel.clone()).await?;
    let snapshot: SocketInspectionSnapshot = sock_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SocketInspectionReady(snap) => Some(*snap),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("SocketInspectionReady"))?;

    let network_context = if include_ctx {
        let ctx_events = run_command(backend, CoreCommand::SampleNetworkContext, cancel).await?;
        let ctx = ctx_events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::NetworkContextReady(ctx) => Some(*ctx),
                _ => None,
            })
            .ok_or(McpError::MissingEvent("NetworkContextReady"))?;
        Some(ctx)
    } else {
        None
    };

    let (connections, total, has_more) = paginate_vec(snapshot.connections, offset, limit);
    let out = SampleSocketsOutput {
        connections,
        listening_ports: snapshot.listening_ports,
        network_context,
        total,
        has_more,
        offset,
        limit,
    };
    Ok(CallToolResult::ok_json(&out)?)
}

#[derive(Debug, Serialize)]
struct SampleSleepBlockersOutput {
    blockers: Vec<SleepBlockerEntry>,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_sample_sleep_blockers(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: PaginationArgs = parse_args(arguments, TOOL_SAMPLE_SLEEP_BLOCKERS)?;
    let (limit, offset) =
        parse_pagination_args(args.limit, args.offset, TOOL_SAMPLE_SLEEP_BLOCKERS)?;
    let events = run_command(backend, CoreCommand::SampleSleepBlockers, cancel).await?;
    let all_blockers = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SleepBlockersReady(blockers) => Some(blockers),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("SleepBlockersReady"))?;
    let (blockers, total, has_more) = paginate_vec(all_blockers, offset, limit);
    let out = SampleSleepBlockersOutput {
        blockers,
        total,
        has_more,
        offset,
        limit,
    };
    Ok(CallToolResult::ok_json(&out)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectProcessArgs {
    pid: i64,
}

async fn handle_inspect_process(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: InspectProcessArgs = parse_args(arguments, TOOL_INSPECT_PROCESS)?;
    if args.pid < 1 || args.pid > i64::from(u32::MAX) {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_INSPECT_PROCESS}: 'pid' must be between 1 and {} (got {})",
            u32::MAX,
            args.pid
        )));
    }
    let pid = args.pid as u32;
    let events = run_command(backend, CoreCommand::InspectProcessDetail { pid }, cancel).await?;
    let detail: ProcessDetailSnapshot = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ProcessDetailReady(detail) => Some(*detail),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("ProcessDetailReady"))?;
    Ok(CallToolResult::ok_json(&detail)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainEntityArgs {
    kind: String,
    identifier: String,
    #[serde(default)]
    detail: Option<String>,
}

async fn handle_explain_entity(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: ExplainEntityArgs = parse_args(arguments, TOOL_EXPLAIN_ENTITY)?;
    let kind = match args.kind.trim().to_ascii_lowercase().as_str() {
        "process" => ExplainerKind::Process,
        "persistence" => ExplainerKind::Persistence,
        "cleaner" => ExplainerKind::Cleaner,
        other => {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_EXPLAIN_ENTITY}: 'kind' must be 'process', 'persistence', or 'cleaner' (got '{other}')"
            )));
        }
    };
    let identifier = args.identifier.trim().to_string();
    if identifier.is_empty() || identifier.len() > 512 {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_EXPLAIN_ENTITY}: 'identifier' must be 1..=512 characters"
        )));
    }
    let detail = match args.detail {
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if trimmed.len() > 1024 {
                return Err(McpError::InvalidParams(format!(
                    "Invalid arguments for {TOOL_EXPLAIN_ENTITY}: 'detail' must be <= 1024 characters"
                )));
            }
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        None => None,
    };

    let events = run_command(
        backend,
        CoreCommand::ExplainEntity {
            kind,
            identifier,
            detail,
            use_ai_fallback: false,
        },
        cancel,
    )
    .await?;
    let explanation: PlainEnglishExplanation = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::EntityExplained(expl) => Some(*expl),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("EntityExplained"))?;
    if explanation.used_network {
        return Err(McpError::Core(BroomieError::Other(
            "MCP offline explainer violated zero-network invariant".to_string(),
        )));
    }
    Ok(CallToolResult::ok_json(&explanation)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanPupArgs {
    #[serde(default)]
    custom_roots: Option<Vec<String>>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ScanPupOutput {
    scanned_hotspots: Vec<PathBuf>,
    scanned_files: u64,
    scanned_extensions: usize,
    rules_loaded: usize,
    cancelled: bool,
    findings: Vec<PupFinding>,
    total: usize,
    has_more: bool,
    offset: usize,
    limit: usize,
}

async fn handle_scan_pup(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
) -> Result<CallToolResult, McpError> {
    let args: ScanPupArgs = parse_args(arguments, TOOL_SCAN_PUP)?;
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_SCAN_PUP)?;
    let home = backend.paths().home;
    let custom_roots = match args.custom_roots {
        Some(raw_roots) => {
            if raw_roots.len() > MAX_ROOT_LIST_ITEMS {
                return Err(McpError::InvalidParams(format!(
                    "Invalid arguments for {TOOL_SCAN_PUP}: 'custom_roots' exceeds maximum of {MAX_ROOT_LIST_ITEMS} items"
                )));
            }
            let mut trimmed_roots = Vec::with_capacity(raw_roots.len());
            for raw in raw_roots {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(McpError::InvalidParams(format!(
                        "Invalid arguments for {TOOL_SCAN_PUP}: 'custom_roots' must not contain empty strings"
                    )));
                }
                trimmed_roots.push(PathBuf::from(trimmed));
            }
            validate_read_only_paths_async(
                trimmed_roots,
                true,
                home,
                "custom_roots[]",
                TOOL_SCAN_PUP,
                path_jail,
            )
            .await?
        }
        None => Vec::new(),
    };

    let events = run_command(
        backend,
        CoreCommand::ScanPupThreats { custom_roots },
        cancel,
    )
    .await?;
    let report: PupScanReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PupScanReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("PupScanReady"))?;
    let (findings, total, has_more) = paginate_vec(report.findings, offset, limit);
    let out = ScanPupOutput {
        scanned_hotspots: report.scanned_hotspots,
        scanned_files: report.scanned_files,
        scanned_extensions: report.scanned_extensions,
        rules_loaded: report.rules_loaded,
        cancelled: report.cancelled,
        findings,
        total,
        has_more,
        offset,
        limit,
    };
    Ok(CallToolResult::ok_json(&out)?)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use broomie_core::monitor::{AgentRole, DiskStats};

    use super::*;

    fn make_agent(pid: u32, state: AgentState, children: Vec<AgentNode>) -> AgentNode {
        AgentNode {
            pid,
            ppid: Some(1),
            pgid: Some(pid),
            harness_id: "claude".to_string(),
            name: format!("proc-{pid}"),
            role: AgentRole::Helper,
            state,
            reason: "test".to_string(),
            cwd: None,
            git_branch: None,
            is_git_worktree: false,
            listening_ports: Vec::new(),
            cpu_percent: 1.0,
            memory_bytes: 1024,
            age_secs: 60,
            start_time_secs: 1_700_000_000,
            children,
        }
    }

    #[test]
    fn filter_anomalous_nodes_promotes_anomalous_children_of_active_parents() {
        let tree = vec![make_agent(
            100,
            AgentState::Active,
            vec![
                make_agent(101, AgentState::Active, Vec::new()),
                make_agent(102, AgentState::TrueZombie, Vec::new()),
            ],
        )];

        let filtered = filter_anomalous_nodes(tree);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].pid, 102);
        assert_eq!(filtered[0].state, AgentState::TrueZombie);
    }

    #[test]
    fn compute_health_alerts_flags_thresholds() {
        let captured_at = serde_json::from_str("\"2026-01-01T00:00:00Z\"").expect("timestamp");
        let unhealthy = ResourceSnapshot {
            captured_at,
            cpu_total_percent: 95.5,
            cpu_per_core: vec![95.5],
            load_avg: [4.0, 3.0, 2.0],
            mem_total_bytes: 1000,
            mem_used_bytes: 950,
            mem_available_bytes: 50,
            swap_total_bytes: 1000,
            swap_used_bytes: 850,
            net_rx_bytes_per_sec: 0.0,
            net_tx_bytes_per_sec: 0.0,
            net_total_rx_bytes: 0,
            net_total_tx_bytes: 0,
            disks: vec![DiskStats {
                name: "nvme0".to_string(),
                mount_point: PathBuf::from("/"),
                total_bytes: 1000,
                available_bytes: 50,
                read_bytes_per_sec: 0.0,
                write_bytes_per_sec: 0.0,
            }],
            top_processes: Vec::new(),
            process_energy: Vec::new(),
            cpu_temp_celsius: Some(88.0),
            gpu_temp_celsius: Some(86.0),
            gpu_usage_percent: None,
            memory_composition: None,
            cpu_core_clusters: Vec::new(),
            hardware_spec: None,
        };

        let alerts = compute_health_alerts(&unhealthy);
        assert_eq!(alerts.len(), 6);
    }

    #[test]
    fn mcp_profiles_are_non_overlapping_and_normalize_legacy_aliases() {
        use std::collections::BTreeSet;

        let all_full: BTreeSet<&str> = cached_tools().iter().map(|t| t.name.as_str()).collect();
        assert_eq!(all_full.len(), 66);

        let profiles = [
            (McpProfile::Core, 12usize),
            (McpProfile::Dev, 15usize),
            (McpProfile::Security, 14usize),
            (McpProfile::Recovery, 12usize),
        ];

        let mut seen = BTreeSet::new();
        for (profile, expected_len) in profiles {
            let tools = list_tools_for_profile(profile);
            assert_eq!(
                tools.len(),
                expected_len,
                "unexpected tool count for profile {:?}",
                profile
            );
            for tool in tools {
                assert!(
                    all_full.contains(tool.name.as_str()),
                    "profile {:?} references unknown tool {}",
                    profile,
                    tool.name
                );
                assert!(
                    seen.insert(tool.name.clone()),
                    "tool {} appeared in multiple curated profiles",
                    tool.name
                );
            }
        }

        // Legacy unprefixed names and canonical `broomie_*` aliases must resolve identically.
        assert!(McpProfile::Core.allows_tool(TOOL_FIND_LARGE_FILES));
        assert!(McpProfile::Core.allows_tool(TOOL_ALIAS_FIND_LARGE_FILES));
        assert!(McpProfile::Core.allows_tool(TOOL_SCAN_OPTIMIZATIONS));
        assert!(McpProfile::Core.allows_tool(TOOL_ALIAS_SCAN_OPTIMIZATIONS));
        assert!(McpProfile::Recovery.allows_tool(TOOL_SCAN_BROKEN_FILES));
        assert!(McpProfile::Recovery.allows_tool(TOOL_ALIAS_SCAN_BROKEN_FILES));
        assert!(McpProfile::Full.allows_tool(TOOL_SCAN_MEDIA_DUPLICATES));
        assert!(McpProfile::Full.allows_tool(TOOL_ALIAS_SCAN_MEDIA_DUPLICATES));
        assert!(!McpProfile::Dev.allows_tool(TOOL_FIND_LARGE_FILES));
        assert!(!McpProfile::Dev.allows_tool(TOOL_ALIAS_FIND_LARGE_FILES));
    }

    #[tokio::test]
    async fn run_command_with_progress_forwards_and_drops_transient_events() {
        use broomie_core::{CoreBackend, CoreCommand, CoreEvent};

        struct ProgressBackend;

        impl CoreBackend for ProgressBackend {
            fn config(&self) -> broomie_core::BroomieConfig {
                broomie_core::BroomieConfig::default()
            }
            fn paths(&self) -> broomie_core::platform::StandardPaths {
                broomie_core::platform::StandardPaths::resolve().expect("paths")
            }
            fn profile(&self) -> broomie_core::platform::PlatformProfile {
                broomie_core::platform::PlatformProfile::detect()
            }
            fn is_read_only(&self) -> bool {
                true
            }
            fn execute<'life0, 'async_trait>(
                &'life0 self,
                _cmd: CoreCommand,
                tx: mpsc::Sender<CoreEvent>,
                _cancel: CancellationToken,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<(), BroomieError>>
                        + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    for i in 0..3u64 {
                        drop(
                            tx.send(CoreEvent::ScanProgress {
                                module_id: "test".to_string(),
                                scanned_files: i + 1,
                                found_bytes: (i + 1) * 100,
                            })
                            .await,
                        );
                    }
                    drop(tx.send(CoreEvent::SnapshotsReady(Vec::new())).await);
                    Ok(())
                })
            }
        }

        let backend: Arc<dyn CoreBackend> = Arc::new(ProgressBackend);
        let (prog_tx, mut prog_rx) = mpsc::channel::<String>(16);
        let sink = McpProgressSink::new(prog_tx, ProgressToken::Int(7));
        let events = run_command_with_progress(
            &backend,
            CoreCommand::ListSnapshots,
            CancellationToken::new(),
            Some(&sink),
        )
        .await
        .expect("run command");

        assert_eq!(events.len(), 1);
        assert!(matches!(events[0], CoreEvent::SnapshotsReady(_)));

        let mut forwarded = 0usize;
        while prog_rx.try_recv().is_ok() {
            forwarded += 1;
        }
        assert_eq!(forwarded, 3);
    }

    #[test]
    fn windows_sensitive_path_normalizes_slashes_and_case() {
        assert!(is_sensitive_windows_path_str(
            r"C:\Windows\System32\config\SAM"
        ));
        assert!(is_sensitive_windows_path_str(
            "c:/windows/system32/drivers/etc/hosts"
        ));
        assert!(is_sensitive_windows_path_str(
            r"C:\\Windows\\System32\\config\\SAM"
        ));
        assert!(is_sensitive_windows_path_str(
            r"C:\\Windows\\\System32\\drivers\\etc\\hosts"
        ));
        assert!(is_sensitive_windows_path_str(r"\\.\PhysicalDrive0"));
        assert!(is_sensitive_windows_path_str("//./PhysicalDrive0"));
        assert!(is_sensitive_windows_path_str(
            r"\\?\GLOBALROOT\Device\Harddisk0"
        ));
        assert!(is_sensitive_windows_path_str(
            r"\\?\\GLOBALROOT\Device\Harddisk0"
        ));
        assert!(is_sensitive_windows_path_str(r"\\?\PhysicalDrive0"));
        assert!(is_sensitive_windows_path_str(
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\"
        ));
        assert!(is_sensitive_windows_path_str(
            r"\??\GLOBALROOT\Device\Harddisk0"
        ));
        assert!(is_sensitive_windows_path_str(r"\??\PhysicalDrive0"));
        assert!(is_sensitive_windows_path_str(r"\??\\C:\Windows\System32"));
        assert!(!is_sensitive_windows_path_str(r"C:\Users\alice\Documents"));
    }

    #[test]
    fn macos_data_volume_prefix_is_stripped_before_sensitive_root_match() {
        let user_path = Path::new("/System/Volumes/Data/Users/alice/Documents");
        let eff_user = effective_unix_resolved_path(user_path, true);
        assert_eq!(eff_user.as_ref(), Path::new("/Users/alice/Documents"));
        assert!(!eff_user.starts_with("/System"));

        let etc_path = Path::new("/System/Volumes/Data/etc/passwd");
        let eff_etc = effective_unix_resolved_path(etc_path, true);
        assert_eq!(eff_etc.as_ref(), Path::new("/etc/passwd"));
        assert!(eff_etc.starts_with("/etc"));

        let bare_data = Path::new("/System/Volumes/Data");
        assert_eq!(strip_macos_data_volume_prefix(bare_data), None);
        assert_eq!(
            strip_macos_data_volume_prefix(Path::new("/System/Volumes/Data/")),
            None
        );
        assert!(effective_unix_resolved_path(bare_data, true).starts_with("/System"));

        let sys_path = Path::new("/System/Library/CoreServices");
        let eff_sys = effective_unix_resolved_path(sys_path, true);
        assert!(eff_sys.starts_with("/System"));

        let linux_path = Path::new("/System/Volumes/Data/Users/alice");
        assert!(effective_unix_resolved_path(linux_path, false).starts_with("/System"));

        #[cfg(unix)]
        {
            let tmp = Path::new("/tmp");
            assert!(is_sensitive_unix_path(
                Path::new("/tmp/link-to-data"),
                bare_data,
                tmp,
                true,
                true,
            ));
            assert!(!is_sensitive_unix_path(
                Path::new("/System/Volumes/Data/Users/alice/doc"),
                Path::new("/System/Volumes/Data/Users/alice/doc"),
                tmp,
                true,
                true,
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn validate_read_only_path_returns_canonicalized_resolved_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real_dir = tmp.path().join("real");
        std::fs::create_dir_all(&real_dir).expect("mkdir");
        let link_dir = tmp.path().join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink");

        let cfg = McpPathJailConfig {
            allow_sensitive_paths: false,
            allowed_roots: vec![tmp.path().to_path_buf()],
        };
        let resolved = validate_read_only_path_with_config(
            &link_dir,
            true,
            tmp.path(),
            "path",
            "test_tool",
            &cfg,
        )
        .expect("should allow symlink resolving within allowed_roots");
        assert_eq!(resolved, std::fs::canonicalize(&real_dir).expect("canon"));
    }
}
