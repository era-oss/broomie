use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use broomie_core::analyzer::{
    BrokenFilesReport, BrowserExtensionInfo, BtrfsQgroupEntry, DiskSnapshotDiff,
    HiddenSpaceInsight, LargeFileEntry, LargeOldFilter, MachineBundle, McpSecurityReport,
    MediaDuplicateReport, PackageOwnershipReport, PersistenceAuditReport, SecretHygieneReport,
    UpgradePlan, UpgradePolicy, VolumeSpaceBreakdown, reconcile_volume_space,
};
use broomie_core::cleaners::{
    CleanItem, CleanerCategory, CleanerMlImportReport, CloudStorageSummary, DomainStorageEntry,
    GitHygieneReport, ScanFilter,
};
use broomie_core::monitor::{
    AgentNode, AgentState, AgentUsageReport, BootProfileReport, DeepSensorsSnapshot,
    DuplicateMcpAlert, HardwareHealthSnapshot, JunkReport, NetworkAnomalyAlert,
    NetworkTimelineReport, ProcessBandwidthSnapshot, ProcessSocketSummary, ResourceSnapshot,
    SentinelStatus, SmartCareContextEvaluation, SmartCareSchedulePolicy, SmartPredictiveReport,
    SmartTrendDelta, SystemHealthScore, UsageTokenTotals, compute_health_score_with_hardware,
};
use broomie_core::platform::{FileLockReport, PlatformProfile};
use broomie_core::recovery::{
    AuditUndoSession, LostPartitionReport, SnapshotInfo, TrashItem, TrashPermissionNotice,
};
use broomie_core::storage::{
    DiskSnapshotSummary, InstallTraceRecord, QuarantineEntryRecord, SentinelEventRecord,
    SpaceReclaimedAnalytics, VaultEntryRecord,
};
use broomie_core::{
    AutoStartStatus, BroomieError, CleanupPlan, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    OptimizationReport, PROPOSAL_DEFAULT_TTL_SECS, ScanProfile, ScanSummary, SignedCleanupProposal,
    SmartCareReport, build_signed_cleanup_proposal,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::McpError;
use crate::protocol::{CallToolResult, ToolAnnotations, ToolDefinition};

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
}

impl Default for McpExecutionOptions {
    fn default() -> Self {
        Self {
            tool_timeout: Some(Duration::from_secs(DEFAULT_MCP_TOOL_TIMEOUT_SECS)),
            path_jail: McpPathJailConfig::default(),
        }
    }
}

impl McpExecutionOptions {
    /// Reads per-tool timeout and path-jail settings from process environment variables.
    pub fn from_env() -> Self {
        let tool_timeout = match std::env::var(ENV_MCP_TOOL_TIMEOUT_SECS) {
            Ok(raw) => match raw.trim().parse::<u64>() {
                Ok(0) => None,
                Ok(secs) => Some(Duration::from_secs(secs)),
                Err(_) => Some(Duration::from_secs(DEFAULT_MCP_TOOL_TIMEOUT_SECS)),
            },
            Err(_) => Some(Duration::from_secs(DEFAULT_MCP_TOOL_TIMEOUT_SECS)),
        };
        Self {
            tool_timeout,
            path_jail: McpPathJailConfig::from_env(),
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

/// Returns the 41 strictly read-only MCP tool descriptors for `tools/list`.
pub fn list_tools() -> Vec<ToolDefinition> {
    let ro = ToolAnnotations::read_only();
    vec![
        ToolDefinition {
            name: TOOL_SYSTEM_HEALTH.to_string(),
            description: "Inspect detected platform profile, live CPU/RAM/swap/disk/network/temperature telemetry, threshold-based health alerts, hidden disk-space insights, hardware health, predictive S.M.A.R.T. reports/trends, process network telemetry, uninstall sentinel status/events, and OS login auto-start status (read-only).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_SCAN_JUNK.to_string(),
            description: "Run a read-only scan for reclaimable system, browser, application, developer, and AI-agent caches without deleting any files.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_LIST_AGENTS.to_string(),
            description: "List detected coding-agent harness process trees and their health classifications (Active, TrueZombie, OrphanedHelper, Runaway) without killing processes.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "anomalies_only": {
                        "type": "boolean",
                        "description": "When true, filter output to non-Active anomalies (TrueZombie, OrphanedHelper, Runaway). Defaults to false."
                    }
                },
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_JUNK_REPORT.to_string(),
            description: "Generate a read-only Junk Radar report showing top disk-writing processes and hot-directory growth over a lookback window.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_FIND_LARGE_FILES.to_string(),
            description: "Find large and optionally old files under a target directory (read-only).".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_SCAN_OPTIMIZATIONS.to_string(),
            description: "Inspect the host for system/storage optimization recommendations with root cause, evidence, impact, and expected outcome (read-only; never applies changes).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_SMART_CARE.to_string(),
            description: "Run a unified read-only Smart Care assessment combining Safe reclaimable items, optimization findings, coding-agent anomalies, and SystemHealthScore (read-only; never modifies files).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_SCAN_MEDIA_DUPLICATES.to_string(),
            description: "Strictly read-only perceptual image/audio/video duplicate scanner (dHash + audio metadata tags + optional ffmpeg CLI frame hashes); returns ranked duplicate groups with highest-quality copy marked is_recommended_keep. Never modifies or deletes files.".to_string(),
            input_schema: json!({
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
                    }
                },
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_SCAN_BROKEN_FILES.to_string(),
            description: "Strictly read-only detector for structurally corrupted PNG/JPEG/ZIP/PDF files and magic-byte vs file-extension mismatches. Never modifies or deletes files.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory to scan (defaults to user home directory)"
                    },
                    "check_bad_extensions": {
                        "type": "boolean",
                        "description": "When true, also report files whose extension disagrees with their magic-byte signature (default: true)"
                    }
                },
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_LIST_TRASH.to_string(),
            description: "Strictly read-only listing of OS Trash / Recycle Bin entries and Broomie audit-log undoable sessions (never restores or modifies files; guide users to `broomie recover undo` or GUI).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of trash items to return, accepted range 1..=1000 (default: 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of trash items to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_LIST_SNAPSHOTS.to_string(),
            description: "Strictly read-only listing of available point-in-time CoW/shadow snapshots (Btrfs/ZFS/APFS/VSS). Never mounts, browses raw devices, or restores files.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_CLOUD_STORAGE_SUMMARY.to_string(),
            description: "Strictly read-only audit of synced cloud storage providers (iCloud, Dropbox, OneDrive, Google Drive) reporting hydrated local bytes, hydrated file counts, dataless placeholder counts, and sync cache sizes. Never dehydrates or modifies files.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_DIFF_DISK_SNAPSHOTS.to_string(),
            description: "Strictly read-only disk-tree snapshot listing and temporal diffing. When 'before_id' is omitted, lists saved disk snapshots; when 'before_id' is provided, diffs it against 'after_id' (or the live filesystem under 'root') and returns top grown, shrunk, added, and removed paths. Never saves, deletes, or exports snapshots.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_LIST_BROWSER_EXTENSIONS.to_string(),
            description: "Strictly read-only inventory of installed browser extensions across Chrome, Edge, Brave, Firefox, Zen, and Safari with permission risk flags, optionally including a browser domain storage summary (cookies, history, localStorage, IndexedDB, Service Workers). Never uninstalls extensions or clears browser data.".to_string(),
            input_schema: json!({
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
                        "description": "Maximum number of extensions to return, accepted range 1..=1000 (default: 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of extensions to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_LIST_AI_MODELS.to_string(),
            description: "Strictly read-only inventory of local AI/LLM model weights (Ollama, HuggingFace, LM Studio, llama.cpp, vLLM), unreferenced orphan blobs, and cross-runtime duplicate clusters. Never deletes or deduplicates files.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "description": "Maximum number of models to return, accepted range 1..=1000 (default: 200)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of models to skip for pagination (default: 0)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_SCAN_AGENT_STORAGE.to_string(),
            description: "Strictly read-only scan of coding-agent storage footprints (Cursor state.vscdb, Claude Code transcripts, Cline/Roo checkpoints) and cleanup advisories. Never deletes or vacuums files.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_LIST_GIT_WORKTREES.to_string(),
            description: "Strictly read-only scan for orphaned Git worktrees and bloated .git/objects directories under target root directories (defaults to user home directory). Never prunes or mutates repositories.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "roots": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": MAX_ROOT_LIST_ITEMS,
                        "description": "Optional root directories to scan for Git repositories and orphaned worktrees (defaults to user home directory; at most 64 roots)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_DEV_INFRA_SUMMARY.to_string(),
            description: "Strictly read-only summary of developer infrastructure disk usage across Xcode/simulators, Android/Gradle caches, language toolchain stores, containers, and VM disk images. Never deletes artifacts or compacts disks.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_AUDIT_PERSISTENCE.to_string(),
            description: "Strictly read-only, 100% local OS persistence and binary trust audit (systemd, launchd, XDG autostart, cron, services, scheduled tasks) using local code-signature and package-owner verification. Never calls VirusTotal or modifies persistence entries.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "hide_verified_os": {
                        "type": "boolean",
                        "description": "When true, omit entries verified as owned by OS packages or platform signatures from the returned entry list (summary counts still reflect all items). Defaults to true."
                    }
                },
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_AUDIT_SECRET_HYGIENE.to_string(),
            description: "Strictly read-only, redacted audit for exposed API tokens/secrets in shell history and stale .env backups plus weak private SSH key permissions. Never emits raw secret values and never modifies files or permissions.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "max_files": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 2000,
                        "description": "Maximum number of candidate files to inspect (default: 200)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_AUDIT_PERMISSIONS.to_string(),
            description: "Strictly read-only audit of OS application privacy permissions (macOS TCC, Windows ConsentStore, Linux Flatpak overrides). Never modifies or revokes permissions.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_PLAN_CLEANUP.to_string(),
            description: "Strictly read-only dry cleanup planner that builds a deterministic, SHA-256-verified CleanupPlan without modifying disk or executing deletions. Only non-destructive 'trash' and 'dry_run' deletion_mode values are permitted; use the returned apply_command_hint with `broomie clean --apply-plan` to execute.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_VOLUME_SPACE_BREAKDOWN.to_string(),
            description: "Strictly read-only volume space breakdown reconciling total, used, available, purgeable, APFS local snapshots, sibling container volumes, hidden-space reconciliation, Btrfs qgroups, and unreadable/hidden space for a target path (defaults to user home directory). Never modifies disk.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Target directory or volume path to inspect (defaults to user home directory)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_PLAN_UNIVERSAL_UPGRADE.to_string(),
            description: "Strictly read-only universal package upgrade planner that previews available updates across detected package managers while respecting package pins and release-age cooldowns. Never installs or upgrades packages.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_EXPORT_MACHINE_BUNDLE.to_string(),
            description: "Strictly read-only machine package inventory returning a declarative MachineBundle JSON payload directly in the MCP response without writing any files to disk.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_SEARCH_LOST_PARTITIONS.to_string(),
            description: "Strictly read-only lost-partition discovery across a disk image or block source (GPT, backup GPT, MBR, and filesystem boot-sector signature scan). Validates that source_path exists and never writes to partition tables or media.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_SAMPLE_PROCESS_BANDWIDTH.to_string(),
            description: "Strictly read-only, zero-driver per-process and per-remote-host network bandwidth telemetry snapshot using kernel socket counters without loading packet-capture drivers.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_SAMPLE_DEEP_SENSORS.to_string(),
            description: "Strictly read-only deep hardware sensor snapshot covering Apple Silicon rootless sensors, Linux PSI stall metrics, and GPU/VRAM per-device and per-process telemetry.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_PROFILE_BOOT_TIME.to_string(),
            description: "Strictly read-only OS boot-time profiler returning firmware, loader, kernel, userspace phase spans, slowest services, and critical-path chains without modifying boot configuration.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_LIST_INSTALL_TRACES.to_string(),
            description: "Strictly read-only listing of saved install-trace records (before/after filesystem install diffs). Never captures, diffs, saves, or deletes traces.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_LIST_VAULT_ENTRIES.to_string(),
            description: "Strictly read-only listing of Copy-on-Write recovery vault entries and expiry metadata. Never protects, restores, or prunes files.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_SPACE_RECLAIMED_ANALYTICS.to_string(),
            description: "Strictly read-only aggregation of space reclaimed from cleanup audit logs over a trailing day window (daily buckets and per-cleaner totals). Never modifies audit logs.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_SMART_CARE_CONTEXT.to_string(),
            description: "Strictly read-only evaluation of Smart Care scheduling context guards (battery power, quiet hours, active coding agents) and low-disk-space alerts. Never modifies schedules or runs cleanups.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_LINT_CLEANERML.to_string(),
            description: "Strictly read-only static CleanerML XML parser and safety linter preview returning parsed rules, lint warnings, and rejected entries without writing or installing any files on disk.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_PACKAGE_DISK_OWNERSHIP.to_string(),
            description: "Strictly read-only package-aware disk ownership inspection mapping files under a directory to owning OS packages (pacman, dpkg, rpm) versus unpackaged files. Never modifies files or packages.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_AGENT_USAGE_SUMMARY.to_string(),
            description: "Strictly read-only summary of local AI coding-agent token, prompt-cache hit ratio, 5-hour rolling burn-rate, and estimated USD cost telemetry without persisting SQLite byte offsets or mutating logs.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "harness": {
                        "type": "string",
                        "description": "Optional coding-agent harness identifier filter (e.g., 'claude', 'codex', 'opencode', 'cline', 'cursor', 'gemini', 'copilot')."
                    }
                },
                "additionalProperties": false
            }),
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_MCP_SECURITY_AUDIT.to_string(),
            description: "Strictly read-only offline audit of MCP server configurations, BLAKE3 entrypoint/schema pinning drift, tool/skill prompt-injection & Unicode steganography, and toxic data-flow chains. Never executes live schema probes or modifies configs.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_PROPOSE_CLEANUP_PLAN.to_string(),
            description: "Strictly read-only cleanup proposal handoff returning a SignedCleanupProposal JSON and an informational `broomie://plan/<hash>` URI (uri_resolvable: false, persisted: false, handoff_mode: \"file\") without writing to disk, creating proposal.key, persisting to telemetry.db, or executing deletions. Only non-destructive 'trash' and 'dry_run' deletion_mode values are permitted; save the returned JSON to a file and have a human verify it with `broomie plan verify <proposal.json>` and apply it with `broomie plan apply <proposal.json>`.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_FILE_LOCKS.to_string(),
            description: "Strictly read-only user-space file lock and open-handle inspection (File Locksmith) identifying processes holding open descriptors, memory mappings, or locks on target paths. Never terminates processes, never modifies files, and never connects to broomie-helper.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_NETWORK_TIMELINE_SUMMARY.to_string(),
            description: "Strictly read-only Network Time Machine rollup summary and network anomaly report (time buckets, top apps, top ASNs, top countries, and active anomaly alerts). Never exports PCAPs or modifies firewall/network state.".to_string(),
            input_schema: json!({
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
            annotations: ro.clone(),
        },
        ToolDefinition {
            name: TOOL_QUARANTINE_LIST.to_string(),
            description: "Strictly read-only listing of encrypted quarantine vault metadata records (original path, BLAKE3 digest, rule ID, severity, status, timestamps). Never decrypts, restores, quarantines, or purges vault blobs.".to_string(),
            input_schema: json!({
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
            annotations: ro,
        },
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

/// Executes a read-only MCP tool with explicit timeout and read-only path-jail options.
pub async fn call_tool_rpc_cancellable_with_options(
    name: &str,
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    options: &McpExecutionOptions,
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

    let exec_cancel = cancel.child_token();
    let dispatch_fut = dispatch_tool(
        name,
        arguments,
        backend,
        exec_cancel.clone(),
        &options.path_jail,
    );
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
) -> Result<CallToolResult, McpError> {
    match name {
        TOOL_SYSTEM_HEALTH => handle_system_health(arguments, backend, cancel).await,
        TOOL_SCAN_JUNK => handle_scan_junk(arguments, backend, cancel).await,
        TOOL_LIST_AGENTS => handle_list_agents(arguments, backend, cancel).await,
        TOOL_JUNK_REPORT => handle_junk_report(arguments, backend, cancel).await,
        TOOL_FIND_LARGE_FILES => {
            handle_find_large_files(arguments, backend, cancel, path_jail).await
        }
        TOOL_SCAN_OPTIMIZATIONS => handle_scan_optimizations(arguments, backend, cancel).await,
        TOOL_SMART_CARE => handle_smart_care(arguments, backend, cancel).await,
        TOOL_SCAN_MEDIA_DUPLICATES => {
            handle_scan_media_duplicates(arguments, backend, cancel, path_jail).await
        }
        TOOL_SCAN_BROKEN_FILES => {
            handle_scan_broken_files(arguments, backend, cancel, path_jail).await
        }
        TOOL_LIST_TRASH => handle_list_trash(arguments, backend, cancel).await,
        TOOL_LIST_SNAPSHOTS => handle_list_snapshots(arguments, backend, cancel).await,
        TOOL_CLOUD_STORAGE_SUMMARY => {
            handle_cloud_storage_summary(arguments, backend, cancel).await
        }
        TOOL_DIFF_DISK_SNAPSHOTS => {
            handle_diff_disk_snapshots(arguments, backend, cancel, path_jail).await
        }
        TOOL_LIST_BROWSER_EXTENSIONS => {
            handle_list_browser_extensions(arguments, backend, cancel).await
        }
        TOOL_LIST_AI_MODELS => handle_list_ai_models(arguments, backend, cancel).await,
        TOOL_SCAN_AGENT_STORAGE => handle_scan_agent_storage(arguments, backend, cancel).await,
        TOOL_LIST_GIT_WORKTREES => {
            handle_list_git_worktrees(arguments, backend, cancel, path_jail).await
        }
        TOOL_DEV_INFRA_SUMMARY => handle_dev_infra_summary(arguments, backend, cancel).await,
        TOOL_AUDIT_PERSISTENCE => handle_audit_persistence(arguments, backend, cancel).await,
        TOOL_AUDIT_SECRET_HYGIENE => handle_audit_secret_hygiene(arguments, backend, cancel).await,
        TOOL_AUDIT_PERMISSIONS => handle_audit_permissions(arguments, backend, cancel).await,
        TOOL_PLAN_CLEANUP => handle_plan_cleanup(arguments, backend, cancel).await,
        TOOL_VOLUME_SPACE_BREAKDOWN => {
            handle_volume_space_breakdown(arguments, backend, cancel, path_jail).await
        }
        TOOL_PLAN_UNIVERSAL_UPGRADE => {
            handle_plan_universal_upgrade(arguments, backend, cancel).await
        }
        TOOL_EXPORT_MACHINE_BUNDLE => {
            handle_export_machine_bundle(arguments, backend, cancel).await
        }
        TOOL_SEARCH_LOST_PARTITIONS => {
            handle_search_lost_partitions(arguments, backend, cancel, path_jail).await
        }
        TOOL_SAMPLE_PROCESS_BANDWIDTH => {
            handle_sample_process_bandwidth(arguments, backend, cancel).await
        }
        TOOL_SAMPLE_DEEP_SENSORS => handle_sample_deep_sensors(arguments, backend, cancel).await,
        TOOL_PROFILE_BOOT_TIME => handle_profile_boot_time(arguments, backend, cancel).await,
        TOOL_LIST_INSTALL_TRACES => handle_list_install_traces(arguments, backend, cancel).await,
        TOOL_LIST_VAULT_ENTRIES => handle_list_vault_entries(arguments, backend, cancel).await,
        TOOL_SPACE_RECLAIMED_ANALYTICS => {
            handle_space_reclaimed_analytics(arguments, backend, cancel).await
        }
        TOOL_SMART_CARE_CONTEXT => handle_smart_care_context(arguments, backend, cancel).await,
        TOOL_LINT_CLEANERML => handle_lint_cleanerml(arguments, backend, cancel).await,
        TOOL_PACKAGE_DISK_OWNERSHIP => {
            handle_package_disk_ownership(arguments, backend, cancel, path_jail).await
        }
        TOOL_AGENT_USAGE_SUMMARY => handle_agent_usage_summary(arguments, backend, cancel).await,
        TOOL_MCP_SECURITY_AUDIT => {
            handle_mcp_security_audit(arguments, backend, cancel, path_jail).await
        }
        TOOL_PROPOSE_CLEANUP_PLAN => handle_propose_cleanup_plan(arguments, backend, cancel).await,
        TOOL_FILE_LOCKS => handle_file_locks(arguments, backend, cancel, path_jail).await,
        TOOL_NETWORK_TIMELINE_SUMMARY => {
            handle_network_timeline_summary(arguments, backend, cancel).await
        }
        TOOL_QUARANTINE_LIST => handle_quarantine_list(arguments, backend, cancel).await,
        other => Ok(CallToolResult::err_message(format!(
            "Unknown or disallowed tool '{other}'. Only read-only tools are exposed: {TOOL_SYSTEM_HEALTH}, {TOOL_SCAN_JUNK}, {TOOL_LIST_AGENTS}, {TOOL_JUNK_REPORT}, {TOOL_FIND_LARGE_FILES}, {TOOL_SCAN_OPTIMIZATIONS}, {TOOL_SMART_CARE}, {TOOL_SCAN_MEDIA_DUPLICATES}, {TOOL_SCAN_BROKEN_FILES}, {TOOL_LIST_TRASH}, {TOOL_LIST_SNAPSHOTS}, {TOOL_CLOUD_STORAGE_SUMMARY}, {TOOL_DIFF_DISK_SNAPSHOTS}, {TOOL_LIST_BROWSER_EXTENSIONS}, {TOOL_LIST_AI_MODELS}, {TOOL_SCAN_AGENT_STORAGE}, {TOOL_LIST_GIT_WORKTREES}, {TOOL_DEV_INFRA_SUMMARY}, {TOOL_AUDIT_PERSISTENCE}, {TOOL_AUDIT_SECRET_HYGIENE}, {TOOL_AUDIT_PERMISSIONS}, {TOOL_PLAN_CLEANUP}, {TOOL_VOLUME_SPACE_BREAKDOWN}, {TOOL_PLAN_UNIVERSAL_UPGRADE}, {TOOL_EXPORT_MACHINE_BUNDLE}, {TOOL_SEARCH_LOST_PARTITIONS}, {TOOL_SAMPLE_PROCESS_BANDWIDTH}, {TOOL_SAMPLE_DEEP_SENSORS}, {TOOL_PROFILE_BOOT_TIME}, {TOOL_LIST_INSTALL_TRACES}, {TOOL_LIST_VAULT_ENTRIES}, {TOOL_SPACE_RECLAIMED_ANALYTICS}, {TOOL_SMART_CARE_CONTEXT}, {TOOL_LINT_CLEANERML}, {TOOL_PACKAGE_DISK_OWNERSHIP}, {TOOL_AGENT_USAGE_SUMMARY}, {TOOL_MCP_SECURITY_AUDIT}, {TOOL_PROPOSE_CLEANUP_PLAN}, {TOOL_FILE_LOCKS}, {TOOL_NETWORK_TIMELINE_SUMMARY}, {TOOL_QUARANTINE_LIST}."
        ))),
    }
}

async fn run_command(
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
    cancel: CancellationToken,
) -> Result<Vec<CoreEvent>, McpError> {
    let (tx, mut rx) = mpsc::channel::<CoreEvent>(64);

    let exec_fut = backend.execute(cmd, tx, cancel);
    let collect_fut = async move {
        let mut events = Vec::new();
        while let Some(ev) = rx.recv().await {
            events.push(ev);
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

#[derive(Debug, Serialize)]
struct PredictiveSmartOutput {
    reports: Vec<SmartPredictiveReport>,
    trends: Vec<SmartTrendDelta>,
}

#[derive(Debug, Serialize)]
struct SystemHealthOutput {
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

async fn run_optional_command<T, F>(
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
    let output = SystemHealthOutput {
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
    };
    Ok(CallToolResult::ok_json(&output)?)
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
    offset: usize,
    limit: usize,
    truncated: bool,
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
) -> Result<CallToolResult, McpError> {
    let args: ScanJunkArgs = parse_args(arguments, TOOL_SCAN_JUNK)?;

    let (profile, filter) = parse_scan_profile_and_filter(args.profile.as_deref(), TOOL_SCAN_JUNK)?;
    let (limit, offset) = parse_pagination_args(args.limit, args.offset, TOOL_SCAN_JUNK)?;

    let events = run_command(
        backend,
        CoreCommand::ScanCleaners {
            profile,
            filter,
            idle_days_override: None,
            include_recent_projects: false,
            sweep_days: None,
        },
        cancel,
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
        offset,
        limit,
        truncated,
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

fn is_sensitive_resolved_path(resolved: &Path, home_path: &Path, is_explicit: bool) -> bool {
    if resolved.parent().is_none() {
        return true;
    }
    #[cfg(unix)]
    {
        for root in SENSITIVE_UNIX_ROOTS {
            if *root == "/root"
                && !is_explicit
                && let Ok(canon_home) = resolve_with_symlink_depth(home_path, 0)
                && canon_home == resolved
            {
                continue;
            }
            if resolved.starts_with(root) {
                return true;
            }
        }
    }
    #[cfg(windows)]
    {
        drop((home_path, is_explicit));
        let lower = resolved.to_string_lossy().to_ascii_lowercase();
        if lower.starts_with("\\\\.\\") || lower.starts_with("\\\\?\\globalroot") {
            return true;
        }
        if lower.contains("\\windows\\system32\\config")
            || lower.contains("\\windows\\system32\\drivers\\etc")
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

    if !config.allow_sensitive_paths {
        let mut normalized_allowed = Vec::new();
        for allowed in &config.allowed_roots {
            normalized_allowed.push(resolve_with_symlink_depth(allowed, 0)?);
        }
        if !normalized_allowed.is_empty() {
            let matching_root = normalized_allowed
                .iter()
                .find(|allowed| resolved.starts_with(allowed));
            let Some(allowed_root) = matching_root else {
                return Err(McpError::InvalidParams(format!(
                    "Invalid arguments for {tool_name}: '{field}' path '{}' is outside configured BROOMIE_MCP_ALLOWED_ROOTS",
                    raw.display()
                )));
            };
            if allowed_root.parent().is_none()
                && is_sensitive_resolved_path(&resolved, home_path, is_explicit)
            {
                return Err(McpError::InvalidParams(format!(
                    "Invalid arguments for {tool_name}: '{field}' path '{}' resolves to a restricted sensitive location",
                    raw.display()
                )));
            }
        } else if is_sensitive_resolved_path(&resolved, home_path, is_explicit) {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {tool_name}: '{field}' path '{}' resolves to a restricted sensitive location (set BROOMIE_MCP_ALLOW_SENSITIVE_PATHS=1 to override)",
                raw.display()
            )));
        }
    }

    Ok(raw.to_path_buf())
}

fn resolve_scan_root(
    path: Option<String>,
    backend: &Arc<dyn CoreBackend>,
    tool_name: &str,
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
            validate_read_only_path_with_config(
                Path::new(&p),
                true,
                &home,
                "path",
                tool_name,
                path_jail,
            )
        }
        None => {
            validate_read_only_path_with_config(&home, false, &home, "path", tool_name, path_jail)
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
) -> Result<CallToolResult, McpError> {
    let args: FindLargeFilesArgs =
        serde_json::from_value(Value::Object(arguments)).map_err(|err| {
            McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_FIND_LARGE_FILES}: {err}"
            ))
        })?;

    let root = resolve_scan_root(args.path, backend, TOOL_FIND_LARGE_FILES, path_jail)?;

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

    let events = run_command(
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
) -> Result<CallToolResult, McpError> {
    let _: EmptyArgs = parse_args(arguments, TOOL_SCAN_OPTIMIZATIONS)?;

    let events = run_command(backend, CoreCommand::ScanOptimizations, cancel).await?;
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
) -> Result<CallToolResult, McpError> {
    let _: EmptyArgs = parse_args(arguments, TOOL_SMART_CARE)?;

    let events = run_command(backend, CoreCommand::RunSmartCareScan, cancel).await?;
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
}

async fn handle_scan_media_duplicates(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
) -> Result<CallToolResult, McpError> {
    let args: ScanMediaDuplicatesArgs =
        serde_json::from_value(Value::Object(arguments)).map_err(|err| {
            McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_SCAN_MEDIA_DUPLICATES}: {err}"
            ))
        })?;

    let root = resolve_scan_root(args.path, backend, TOOL_SCAN_MEDIA_DUPLICATES, path_jail)?;
    let max_hamming_distance = parse_bounded_i64(
        args.max_hamming_distance,
        "max_hamming_distance",
        TOOL_SCAN_MEDIA_DUPLICATES,
        0,
        MAX_HAMMING_DISTANCE,
    )?
    .map_or(DEFAULT_MAX_HAMMING_DISTANCE, |v| v as u32);
    let include_video = args.include_video.unwrap_or(false);

    let events = run_command(
        backend,
        CoreCommand::FindMediaDuplicates {
            root,
            max_hamming_distance,
            include_video,
        },
        cancel,
    )
    .await?;
    let report: MediaDuplicateReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::MediaDuplicatesReady(report) => Some(report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("MediaDuplicatesReady"))?;

    Ok(CallToolResult::ok_json(&report)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanBrokenFilesArgs {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    check_bad_extensions: Option<bool>,
}

async fn handle_scan_broken_files(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
) -> Result<CallToolResult, McpError> {
    let args: ScanBrokenFilesArgs =
        serde_json::from_value(Value::Object(arguments)).map_err(|err| {
            McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_SCAN_BROKEN_FILES}: {err}"
            ))
        })?;

    let root = resolve_scan_root(args.path, backend, TOOL_SCAN_BROKEN_FILES, path_jail)?;
    let check_bad_extensions = args.check_bad_extensions.unwrap_or(true);

    let events = run_command(
        backend,
        CoreCommand::ScanBrokenFiles {
            root,
            check_bad_extensions,
        },
        cancel,
    )
    .await?;
    let report: BrokenFilesReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::BrokenFilesReady(report) => Some(report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("BrokenFilesReady"))?;

    Ok(CallToolResult::ok_json(&report)?)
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
    offset: usize,
    limit: usize,
    truncated: bool,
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
        offset,
        limit,
        truncated,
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
        Some(raw_root) => Some(validate_read_only_path_with_config(
            Path::new(&raw_root),
            true,
            &home,
            "root",
            TOOL_DIFF_DISK_SNAPSHOTS,
            path_jail,
        )?),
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
    total_bytes: u64,
    allowlisted_count: usize,
    suggested_login_count: usize,
    domains: Vec<DomainStorageEntry>,
}

#[derive(Debug, Serialize)]
struct ListBrowserExtensionsOutput {
    extension_count: usize,
    total_count: usize,
    offset: usize,
    limit: usize,
    truncated: bool,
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
            let domains = events
                .into_iter()
                .find_map(|ev| match ev {
                    CoreEvent::BrowserDomainStorageReady(entries) => Some(entries),
                    _ => None,
                })
                .ok_or(McpError::MissingEvent("BrowserDomainStorageReady"))?;

            let total_bytes = domains
                .iter()
                .fold(0_u64, |acc, d| acc.saturating_add(d.total_bytes));
            let allowlisted_count = domains.iter().filter(|d| d.is_allowlisted).count();
            let suggested_login_count = domains.iter().filter(|d| d.is_suggested_login).count();

            Ok::<Option<BrowserDomainStorageSummary>, McpError>(Some(BrowserDomainStorageSummary {
                domain_count: domains.len(),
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
        offset,
        limit,
        truncated,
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
    offset: usize,
    limit: usize,
    truncated: bool,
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
        offset,
        limit,
        truncated,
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
}

async fn handle_list_git_worktrees(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    path_jail: &McpPathJailConfig,
) -> Result<CallToolResult, McpError> {
    let args: ListGitWorktreesArgs = parse_args(arguments, TOOL_LIST_GIT_WORKTREES)?;
    let home = backend.paths().home;
    let raw_roots = validate_non_empty_string_list(
        args.roots,
        "roots",
        TOOL_LIST_GIT_WORKTREES,
        MAX_ROOT_LIST_ITEMS,
    )?;
    let mut roots = Vec::with_capacity(raw_roots.len());
    for raw in raw_roots {
        roots.push(validate_read_only_path_with_config(
            Path::new(&raw),
            true,
            &home,
            "roots",
            TOOL_LIST_GIT_WORKTREES,
            path_jail,
        )?);
    }

    let events = run_command(backend, CoreCommand::ScanGitHygiene { roots }, cancel).await?;
    let report: GitHygieneReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::GitHygieneReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("GitHygieneReady"))?;

    Ok(CallToolResult::ok_json(&report)?)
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
}

async fn handle_audit_persistence(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let args: AuditPersistenceArgs = parse_args(arguments, TOOL_AUDIT_PERSISTENCE)?;
    let hide_verified_os = args.hide_verified_os.unwrap_or(true);

    // Strictly local audit only: NEVER dispatches LookupVirusTotalHash.
    let events = run_command(
        backend,
        CoreCommand::AuditPersistence { hide_verified_os },
        cancel,
    )
    .await?;
    let report: PersistenceAuditReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PersistenceAuditReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("PersistenceAuditReady"))?;

    Ok(CallToolResult::ok_json(&report)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditSecretHygieneArgs {
    #[serde(default)]
    max_files: Option<i64>,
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

    let events = run_command(
        backend,
        CoreCommand::AuditSecretHygiene { max_files },
        cancel,
    )
    .await?;
    let report: SecretHygieneReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SecretHygieneReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("SecretHygieneReady"))?;

    Ok(CallToolResult::ok_json(&report)?)
}

async fn handle_audit_permissions(
    arguments: Map<String, Value>,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    run_empty_command_json(
        arguments,
        backend,
        cancel,
        TOOL_AUDIT_PERMISSIONS,
        CoreCommand::AuditPrivacyPermissions,
        "PrivacyPermissionsReady",
        |ev| match ev {
            CoreEvent::PrivacyPermissionsReady(report) => Some(*report),
            _ => None,
        },
    )
    .await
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

    let events = run_command(
        backend,
        CoreCommand::GenerateCleanupPlan {
            profile,
            deletion_mode,
            filter,
        },
        cancel,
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
) -> Result<CallToolResult, McpError> {
    let args: VolumeSpaceBreakdownArgs = parse_args(arguments, TOOL_VOLUME_SPACE_BREAKDOWN)?;
    let root = resolve_scan_root(args.path, backend, TOOL_VOLUME_SPACE_BREAKDOWN, path_jail)?;

    let events = run_command(
        backend,
        CoreCommand::InspectVolumeSpaceBreakdown {
            root,
            scanned_bytes: 0,
            cloud_apparent_bytes: 0,
        },
        cancel,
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
) -> Result<CallToolResult, McpError> {
    let args: SearchLostPartitionsArgs = parse_args(arguments, TOOL_SEARCH_LOST_PARTITIONS)?;
    if args.source_path.trim().is_empty() {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_SEARCH_LOST_PARTITIONS}: 'source_path' must not be empty"
        )));
    }
    let home = backend.paths().home;
    let source_path = validate_read_only_path_with_config(
        Path::new(&args.source_path),
        true,
        &home,
        "source_path",
        TOOL_SEARCH_LOST_PARTITIONS,
        path_jail,
    )?;
    if !source_path.exists() {
        return Err(McpError::InvalidParams(format!(
            "Invalid arguments for {TOOL_SEARCH_LOST_PARTITIONS}: 'source_path' does not exist: {}",
            source_path.display()
        )));
    }

    let events = run_command(
        backend,
        CoreCommand::SearchLostPartitions { source_path },
        cancel,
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
) -> Result<CallToolResult, McpError> {
    let args: PackageDiskOwnershipArgs = parse_args(arguments, TOOL_PACKAGE_DISK_OWNERSHIP)?;
    let home = backend.paths().home;
    let root = match parse_optional_non_empty(args.root, "root", TOOL_PACKAGE_DISK_OWNERSHIP)? {
        Some(raw_root) => validate_read_only_path_with_config(
            Path::new(&raw_root),
            true,
            &home,
            "root",
            TOOL_PACKAGE_DISK_OWNERSHIP,
            path_jail,
        )?,
        None => validate_read_only_path_with_config(
            &home,
            false,
            &home,
            "root",
            TOOL_PACKAGE_DISK_OWNERSHIP,
            path_jail,
        )?,
    };
    let max_files = parse_positive_bounded_usize(
        args.max_files,
        "max_files",
        TOOL_PACKAGE_DISK_OWNERSHIP,
        MAX_PACKAGE_OWNERSHIP_MAX_FILES,
    )?
    .unwrap_or(DEFAULT_PACKAGE_OWNERSHIP_MAX_FILES);

    let events = run_command(
        backend,
        CoreCommand::InspectPackageDiskOwnership { root, max_files },
        cancel,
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
    let mut project_roots = Vec::with_capacity(raw_roots.len());
    for raw in raw_roots {
        project_roots.push(validate_read_only_path_with_config(
            Path::new(&raw),
            true,
            &home,
            "project_roots",
            TOOL_MCP_SECURITY_AUDIT,
            path_jail,
        )?);
    }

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
        let events = run_command(
            backend,
            CoreCommand::GenerateCleanupPlan {
                profile,
                deletion_mode,
                filter,
            },
            cancel,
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
        let events = run_command(
            backend,
            CoreCommand::ProposeSignedCleanupPlan {
                profile,
                deletion_mode,
                summary,
                persist: false,
            },
            cancel,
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
    let mut target_paths = Vec::with_capacity(args.target_paths.len());
    for raw in args.target_paths {
        if raw.trim().is_empty() {
            return Err(McpError::InvalidParams(format!(
                "Invalid arguments for {TOOL_FILE_LOCKS}: 'target_paths' entries must not be empty"
            )));
        }
        target_paths.push(validate_read_only_path_with_config(
            Path::new(&raw),
            true,
            &home,
            "target_paths",
            TOOL_FILE_LOCKS,
            path_jail,
        )?);
    }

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
        };

        let alerts = compute_health_alerts(&unhealthy);
        assert_eq!(alerts.len(), 6);
    }
}
