//! Safe read-only stdio MCP server for `broomie`.
//!
//! Exposes 41 strictly read-only inspection and planning tools (`broomie_system_health`,
//! `broomie_scan_junk`, `broomie_list_agents`, `broomie_junk_report`, `find_large_files`,
//! `scan_optimizations`, `broomie_smart_care`, `scan_media_duplicates`, `scan_broken_files`,
//! `broomie_list_trash`, `broomie_list_snapshots`, `broomie_cloud_storage_summary`,
//! `broomie_diff_disk_snapshots`, `broomie_list_browser_extensions`, `broomie_list_ai_models`,
//! `broomie_scan_agent_storage`, `broomie_list_git_worktrees`, `broomie_dev_infra_summary`,
//! `broomie_audit_persistence`, `broomie_audit_secret_hygiene`, `broomie_audit_permissions`,
//! `broomie_plan_cleanup`, `broomie_volume_space_breakdown`, `broomie_plan_universal_upgrade`,
//! `broomie_export_machine_bundle`, `broomie_search_lost_partitions`,
//! `broomie_sample_process_bandwidth`, `broomie_sample_deep_sensors`,
//! `broomie_profile_boot_time`, `broomie_list_install_traces`, `broomie_list_vault_entries`,
//! `broomie_space_reclaimed_analytics`, `broomie_smart_care_context`, `broomie_lint_cleanerml`,
//! `broomie_package_disk_ownership`, `broomie_agent_usage_summary`,
//! `broomie_mcp_security_audit`, `broomie_propose_cleanup_plan`, `broomie_file_locks`,
//! `broomie_network_timeline_summary`, and `broomie_quarantine_list`) over newline-delimited
//! JSON-RPC 2.0.
//!
//! Strictly isolated from `broomie-helper` (zero Cargo dependency and zero helper IPC).

pub mod error;
pub mod protocol;
pub mod server;
pub mod tools;

pub use error::McpError;
pub use protocol::{
    CallToolResult, JsonRpcError, JsonRpcResponse, MCP_PROTOCOL_VERSION, ToolAnnotations,
    ToolContent, ToolDefinition, error_codes,
};
pub use server::{
    MAX_JSON_RPC_LINE_BYTES, handle_json_rpc_line, run_reader_writer, run_stdio_server,
};
pub use tools::{
    DEFAULT_MCP_TOOL_TIMEOUT_SECS, ENV_MCP_ALLOW_SENSITIVE_PATHS, ENV_MCP_ALLOWED_ROOTS,
    ENV_MCP_TOOL_TIMEOUT_SECS, MAX_PACKAGE_LIST_ITEMS, MAX_ROOT_LIST_ITEMS, McpExecutionOptions,
    McpPathJailConfig, TOOL_AGENT_USAGE_SUMMARY, TOOL_AUDIT_PERMISSIONS, TOOL_AUDIT_PERSISTENCE,
    TOOL_AUDIT_SECRET_HYGIENE, TOOL_CLOUD_STORAGE_SUMMARY, TOOL_DEV_INFRA_SUMMARY,
    TOOL_DIFF_DISK_SNAPSHOTS, TOOL_EXPORT_MACHINE_BUNDLE, TOOL_FILE_LOCKS, TOOL_FIND_LARGE_FILES,
    TOOL_JUNK_REPORT, TOOL_LINT_CLEANERML, TOOL_LIST_AGENTS, TOOL_LIST_AI_MODELS,
    TOOL_LIST_BROWSER_EXTENSIONS, TOOL_LIST_GIT_WORKTREES, TOOL_LIST_INSTALL_TRACES,
    TOOL_LIST_SNAPSHOTS, TOOL_LIST_TRASH, TOOL_LIST_VAULT_ENTRIES, TOOL_MCP_SECURITY_AUDIT,
    TOOL_NETWORK_TIMELINE_SUMMARY, TOOL_PACKAGE_DISK_OWNERSHIP, TOOL_PLAN_CLEANUP,
    TOOL_PLAN_UNIVERSAL_UPGRADE, TOOL_PROFILE_BOOT_TIME, TOOL_PROPOSE_CLEANUP_PLAN,
    TOOL_QUARANTINE_LIST, TOOL_SAMPLE_DEEP_SENSORS, TOOL_SAMPLE_PROCESS_BANDWIDTH,
    TOOL_SCAN_AGENT_STORAGE, TOOL_SCAN_BROKEN_FILES, TOOL_SCAN_JUNK, TOOL_SCAN_MEDIA_DUPLICATES,
    TOOL_SCAN_OPTIMIZATIONS, TOOL_SEARCH_LOST_PARTITIONS, TOOL_SMART_CARE, TOOL_SMART_CARE_CONTEXT,
    TOOL_SPACE_RECLAIMED_ANALYTICS, TOOL_SYSTEM_HEALTH, TOOL_VOLUME_SPACE_BREAKDOWN, call_tool,
    call_tool_cancellable, call_tool_rpc_cancellable_with_options, list_tools,
};
