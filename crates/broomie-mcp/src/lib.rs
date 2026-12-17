//! Safe read-only stdio and opt-in Streamable HTTP MCP server (`2025-06-18`) for `broomie`.
//!
//! Exposes 66 strictly read-only inspection and planning tools (plus 4 `broomie_`-prefixed
//! backward-compatible aliases), 6 read-only resources (`broomie://health`, `broomie://config`,
//! `broomie://logs/recent`, `broomie://snapshots`, `broomie://backups/status`,
//! `broomie://forecast`), 1 resource
//! template (`broomie://plan/{hash}`), and 4 diagnostic prompt workflows (`triage-disk-bloat`,
//! `audit-agent-security`, `prepare-safe-cleanup`, `verify-backup-readiness`) over
//! newline-delimited JSON-RPC 2.0 or opt-in authenticated Streamable HTTP + SSE.
//!
//! Strictly isolated from `broomie-helper` (zero Cargo dependency and zero helper IPC).

pub mod error;
pub mod http_transport;
pub mod prompts;
pub mod protocol;
pub mod resources;
pub mod server;
pub mod tools;

pub use error::McpError;
pub use http_transport::{
    DEFAULT_BEARER_TOKEN_ENV, DEFAULT_MAX_HTTP_BODY_BYTES, DEFAULT_MAX_HTTP_CONNECTIONS,
    DEFAULT_STREAMABLE_HTTP_BIND, MAX_ACTIVE_MCP_SESSIONS, MAX_HTTP_HEADER_BYTES,
    MCP_PROTOCOL_VERSION_HEADER, MCP_SESSION_ID_HEADER, StreamableHttpConfig,
    bind_streamable_http_listener, run_streamable_http_server, serve_streamable_http_on_listener,
};
pub use prompts::{
    PROMPT_AUDIT_AGENT_SECURITY, PROMPT_PREPARE_SAFE_CLEANUP, PROMPT_TRIAGE_DISK_BLOAT,
    PROMPT_VERIFY_BACKUP_READINESS, get_prompt, list_prompts,
};
pub use protocol::{
    CallToolResult, GetPromptResult, JsonRpcError, JsonRpcNotification, JsonRpcResponse,
    MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_LEGACY, ProgressNotificationParams, ProgressToken,
    PromptArgument, PromptDefinition, PromptMessage, PromptMessageContent, ReadResourceResult,
    ResourceContents, ResourceDefinition, ResourceTemplateDefinition,
    SUPPORTED_MCP_PROTOCOL_VERSIONS, ToolAnnotations, ToolContent, ToolDefinition, error_codes,
    negotiate_protocol_version,
};
pub use resources::{
    RESOURCE_BACKUPS_STATUS, RESOURCE_CONFIG, RESOURCE_FORECAST, RESOURCE_HEALTH,
    RESOURCE_LOGS_RECENT, RESOURCE_SNAPSHOTS, RESOURCE_TEMPLATE_PLAN, list_resource_templates,
    list_resources, read_resource,
};
pub use server::{
    DEFAULT_RATE_LIMIT_BURST, DEFAULT_RATE_LIMIT_PER_SEC, ENV_MCP_RATE_LIMIT_BURST,
    ENV_MCP_RATE_LIMIT_RPS, MAX_JSON_RPC_LINE_BYTES, McpRateLimitConfig, McpServerOptions,
    handle_json_rpc_line, handle_json_rpc_line_with_options, run_reader_writer,
    run_reader_writer_with_options, run_stdio_server, run_stdio_server_with_options,
};
pub use tools::{
    DEFAULT_MCP_TOOL_TIMEOUT_SECS, ENV_MCP_ALLOW_SENSITIVE_PATHS, ENV_MCP_ALLOWED_ROOTS,
    ENV_MCP_PROFILE, ENV_MCP_TOOL_TIMEOUT_SECS, MAX_PACKAGE_LIST_ITEMS, MAX_ROOT_LIST_ITEMS,
    McpExecutionOptions, McpPathJailConfig, McpProfile, McpProgressSink,
    TOOL_AGENT_FLIGHT_SESSIONS, TOOL_AGENT_QUOTAS, TOOL_AGENT_USAGE_SUMMARY,
    TOOL_ALIAS_FIND_LARGE_FILES, TOOL_ALIAS_SCAN_BROKEN_FILES, TOOL_ALIAS_SCAN_MEDIA_DUPLICATES,
    TOOL_ALIAS_SCAN_OPTIMIZATIONS, TOOL_AUDIT_PERMISSIONS, TOOL_AUDIT_PERSISTENCE,
    TOOL_AUDIT_SECRET_HYGIENE, TOOL_BACKUP_HEALTH, TOOL_CAUSAL_FORENSICS,
    TOOL_CLOUD_STORAGE_SUMMARY, TOOL_DEV_INFRA_SUMMARY, TOOL_DIFF_DISK_SNAPSHOTS,
    TOOL_EXPLAIN_ENTITY, TOOL_EXPORT_MACHINE_BUNDLE, TOOL_FILE_LOCKS, TOOL_FIND_EXACT_DUPLICATES,
    TOOL_FIND_LARGE_FILES, TOOL_FLEET_STATUS, TOOL_FORECAST_DISK, TOOL_GGUF_VRAM_ADVISOR,
    TOOL_HELPER_STATUS, TOOL_INSPECT_PROCESS, TOOL_JUNK_REPORT, TOOL_LINT_CLEANERML,
    TOOL_LIST_AGENTS, TOOL_LIST_AI_MODELS, TOOL_LIST_APPS, TOOL_LIST_AUDIT_LOGS,
    TOOL_LIST_BROWSER_EXTENSIONS, TOOL_LIST_GIT_WORKTREES, TOOL_LIST_INSTALL_TRACES,
    TOOL_LIST_POLICY_ENVELOPES, TOOL_LIST_SNAPSHOTS, TOOL_LIST_STARTUP, TOOL_LIST_TRASH,
    TOOL_LIST_VAULT_ENTRIES, TOOL_MCP_FIREWALL, TOOL_MCP_SECURITY_AUDIT,
    TOOL_NETWORK_TIMELINE_SUMMARY, TOOL_NIX_GCROOTS, TOOL_PACKAGE_DISK_OWNERSHIP,
    TOOL_PLAN_CLEANUP, TOOL_PLAN_UNIVERSAL_UPGRADE, TOOL_POLICY_VALIDATE, TOOL_POOL_HEALTH,
    TOOL_PROFILE_BOOT_TIME, TOOL_PROPOSE_CLEANUP_PLAN, TOOL_QUARANTINE_LIST,
    TOOL_SAMPLE_DEEP_SENSORS, TOOL_SAMPLE_PROCESS_BANDWIDTH, TOOL_SAMPLE_SLEEP_BLOCKERS,
    TOOL_SAMPLE_SOCKETS, TOOL_SCAN_AGENT_STORAGE, TOOL_SCAN_BROKEN_FILES, TOOL_SCAN_DISK_TREE,
    TOOL_SCAN_JUNK, TOOL_SCAN_MEDIA_DUPLICATES, TOOL_SCAN_OPTIMIZATIONS, TOOL_SCAN_PUP,
    TOOL_SEARCH_LOST_PARTITIONS, TOOL_SMART_CARE, TOOL_SMART_CARE_CONTEXT, TOOL_SMART_STORY,
    TOOL_SPACE_RECLAIMED_ANALYTICS, TOOL_SYSTEM_HEALTH, TOOL_VERIFY_AUDIT_CHAIN,
    TOOL_VOLUME_SPACE_BREAKDOWN, call_tool, call_tool_cancellable,
    call_tool_rpc_cancellable_with_options, call_tool_rpc_cancellable_with_options_and_progress,
    canonical_broomie_tool_name, list_tools, list_tools_for_profile, normalize_tool_name,
};
