//! Safe read-only stdio MCP server for `broomie`.
//!
//! Exposes 22 strictly read-only inspection and planning tools (`broomie_system_health`,
//! `broomie_scan_junk`, `broomie_list_agents`, `broomie_junk_report`, `find_large_files`,
//! `scan_optimizations`, `broomie_smart_care`, `scan_media_duplicates`, `scan_broken_files`,
//! `broomie_list_trash`, `broomie_list_snapshots`, `broomie_cloud_storage_summary`,
//! `broomie_diff_disk_snapshots`, `broomie_list_browser_extensions`, `broomie_list_ai_models`,
//! `broomie_scan_agent_storage`, `broomie_list_git_worktrees`, `broomie_dev_infra_summary`,
//! `broomie_audit_persistence`, `broomie_audit_secret_hygiene`, `broomie_audit_permissions`, and
//! `broomie_plan_cleanup`) over newline-delimited JSON-RPC 2.0.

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
    TOOL_AUDIT_PERMISSIONS, TOOL_AUDIT_PERSISTENCE, TOOL_AUDIT_SECRET_HYGIENE,
    TOOL_CLOUD_STORAGE_SUMMARY, TOOL_DEV_INFRA_SUMMARY, TOOL_DIFF_DISK_SNAPSHOTS,
    TOOL_FIND_LARGE_FILES, TOOL_JUNK_REPORT, TOOL_LIST_AGENTS, TOOL_LIST_AI_MODELS,
    TOOL_LIST_BROWSER_EXTENSIONS, TOOL_LIST_GIT_WORKTREES, TOOL_LIST_SNAPSHOTS, TOOL_LIST_TRASH,
    TOOL_PLAN_CLEANUP, TOOL_SCAN_AGENT_STORAGE, TOOL_SCAN_BROKEN_FILES, TOOL_SCAN_JUNK,
    TOOL_SCAN_MEDIA_DUPLICATES, TOOL_SCAN_OPTIMIZATIONS, TOOL_SMART_CARE, TOOL_SYSTEM_HEALTH,
    list_tools,
};
