use thiserror::Error;

/// Errors returned by the `broomie-mcp` stdio JSON-RPC server.
#[derive(Debug, Error)]
pub enum McpError {
    /// I/O error reading from stdin or writing to stdout.
    #[error("stdio I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid parameters supplied to a JSON-RPC method or tool call.
    #[error("invalid params: {0}")]
    InvalidParams(String),

    /// Underlying `broomie-core` execution error.
    #[error("core backend error: {0}")]
    Core(#[from] broomie_core::BroomieError),

    /// Expected `CoreEvent` was not emitted by the backend.
    #[error("backend did not emit expected event: {0}")]
    MissingEvent(&'static str),

    /// Tool execution exceeded the configured per-tool timeout.
    #[error("tool '{tool}' timed out after {timeout_secs}s")]
    Timeout { tool: String, timeout_secs: u64 },
}
