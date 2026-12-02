use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by `broomie-analyzer` operations.
#[derive(Debug, Error)]
pub enum AnalyzerError {
    /// An I/O error occurred while scanning or modifying analyzer targets.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Operation was cancelled via `CancellationToken`.
    #[error("analyzer operation cancelled")]
    Cancelled,

    /// Target root path does not exist or cannot be scanned.
    #[error("invalid scan root '{path}': {reason}")]
    InvalidRoot {
        /// Invalid root path.
        path: PathBuf,
        /// Reason the root is invalid.
        reason: String,
    },

    /// External system command failed while querying apps or startup entries.
    #[error("command '{program}' failed: {reason}")]
    CommandFailed {
        /// Program name.
        program: String,
        /// Failure detail.
        reason: String,
    },

    /// Failed to parse application, plist, or unit metadata.
    #[error("parse error: {0}")]
    ParseError(String),

    /// Requested operation is unsupported on the host OS or backend.
    #[error("unsupported analyzer operation: {0}")]
    Unsupported(String),

    /// Error propagated from `broomie-platform`.
    #[error(transparent)]
    Platform(#[from] broomie_platform::PlatformError),
}
