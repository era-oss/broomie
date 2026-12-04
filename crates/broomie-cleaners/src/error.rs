use thiserror::Error;

/// Errors produced by `broomie-cleaners` during rule loading, scanning, or SQLite maintenance.
#[derive(Debug, Error)]
pub enum CleanerError {
    /// Filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Declarative TOML rule deserialization failure.
    #[error("TOML rule parse error: {0}")]
    Toml(#[from] toml::de::Error),

    /// Glob pattern compilation failure.
    #[error("Invalid glob pattern: {0}")]
    Glob(#[from] globset::Error),

    /// SQLite database vacuum or domain prune failure.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Platform inspection error.
    #[error("Platform error: {0}")]
    Platform(#[from] broomie_platform::PlatformError),

    /// Rule definition is semantically invalid.
    #[error("Invalid cleaner rule: {0}")]
    InvalidRule(String),

    /// Target path failed safety validation (e.g. OS root or home directory).
    #[error("Invalid cleaner target: {0}")]
    InvalidTarget(String),

    /// Specific cleaner module failed during scan (preserves module ID and name for tracing).
    #[error("module '{module_id}' ({module_name}) failed: {message}")]
    ModuleScanFailed {
        /// Stable cleaner module identifier (e.g. `"dev.projects"`).
        module_id: String,
        /// Human-readable cleaner module name.
        module_name: String,
        /// Underlying failure message.
        message: String,
    },

    /// Scan was cancelled via [`tokio_util::sync::CancellationToken`].
    #[error("Scan cancelled")]
    Cancelled,
}
