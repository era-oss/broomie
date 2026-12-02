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

    /// Scan was cancelled via [`tokio_util::sync::CancellationToken`].
    #[error("Scan cancelled")]
    Cancelled,
}
