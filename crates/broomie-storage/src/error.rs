use thiserror::Error;

/// Errors returned by `broomie-storage` SQLite operations.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Failed to create parent directories or access database path.
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// SQLite driver or query error.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Lock poisoning or internal synchronization failure.
    #[error("storage synchronization error: {0}")]
    Lock(String),

    /// Corrupt or unparsable timestamp/data in database.
    #[error("invalid stored data: {0}")]
    DataCorruption(String),
}
