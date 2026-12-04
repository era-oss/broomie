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

impl StorageError {
    /// Returns `true` when this error indicates the database on disk uses a
    /// schema version newer than [`crate::LATEST_SCHEMA_VERSION`].
    pub fn is_newer_schema_version(&self) -> bool {
        matches!(
            self,
            Self::DataCorruption(msg)
                if msg.starts_with("database schema version ")
                    && msg.contains(" is newer than supported version ")
        )
    }
}
