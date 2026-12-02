use thiserror::Error;

/// Errors returned by `broomie-monitor` telemetry, agent reaping, and Junk Radar operations.
#[derive(Debug, Error)]
pub enum MonitorError {
    /// Failed to initialize or query `sysinfo`.
    #[error("system telemetry error: {0}")]
    Sysinfo(String),

    /// Platform inspection or signaling failure.
    #[error("platform error: {0}")]
    Platform(#[from] broomie_platform::PlatformError),

    /// SQLite storage error.
    #[error("storage error: {0}")]
    Storage(#[from] broomie_storage::StorageError),

    /// Filesystem or process I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to parse agent signature TOML configuration.
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    /// Failed to serialize report or telemetry JSON.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// OS timer installation/removal command failed.
    #[error("timer command failed: {0}")]
    TimerCommand(String),

    /// Filesystem watcher initialization or monitoring failure.
    #[error("filesystem watcher error: {0}")]
    Watcher(#[from] notify::Error),

    /// Attempted to target a protected process (PID 0, 1, self, shell, or terminal).
    #[error("refusing to signal protected process PID {0}")]
    ProtectedProcess(u32),

    /// Invalid or inapplicable reap action.
    #[error("invalid reap action: {0}")]
    InvalidAction(String),
}
