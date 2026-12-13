use std::path::PathBuf;

use miette::Diagnostic;
use thiserror::Error;

/// Safety guard violations raised when a clean target fails path, symlink, privilege, or process checks.
#[derive(Debug, Error, Diagnostic)]
pub enum SafetyError {
    /// Target or resolved symlink path falls inside a protected OS, home, credential, `.git`, or `.env` path.
    #[error("protected path cannot be cleaned: {path} ({reason})")]
    #[diagnostic(code(broomie::safety::protected_path))]
    ProtectedPath { path: PathBuf, reason: String },

    /// Symlink target escapes the permitted `allowed_root` boundary.
    #[error("symlink escape rejected: {path} points to {target} outside {allowed_root}")]
    #[diagnostic(code(broomie::safety::symlink_escape))]
    SymlinkEscape {
        path: PathBuf,
        target: PathBuf,
        allowed_root: PathBuf,
    },

    /// Active process holds locks or is currently using the target resource.
    #[error("active process guard blocked clean on {path} (PIDs: {pids:?})")]
    #[diagnostic(code(broomie::safety::active_process))]
    ActiveProcess { path: PathBuf, pids: Vec<u32> },

    /// Process table probe failed or was inconclusive for a process-guarded target (fail-closed).
    #[error("Process probe inconclusive (fail-closed) for {path}: {reason}")]
    #[diagnostic(code(broomie::safety::process_probe_inconclusive))]
    ProcessProbeInconclusive { path: PathBuf, reason: String },

    /// Active SQLite WAL/SHM journal indicates recent write activity alongside the database.
    #[error("Active SQLite WAL in-use for {path} ({wal_path})")]
    #[diagnostic(code(broomie::safety::sqlite_wal_active))]
    SqliteWalActive { path: PathBuf, wal_path: PathBuf },

    /// Action requires elevated privileges that the current session does not hold.
    #[error("item requires elevation ({command}): {path}")]
    #[diagnostic(code(broomie::safety::requires_elevation))]
    RequiresElevation { path: PathBuf, command: String },

    /// Target path is invalid or malformed for the requested operation.
    #[error("invalid clean target {path}: {reason}")]
    #[diagnostic(code(broomie::safety::invalid_path))]
    InvalidPath { path: PathBuf, reason: String },

    /// Filesystem I/O failure during validation or removal.
    #[error("I/O error on {path}: {source}")]
    #[diagnostic(code(broomie::safety::io))]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Moving an item to the OS Trash failed.
    #[error("failed to move {path} to Trash: {reason}")]
    #[diagnostic(code(broomie::safety::trash_failed))]
    TrashFailed { path: PathBuf, reason: String },
}

/// Top-level error type returned by `broomie-core` operations.
#[derive(Debug, Error, Diagnostic)]
pub enum BroomieError {
    /// A safety invariant was violated by a clean target.
    #[error("safety violation: {0}")]
    #[diagnostic(code(broomie::core::safety_violation))]
    SafetyViolation(#[from] SafetyError),

    /// Platform detection, path resolution, or process inspection/signaling failed.
    #[error("platform error: {0}")]
    Platform(#[from] broomie_platform::PlatformError),

    /// SQLite persistence or query failed.
    #[error("storage error: {0}")]
    Storage(#[from] broomie_storage::StorageError),

    /// Cleaner module or rule engine failed.
    #[error("cleaner error: {0}")]
    Cleaner(#[from] broomie_cleaners::CleanerError),

    /// Resource monitor, agent reaper, or Junk Radar failed.
    #[error("monitor error: {0}")]
    Monitor(#[from] broomie_monitor::MonitorError),

    /// Disk, duplicate, startup, or uninstaller analyzer failed.
    #[error("analyzer error: {0}")]
    Analyzer(#[from] broomie_analyzer::AnalyzerError),

    /// Data recovery engine failed.
    #[error("recovery error: {0}")]
    Recovery(#[from] broomie_recovery::RecoveryError),

    /// Failed to parse `config.toml`.
    #[error("failed to parse configuration TOML: {0}")]
    ConfigParse(#[from] toml::de::Error),

    /// Failed to serialize `config.toml`.
    #[error("failed to serialize configuration TOML: {0}")]
    ConfigSerialize(#[from] toml::ser::Error),

    /// Generic I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Operation was cancelled via `CancellationToken`.
    #[error("operation cancelled")]
    Cancelled,

    /// External CLI cleanup command failed.
    #[error("command `{program}` failed: {reason}")]
    CommandFailed { program: String, reason: String },

    /// GitHub release metadata could not be checked because DNS or the network was unavailable.
    #[error("update check unavailable: {0}")]
    UpdateCheckUnavailable(String),

    /// Privilege elevation authentication failed (e.g. incorrect sudo password).
    #[error("elevation authentication failed: {0}")]
    #[diagnostic(code(broomie::elevation::auth_failed))]
    ElevationAuthFailed(String),

    /// Requested entity (app, startup item, etc.) was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Connected daemon binary/protocol build does not match the client while busy.
    #[error(
        "daemon build mismatch (running={running_build_id}, client={client_build_id}, active_jobs={active_jobs}, active_mutating_tasks={active_mutating_tasks})"
    )]
    DaemonBuildMismatch {
        running_build_id: String,
        client_build_id: String,
        active_jobs: usize,
        active_mutating_tasks: usize,
    },

    /// Running daemon has active background jobs or mutating tasks blocking non-forced self-update.
    #[error(
        "daemon busy with active background work (active_jobs={active_jobs}, active_mutating_tasks={active_mutating_tasks}); use Force Update to stop background work and continue"
    )]
    DaemonBusy {
        active_jobs: usize,
        active_mutating_tasks: usize,
    },

    /// Backend is strictly read-only and refused a mutating operation.
    #[error("read-only backend: {0}")]
    ReadOnly(String),

    /// Catch-all operational error.
    #[error("{0}")]
    Other(String),
}

impl BroomieError {
    /// Returns `(active_jobs, active_mutating_tasks)` when this error is [`BroomieError::DaemonBusy`].
    pub fn daemon_busy_counts(&self) -> Option<(usize, usize)> {
        match self {
            Self::DaemonBusy {
                active_jobs,
                active_mutating_tasks,
            } => Some((*active_jobs, *active_mutating_tasks)),
            _ => None,
        }
    }

    /// Returns `true` when this error is [`BroomieError::DaemonBusy`].
    pub fn is_daemon_busy(&self) -> bool {
        matches!(self, Self::DaemonBusy { .. })
    }
}

/// Returns `true` when a serialized [`CoreEvent::Error`] message came from [`BroomieError::DaemonBusy`].
pub fn is_daemon_busy_error_message(msg: &str) -> bool {
    msg.contains("daemon busy with active background work")
}
