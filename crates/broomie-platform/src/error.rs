use thiserror::Error;

/// Errors returned by `broomie-platform` operations.
#[derive(Debug, Error)]
pub enum PlatformError {
    /// Failed to resolve standard OS or user directories.
    #[error("failed to resolve home/standard directory: {0}")]
    PathResolution(String),

    /// An I/O error occurred while inspecting system or process state.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// A system telemetry backend (`sysinfo`) error occurred.
    #[error("system inspection error: {0}")]
    System(String),

    /// Signaling or terminating a process failed or was blocked by self-protection.
    #[error("process signal failed for PID {pid}: {reason}")]
    SignalFailed {
        /// Target process or process-group ID.
        pid: u32,
        /// Human-readable reason for failure.
        reason: String,
    },

    /// Attempted to target a protected PID (0, 1, self, shell, or terminal).
    #[error("refused to signal protected PID {pid} ({reason})")]
    ProtectedProcess {
        /// Protected PID.
        pid: u32,
        /// Explanation of why the PID is protected.
        reason: String,
    },

    /// Operation is unsupported on the current platform.
    #[error("unsupported on this platform: {0}")]
    Unsupported(String),
}
