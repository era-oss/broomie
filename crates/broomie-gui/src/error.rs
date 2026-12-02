use thiserror::Error;

/// Errors raised by [`crate::GuiAdapter`] and Rune GUI lifecycle operations.
#[derive(Debug, Error)]
pub enum GuiError {
    /// Error returned by the underlying [`broomie_core::CoreBackend`].
    #[error("core backend error: {0}")]
    Core(#[from] broomie_core::BroomieError),

    /// Background event channel closed unexpectedly before a command completed.
    #[error("event stream closed unexpectedly: {0}")]
    ChannelClosed(String),

    /// Operation was cancelled via `CancellationToken`.
    #[error("operation cancelled")]
    Cancelled,

    /// Generic GUI error.
    #[error("{0}")]
    Other(String),
}
