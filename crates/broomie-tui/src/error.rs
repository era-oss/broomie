use thiserror::Error;

/// Errors produced by the `broomie-tui` terminal interface.
#[derive(Debug, Error)]
pub enum TuiError {
    #[error("terminal I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("core backend error: {0}")]
    Core(#[from] broomie_core::BroomieError),

    #[error("clipboard error: {0}")]
    Clipboard(String),

    #[error("elevation execution error: {0}")]
    Elevation(String),
}
