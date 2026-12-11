//! Typed errors for external and local BYOK LLM operations with retry classification.

use thiserror::Error;

use crate::error::BroomieError;

/// Failure returned by the BYOK LLM configuration, sanitizer, keychain, wire, or transport layers.
#[derive(Debug, Error)]
pub enum LlmError {
    /// Operation was cancelled via `CancellationToken`.
    #[error("LLM request cancelled")]
    Cancelled,

    /// Outbound AI assistance is disabled by policy or configuration.
    #[error("AI explainer is disabled: {0}")]
    Disabled(String),

    /// Referenced BYOK LLM profile ID does not exist in `BroomieConfig::llm.profiles`.
    #[error("LLM profile `{0}` not found")]
    ProfileNotFound(String),

    /// Profile configuration failed static validation (scheme, model, URL, headers, CIDR, etc.).
    #[error("invalid LLM profile configuration: {0}")]
    InvalidProfile(String),

    /// Required credential could not be loaded from OS keychain or configured env var.
    #[error("missing credential for LLM profile `{profile_id}`: {detail}")]
    MissingCredential { profile_id: String, detail: String },

    /// OS keychain backend unavailable or failed when accessing `llm_profile:<id>`.
    #[error("keychain error for LLM profile: {0}")]
    KeychainError(String),

    /// Blocked by 4-tier SSRF, HTTPS, redirect-zero, or ZDR network policy.
    #[error("LLM network security policy blocked request: {0}")]
    SecurityPolicyViolation(String),

    /// Request exceeded the configured timeout.
    #[error("LLM request timed out: {0}")]
    Timeout(String),

    /// Provider throttled the request (HTTP 429).
    #[error("LLM rate limited: {detail}")]
    RateLimited {
        retry_after_secs: Option<u64>,
        detail: String,
    },

    /// Transient server or gateway failure (HTTP 408 / 409 / 5xx).
    #[error("transient LLM HTTP error ({status}): {detail}")]
    TransientHttp { status: u16, detail: String },

    /// Non-retryable client or authentication error (HTTP 400 / 401 / 403 / 404 / 422).
    #[error("LLM request failed ({status}): {detail}")]
    FatalHttp { status: u16, detail: String },

    /// Transport connection or DNS resolution error.
    #[error("LLM network error: {0}")]
    Network(String),

    /// Wire serialization, deserialization, or malformed provider payload error.
    #[error("LLM protocol error: {0}")]
    WireProtocol(String),

    /// HTTP client feature (`http-client`) is disabled at compile time.
    #[error("LLM HTTP transport unavailable: {0}")]
    FeatureDisabled(String),
}

impl LlmError {
    /// Returns `true` only for transient failures safe to retry with bounded backoff.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::RateLimited { .. }
                | Self::TransientHttp { .. }
                | Self::Timeout(_)
                | Self::Network(_)
        )
    }

    /// Maps an HTTP response status code into [`LlmError::RateLimited`],
    /// [`LlmError::TransientHttp`], or [`LlmError::FatalHttp`] using a pre-redacted detail string.
    #[must_use]
    pub fn from_http_status(status: u16, retry_after_secs: Option<u64>, detail: String) -> Self {
        if status == 429 {
            Self::RateLimited {
                retry_after_secs,
                detail,
            }
        } else if status == 408 || status == 409 || (500..=599).contains(&status) {
            Self::TransientHttp { status, detail }
        } else {
            Self::FatalHttp { status, detail }
        }
    }
}

impl From<LlmError> for BroomieError {
    fn from(err: LlmError) -> Self {
        match err {
            LlmError::Cancelled => BroomieError::Cancelled,
            LlmError::ProfileNotFound(id) => BroomieError::NotFound(format!("LLM profile `{id}`")),
            other => BroomieError::Other(other.to_string()),
        }
    }
}
