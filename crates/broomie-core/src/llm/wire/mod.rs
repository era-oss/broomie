//! Pure offline synchronous HTTP wire protocol adapters for all 5 BYOK LLM wire dialects.

pub mod anthropic;
pub mod gemini;
pub mod ollama;
pub mod openai_chat;
pub mod openai_responses;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::error::LlmError;
use super::sanitize::SanitizedPrompt;
use super::types::{
    LlmAuthKind, LlmModelDescriptor, LlmProfile, LlmProtocol, LlmRawCompletion, LlmReasoningEffort,
    LlmStructuredExplanation, LlmStructuredMode,
};

/// HTTP verb produced by offline [`LlmProtocolAdapter`] encoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireHttpMethod {
    Get,
    Post,
}

/// Self-contained HTTP request assembled without performing network I/O.
#[derive(Clone)]
pub struct WireHttpRequest {
    pub method: WireHttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

impl std::fmt::Debug for WireHttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireHttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers_count", &self.headers.len())
            .field("body_bytes", &self.body.as_ref().map(Vec::len))
            .finish()
    }
}

/// Pure offline encoder/decoder interface implemented by each provider protocol dialect.
pub trait LlmProtocolAdapter: Send + Sync {
    /// Builds the HTTP request for generating a structured/plain-English artifact explanation.
    fn build_explain_request(
        &self,
        profile: &LlmProfile,
        prompt: &SanitizedPrompt,
        structured_mode: LlmStructuredMode,
        api_key: Option<&Zeroizing<String>>,
    ) -> Result<WireHttpRequest, LlmError>;

    /// Decodes a 2xx response payload into [`LlmRawCompletion`], clamping untrusted safety flags.
    fn parse_explain_response(
        &self,
        body: &[u8],
        used_mode: LlmStructuredMode,
        default_model: &str,
    ) -> Result<LlmRawCompletion, LlmError>;

    /// Builds an HTTP request for discovering available models (`Ok(None)` if unsupported).
    fn build_list_models_request(
        &self,
        profile: &LlmProfile,
        api_key: Option<&Zeroizing<String>>,
    ) -> Result<Option<WireHttpRequest>, LlmError>;

    /// Parses a 2xx model-listing response into [`LlmModelDescriptor`] items.
    fn parse_list_models_response(&self, body: &[u8]) -> Result<Vec<LlmModelDescriptor>, LlmError>;
}

/// Returns the static wire adapter for `protocol`.
#[must_use]
pub fn adapter_for_protocol(protocol: LlmProtocol) -> &'static dyn LlmProtocolAdapter {
    match protocol {
        LlmProtocol::OpenAiChat => &openai_chat::OPENAI_CHAT_ADAPTER,
        LlmProtocol::OpenAiResponses => &openai_responses::OPENAI_RESPONSES_ADAPTER,
        LlmProtocol::AnthropicMessages => &anthropic::ANTHROPIC_ADAPTER,
        LlmProtocol::GeminiGenerateContent => &gemini::GEMINI_ADAPTER,
        LlmProtocol::OllamaChat => &ollama::OLLAMA_ADAPTER,
    }
}

/// Computes the ordered fallback sequence of [`LlmStructuredMode`]s to attempt.
#[must_use]
pub fn structured_mode_attempts(
    requested: LlmStructuredMode,
    protocol: LlmProtocol,
) -> Vec<LlmStructuredMode> {
    match requested {
        LlmStructuredMode::Auto => match protocol {
            LlmProtocol::OpenAiChat | LlmProtocol::AnthropicMessages => vec![
                LlmStructuredMode::NativeJsonSchema,
                LlmStructuredMode::ToolUse,
                LlmStructuredMode::PromptJson,
            ],
            LlmProtocol::OpenAiResponses => vec![
                LlmStructuredMode::NativeJsonSchema,
                LlmStructuredMode::ToolUse,
                LlmStructuredMode::PromptJson,
            ],
            LlmProtocol::GeminiGenerateContent | LlmProtocol::OllamaChat => vec![
                LlmStructuredMode::NativeJsonSchema,
                LlmStructuredMode::PromptJson,
            ],
        },
        explicit => vec![explicit],
    }
}

/// Canonical strict JSON schema requested from supporting LLM endpoints.
#[must_use]
pub fn explanation_json_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "title": { "type": "string" },
            "summary": { "type": "string" },
            "category": { "type": "string" },
            "safety_notes": { "type": "string" },
            "model_risk_hint": { "type": ["string", "null"] }
        },
        "required": ["title", "summary", "category", "safety_notes", "model_risk_hint"],
        "additionalProperties": false
    })
}

/// Gemini-compatible OpenAPI subset JSON schema (uses `"nullable": true` instead of type arrays).
#[must_use]
pub fn gemini_explanation_json_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "title": { "type": "string" },
            "summary": { "type": "string" },
            "category": { "type": "string" },
            "safety_notes": { "type": "string" },
            "model_risk_hint": { "type": "string", "nullable": true }
        },
        "required": ["title", "summary", "category", "safety_notes"]
    })
}

/// Strips optional markdown ```json fences and parses [`LlmStructuredExplanation`], ALWAYS clamping
/// `safe_to_disable_or_clean = false`.
#[must_use]
pub fn parse_structured_explanation_text(raw: &str) -> Option<LlmStructuredExplanation> {
    let trimmed = strip_json_code_fence(raw.trim());
    let val: Value = serde_json::from_str(trimmed).ok().or_else(|| {
        let start = trimmed.find('{')?;
        let end = trimmed.rfind('}')?;
        if end > start {
            serde_json::from_str(&trimmed[start..=end]).ok()
        } else {
            None
        }
    })?;
    parse_structured_explanation_value(&val)
}

/// Parses a JSON [`Value`] object into [`LlmStructuredExplanation`], ALWAYS clamping
/// `safe_to_disable_or_clean = false`.
#[must_use]
pub fn parse_structured_explanation_value(val: &Value) -> Option<LlmStructuredExplanation> {
    let obj = val.as_object()?;
    let summary = obj
        .get("summary")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let title = obj
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("System Artifact")
        .to_string();
    let category = obj
        .get("category")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Unknown")
        .to_string();
    let safety_notes = obj
        .get("safety_notes")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let model_risk_hint = obj
        .get("model_risk_hint")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut out = LlmStructuredExplanation {
        title,
        summary,
        category,
        safety_notes,
        model_risk_hint,
        safe_to_disable_or_clean: false,
    };
    out.clamp_untrusted_safety();
    Some(out)
}

fn strip_json_code_fence(raw: &str) -> &str {
    let without_prefix = if let Some(rest) = raw.strip_prefix("```json") {
        rest
    } else if let Some(rest) = raw.strip_prefix("```JSON") {
        rest
    } else if let Some(rest) = raw.strip_prefix("```") {
        rest
    } else {
        return raw;
    };
    without_prefix
        .trim_start()
        .strip_suffix("```")
        .map_or(without_prefix.trim(), str::trim)
}

pub(super) fn normalized_base_endpoint(profile: &LlmProfile) -> Result<String, LlmError> {
    let trimmed = profile.endpoint.trim();
    if trimmed.is_empty() {
        return Err(LlmError::InvalidProfile(
            "endpoint URL must not be empty".to_string(),
        ));
    }
    if trimmed.contains('?') && profile.auth_kind == LlmAuthKind::XGoogApiKey {
        return Err(LlmError::SecurityPolicyViolation(
            "Gemini endpoint must not contain query parameters; credentials belong strictly in x-goog-api-key header"
                .to_string(),
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

pub(super) fn append_auth_headers(
    profile: &LlmProfile,
    api_key: Option<&Zeroizing<String>>,
    headers: &mut Vec<(String, String)>,
) -> Result<(), LlmError> {
    match profile.auth_kind {
        LlmAuthKind::None => {}
        LlmAuthKind::Bearer => {
            let secret = api_key.ok_or_else(|| LlmError::MissingCredential {
                profile_id: profile.id.clone(),
                detail: "missing Bearer API key".to_string(),
            })?;
            headers.push((
                "Authorization".to_string(),
                format!("Bearer {}", secret.as_str()),
            ));
        }
        LlmAuthKind::XApiKey => {
            let secret = api_key.ok_or_else(|| LlmError::MissingCredential {
                profile_id: profile.id.clone(),
                detail: "missing x-api-key".to_string(),
            })?;
            headers.push(("x-api-key".to_string(), secret.as_str().to_string()));
        }
        LlmAuthKind::XGoogApiKey => {
            let secret = api_key.ok_or_else(|| LlmError::MissingCredential {
                profile_id: profile.id.clone(),
                detail: "missing x-goog-api-key".to_string(),
            })?;
            headers.push(("x-goog-api-key".to_string(), secret.as_str().to_string()));
        }
        LlmAuthKind::AzureApiKey => {
            let secret = api_key.ok_or_else(|| LlmError::MissingCredential {
                profile_id: profile.id.clone(),
                detail: "missing Azure api-key header".to_string(),
            })?;
            headers.push(("api-key".to_string(), secret.as_str().to_string()));
        }
    }
    Ok(())
}

pub(super) fn append_extra_headers(
    profile: &LlmProfile,
    headers: &mut Vec<(String, String)>,
) -> Result<(), LlmError> {
    for (k, v) in &profile.extra_headers {
        let name = k.trim();
        let val = v.trim();
        if name.is_empty() || name.contains(['\r', '\n', ':']) || val.contains(['\r', '\n']) {
            return Err(LlmError::InvalidProfile(format!(
                "invalid custom header `{name}`"
            )));
        }
        headers.push((name.to_string(), val.to_string()));
    }
    Ok(())
}

pub(super) fn reasoning_effort_str(effort: LlmReasoningEffort) -> Option<&'static str> {
    match effort {
        LlmReasoningEffort::Default => None,
        LlmReasoningEffort::None => Some("none"),
        LlmReasoningEffort::Low => Some("low"),
        LlmReasoningEffort::Medium => Some("medium"),
        LlmReasoningEffort::High => Some("high"),
    }
}

pub(super) fn serialize_json_body(body: &Value) -> Result<Vec<u8>, LlmError> {
    serde_json::to_vec(body).map_err(|e| LlmError::WireProtocol(e.to_string()))
}

pub(super) fn parse_json_response(body: &[u8]) -> Result<Value, LlmError> {
    serde_json::from_slice(body)
        .map_err(|e| LlmError::WireProtocol(format!("malformed JSON response: {e}")))
}

pub(super) fn effective_model_name(profile: &LlmProfile) -> Result<&str, LlmError> {
    let trimmed = profile.model.trim();
    if trimmed.is_empty() {
        return Err(LlmError::InvalidProfile(
            "LLM profile `model` must not be empty".to_string(),
        ));
    }
    Ok(trimmed)
}
