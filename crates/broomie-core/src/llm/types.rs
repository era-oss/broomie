//! Core domain types for Broomie's multi-protocol BYOK LLM subsystem.

use serde::{Deserialize, Serialize};

/// Supported wire protocol adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LlmProtocol {
    /// OpenAI `/chat/completions` and compatible endpoints (Groq, DeepSeek, Mistral, Together, xAI,
    /// OpenRouter, Azure Foundry/Classic, Bedrock Mantle, LM Studio).
    #[default]
    OpenAiChat,
    /// OpenAI `/responses` with `store: false` and flattened `text.format`.
    OpenAiResponses,
    /// Anthropic `/v1/messages` with `x-api-key` + `anthropic-version` headers.
    AnthropicMessages,
    /// Google Gemini `:generateContent` with `x-goog-api-key` header and thinking-part filtering.
    GeminiGenerateContent,
    /// Ollama native `/api/chat` (`stream: false`) + `/api/tags` discovery.
    OllamaChat,
}

impl LlmProtocol {
    /// Stable lowercase identifier for telemetry and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiChat => "openai_chat",
            Self::OpenAiResponses => "openai_responses",
            Self::AnthropicMessages => "anthropic_messages",
            Self::GeminiGenerateContent => "gemini_generate_content",
            Self::OllamaChat => "ollama_chat",
        }
    }
}

/// HTTP authentication mechanism used when signing requests for a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LlmAuthKind {
    /// `Authorization: Bearer <secret>`.
    #[default]
    Bearer,
    /// `x-api-key: <secret>` (Anthropic).
    XApiKey,
    /// `x-goog-api-key: <secret>` (Gemini — never via `?key=` URL query params).
    XGoogApiKey,
    /// `api-key: <secret>` (Azure AI Foundry / Azure OpenAI Classic).
    AzureApiKey,
    /// Unauthenticated (local Ollama / LM Studio).
    None,
}

/// Four-tier outbound SSRF & TLS enforcement policy for LLM profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LlmNetworkPolicy {
    /// Only loopback addresses (`127.0.0.1`, `::1`, `localhost`) over HTTP or HTTPS.
    LocalOnly,
    /// Strictly HTTPS over globally routable public IPs; blocks loopback, RFC1918, CGNAT, and
    /// cloud/link-local metadata. Default for remote cloud endpoints.
    #[default]
    TrustedCloudHttps,
    /// HTTPS allowing loopback and private LAN/RFC1918/CGNAT/Tailscale subnets while still blocking
    /// link-local and cloud metadata endpoints (`169.254.169.254`, etc.).
    PrivateNetworkHttps,
    /// Public IPs plus explicit `allowed_cidrs` configured on the profile/config.
    CustomCidrs,
}

/// Strategy used to obtain structured JSON explanations from a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LlmStructuredMode {
    /// Try native JSON Schema (or tool-use where preferred) and automatically fall back through
    /// tool-use / prompt-JSON if the endpoint rejects schema features (`400`/`422`).
    #[default]
    Auto,
    /// Provider-native strict JSON Schema output (`response_format`, `text.format`,
    /// `output_config.format`, `responseJsonSchema`, or Ollama `format`).
    NativeJsonSchema,
    /// Provider function/tool-calling with enforced JSON parameters.
    ToolUse,
    /// Instruct JSON output cleanly inside system/developer prompts without native schema enforcement.
    PromptJson,
}

/// Optional reasoning-effort hint for reasoning-capable models.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LlmReasoningEffort {
    #[default]
    Default,
    None,
    Low,
    Medium,
    High,
}

fn default_max_output_tokens() -> u32 {
    512
}

fn default_timeout_secs() -> u64 {
    20
}

fn default_openrouter_zdr() -> bool {
    false
}

/// Non-secret user-configured LLM profile stored cleanly in `config.toml` (zero plaintext keys).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmProfile {
    /// Stable profile identifier (`[A-Za-z0-9._-]`, 1..=64 chars). Stored in keychain under
    /// `"llm_profile:<id>"`.
    pub id: String,
    /// Human-readable display name shown in UI/CLI selectors.
    pub display_name: String,
    /// Optional preset identifier from [`crate::llm::presets::LLM_PRESETS`].
    pub preset_id: Option<String>,
    /// Wire protocol adapter.
    pub protocol: LlmProtocol,
    /// Header credential scheme.
    pub auth_kind: LlmAuthKind,
    /// Base endpoint URL (e.g. `https://api.openai.com/v1` or `http://127.0.0.1:11434`).
    pub endpoint: String,
    /// Target model identifier (or Azure deployment ID when `azure_deployment` is unset).
    pub model: String,
    /// Optional explicit Azure OpenAI deployment name.
    pub azure_deployment: Option<String>,
    /// Optional Azure OpenAI API version (e.g. `2024-10-21`).
    pub azure_api_version: Option<String>,
    /// Optional environment variable name consulted only if OS keychain has no entry for `id`.
    /// NEVER stores the secret value itself.
    pub api_key_env: Option<String>,
    /// Four-tier network & SSRF enforcement tier.
    pub network_policy: LlmNetworkPolicy,
    /// Explicit IP/CIDR allowlist used when `network_policy == LlmNetworkPolicy::CustomCidrs`.
    pub allowed_cidrs: Vec<String>,
    /// Structured JSON extraction strategy (`Auto` falls back gracefully on 400/422).
    pub structured_mode: LlmStructuredMode,
    /// Optional reasoning-effort hint.
    pub reasoning_effort: LlmReasoningEffort,
    /// When `true` on OpenRouter-compatible endpoints, enforces `provider: { data_collection: "deny", zdr: true }`.
    #[serde(default = "default_openrouter_zdr")]
    pub openrouter_zdr: bool,
    /// Optional sampling temperature.
    pub temperature: Option<f32>,
    /// Output token limit (`default = 512`).
    #[serde(default = "default_max_output_tokens")]
    pub max_output_tokens: u32,
    /// Per-request HTTP timeout in seconds (`default = 20`).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Optional custom extra headers sent alongside auth headers (values redacted in `Debug`).
    pub extra_headers: Vec<(String, String)>,
}

impl Default for LlmProfile {
    fn default() -> Self {
        Self {
            id: "default".to_string(),
            display_name: "OpenAI".to_string(),
            preset_id: Some("openai-chat".to_string()),
            protocol: LlmProtocol::OpenAiChat,
            auth_kind: LlmAuthKind::Bearer,
            endpoint: "https://api.openai.com/v1".to_string(),
            model: "gpt-4o-mini".to_string(),
            azure_deployment: None,
            azure_api_version: None,
            api_key_env: None,
            network_policy: LlmNetworkPolicy::TrustedCloudHttps,
            allowed_cidrs: Vec::new(),
            structured_mode: LlmStructuredMode::Auto,
            reasoning_effort: LlmReasoningEffort::Default,
            openrouter_zdr: false,
            temperature: None,
            max_output_tokens: default_max_output_tokens(),
            timeout_secs: default_timeout_secs(),
            extra_headers: Vec::new(),
        }
    }
}

impl std::fmt::Debug for LlmProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmProfile")
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .field("preset_id", &self.preset_id)
            .field("protocol", &self.protocol)
            .field("auth_kind", &self.auth_kind)
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("azure_deployment", &self.azure_deployment)
            .field("azure_api_version", &self.azure_api_version)
            .field("api_key_env", &self.api_key_env)
            .field("network_policy", &self.network_policy)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("structured_mode", &self.structured_mode)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("openrouter_zdr", &self.openrouter_zdr)
            .field("temperature", &self.temperature)
            .field("max_output_tokens", &self.max_output_tokens)
            .field("timeout_secs", &self.timeout_secs)
            .field(
                "extra_headers",
                &format!("[{} redacted header(s)]", self.extra_headers.len()),
            )
            .finish()
    }
}

/// Metadata descriptor passed into the pre-flight prompt sanitizer and LLM client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmExplainInput {
    pub kind: String,
    pub identifier: String,
    pub path_hint: Option<String>,
    pub publisher: Option<String>,
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// Structured explanation parsed from a provider response.
///
/// Safety invariant: Broomie ALWAYS clamps `safe_to_disable_or_clean = false` in Rust before
/// exposing any LLM output to callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmStructuredExplanation {
    pub title: String,
    pub summary: String,
    pub category: String,
    pub safety_notes: String,
    #[serde(default)]
    pub model_risk_hint: Option<String>,
    /// Always clamped to `false` for untrusted LLM suggestions in Rust.
    #[serde(default)]
    pub safe_to_disable_or_clean: bool,
}

impl LlmStructuredExplanation {
    /// Forces `safe_to_disable_or_clean = false` so external models can never authorize cleanup.
    pub fn clamp_untrusted_safety(&mut self) {
        self.safe_to_disable_or_clean = false;
    }
}

/// Parsed response returned by wire adapters and [`crate::llm::LlmClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmRawCompletion {
    pub text: String,
    pub structured: Option<LlmStructuredExplanation>,
    pub model: String,
    pub protocol: LlmProtocol,
    pub used_structured_mode: LlmStructuredMode,
    pub finish_reason: Option<String>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

/// Live profile health-check result emitted by `CoreCommand::TestLlmProfile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmProbeResult {
    pub profile_id: String,
    pub ok: bool,
    pub protocol: LlmProtocol,
    pub model: String,
    pub latency_ms: u64,
    pub structured_supported: bool,
    pub detail: String,
}

/// Model metadata descriptor emitted by `CoreCommand::ListLlmModels`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmModelDescriptor {
    pub id: String,
    pub display_name: Option<String>,
    pub provider: String,
}
