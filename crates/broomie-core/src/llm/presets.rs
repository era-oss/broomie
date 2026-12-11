//! Built-in 15-preset catalog for cloud and local BYOK LLM providers.

use super::types::{LlmAuthKind, LlmNetworkPolicy, LlmProfile, LlmProtocol, LlmStructuredMode};

/// Static metadata describing a curated BYOK LLM provider preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LlmPreset {
    pub id: &'static str,
    pub display_name: &'static str,
    pub default_endpoint: &'static str,
    pub default_model: &'static str,
    pub protocol: LlmProtocol,
    pub auth_kind: LlmAuthKind,
    pub network_policy: LlmNetworkPolicy,
    pub structured_mode: LlmStructuredMode,
    pub default_env_var: Option<&'static str>,
    pub openrouter_zdr: bool,
    pub is_local: bool,
}

impl LlmPreset {
    /// Materializes a [`LlmProfile`] initialized from this preset using `profile_id` and an
    /// optional model override.
    #[must_use]
    pub fn to_profile(
        &self,
        profile_id: impl Into<String>,
        model_override: Option<&str>,
    ) -> LlmProfile {
        LlmProfile {
            id: profile_id.into(),
            display_name: self.display_name.to_string(),
            preset_id: Some(self.id.to_string()),
            protocol: self.protocol,
            auth_kind: self.auth_kind,
            endpoint: self.default_endpoint.to_string(),
            model: model_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(self.default_model)
                .to_string(),
            azure_deployment: None,
            azure_api_version: if self.id == "azure-classic" {
                Some("2024-10-21".to_string())
            } else {
                None
            },
            api_key_env: self.default_env_var.map(str::to_string),
            network_policy: self.network_policy,
            allowed_cidrs: Vec::new(),
            structured_mode: self.structured_mode,
            openrouter_zdr: self.openrouter_zdr,
            ..LlmProfile::default()
        }
    }
}

/// Curated catalog of 15 cloud and local BYOK LLM presets.
pub const LLM_PRESETS: [LlmPreset; 15] = [
    LlmPreset {
        id: "openai-chat",
        display_name: "OpenAI (Chat Completions)",
        default_endpoint: "https://api.openai.com/v1",
        default_model: "gpt-4o-mini",
        protocol: LlmProtocol::OpenAiChat,
        auth_kind: LlmAuthKind::Bearer,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::NativeJsonSchema,
        default_env_var: Some("OPENAI_API_KEY"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "openai-responses",
        display_name: "OpenAI (Responses API)",
        default_endpoint: "https://api.openai.com/v1",
        default_model: "gpt-4o-mini",
        protocol: LlmProtocol::OpenAiResponses,
        auth_kind: LlmAuthKind::Bearer,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::NativeJsonSchema,
        default_env_var: Some("OPENAI_API_KEY"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "anthropic",
        display_name: "Anthropic Claude",
        default_endpoint: "https://api.anthropic.com",
        default_model: "claude-sonnet-4-20250514",
        protocol: LlmProtocol::AnthropicMessages,
        auth_kind: LlmAuthKind::XApiKey,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::Auto,
        default_env_var: Some("ANTHROPIC_API_KEY"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "gemini",
        display_name: "Google Gemini (Native)",
        default_endpoint: "https://generativelanguage.googleapis.com/v1beta",
        default_model: "gemini-2.5-flash",
        protocol: LlmProtocol::GeminiGenerateContent,
        auth_kind: LlmAuthKind::XGoogApiKey,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::NativeJsonSchema,
        default_env_var: Some("GEMINI_API_KEY"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "openrouter-zdr",
        display_name: "OpenRouter (Zero Data Retention)",
        default_endpoint: "https://openrouter.ai/api/v1",
        default_model: "openai/gpt-4o-mini",
        protocol: LlmProtocol::OpenAiChat,
        auth_kind: LlmAuthKind::Bearer,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::Auto,
        default_env_var: Some("OPENROUTER_API_KEY"),
        openrouter_zdr: true,
        is_local: false,
    },
    LlmPreset {
        id: "groq",
        display_name: "Groq",
        default_endpoint: "https://api.groq.com/openai/v1",
        default_model: "llama-3.3-70b-versatile",
        protocol: LlmProtocol::OpenAiChat,
        auth_kind: LlmAuthKind::Bearer,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::Auto,
        default_env_var: Some("GROQ_API_KEY"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "deepseek",
        display_name: "DeepSeek",
        default_endpoint: "https://api.deepseek.com/v1",
        default_model: "deepseek-chat",
        protocol: LlmProtocol::OpenAiChat,
        auth_kind: LlmAuthKind::Bearer,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::PromptJson,
        default_env_var: Some("DEEPSEEK_API_KEY"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "mistral",
        display_name: "Mistral AI",
        default_endpoint: "https://api.mistral.ai/v1",
        default_model: "mistral-small-latest",
        protocol: LlmProtocol::OpenAiChat,
        auth_kind: LlmAuthKind::Bearer,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::NativeJsonSchema,
        default_env_var: Some("MISTRAL_API_KEY"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "together",
        display_name: "Together AI",
        default_endpoint: "https://api.together.xyz/v1",
        default_model: "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        protocol: LlmProtocol::OpenAiChat,
        auth_kind: LlmAuthKind::Bearer,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::PromptJson,
        default_env_var: Some("TOGETHER_API_KEY"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "xai",
        display_name: "xAI Grok",
        default_endpoint: "https://api.x.ai/v1",
        default_model: "grok-3-mini",
        protocol: LlmProtocol::OpenAiChat,
        auth_kind: LlmAuthKind::Bearer,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::NativeJsonSchema,
        default_env_var: Some("XAI_API_KEY"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "azure-foundry",
        display_name: "Azure AI Foundry",
        default_endpoint: "https://YOUR_RESOURCE.services.ai.azure.com/models",
        default_model: "gpt-4o-mini",
        protocol: LlmProtocol::OpenAiChat,
        auth_kind: LlmAuthKind::AzureApiKey,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::NativeJsonSchema,
        default_env_var: Some("AZURE_AI_API_KEY"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "azure-classic",
        display_name: "Azure OpenAI (Classic Deployment)",
        default_endpoint: "https://YOUR_RESOURCE.openai.azure.com/openai",
        default_model: "gpt-4o-mini",
        protocol: LlmProtocol::OpenAiChat,
        auth_kind: LlmAuthKind::AzureApiKey,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::NativeJsonSchema,
        default_env_var: Some("AZURE_OPENAI_API_KEY"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "bedrock-mantle",
        display_name: "Amazon Bedrock (OpenAI Mantle)",
        default_endpoint: "https://bedrock-mantle.us-east-1.api.aws/v1",
        default_model: "anthropic.claude-3-5-sonnet",
        protocol: LlmProtocol::OpenAiChat,
        auth_kind: LlmAuthKind::Bearer,
        network_policy: LlmNetworkPolicy::TrustedCloudHttps,
        structured_mode: LlmStructuredMode::PromptJson,
        default_env_var: Some("AWS_BEARER_TOKEN_BEDROCK"),
        openrouter_zdr: false,
        is_local: false,
    },
    LlmPreset {
        id: "ollama",
        display_name: "Ollama (Local Native)",
        default_endpoint: "http://127.0.0.1:11434",
        default_model: "llama3.2",
        protocol: LlmProtocol::OllamaChat,
        auth_kind: LlmAuthKind::None,
        network_policy: LlmNetworkPolicy::LocalOnly,
        structured_mode: LlmStructuredMode::NativeJsonSchema,
        default_env_var: None,
        openrouter_zdr: false,
        is_local: true,
    },
    LlmPreset {
        id: "lm-studio",
        display_name: "LM Studio (Local OpenAI-Compat)",
        default_endpoint: "http://127.0.0.1:1234/v1",
        default_model: "local-model",
        protocol: LlmProtocol::OpenAiChat,
        auth_kind: LlmAuthKind::None,
        network_policy: LlmNetworkPolicy::LocalOnly,
        structured_mode: LlmStructuredMode::NativeJsonSchema,
        default_env_var: None,
        openrouter_zdr: false,
        is_local: true,
    },
];

/// Looks up a built-in [`LlmPreset`] by case-insensitive ID.
#[must_use]
pub fn find_llm_preset(preset_id: &str) -> Option<&'static LlmPreset> {
    let trimmed = preset_id.trim();
    LLM_PRESETS
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(trimmed))
}
