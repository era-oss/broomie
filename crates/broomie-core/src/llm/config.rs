//! Persistent non-secret BYOK LLM configuration and one-time legacy credential migration.

use broomie_platform::KeychainBackend;
use serde::{Deserialize, Serialize};

use crate::config::BroomieConfig;

use super::error::LlmError;
use super::presets::find_llm_preset;
use super::sanitize::DEFAULT_MAX_PROMPT_BYTES;
use super::secrets::{llm_profile_keychain_account, store_profile_api_key};
use super::types::{LlmNetworkPolicy, LlmProfile};

/// Legacy migrated OpenAI-compatible profile identifier.
pub const LEGACY_OPENAI_PROFILE_ID: &str = "legacy-openai";

/// Legacy migrated Ollama local/homelab profile identifier.
pub const LEGACY_OLLAMA_PROFILE_ID: &str = "legacy-ollama";

fn default_true() -> bool {
    true
}

fn default_max_prompt_bytes() -> usize {
    DEFAULT_MAX_PROMPT_BYTES
}

/// Top-level non-secret BYOK LLM configuration embedded in [`BroomieConfig::llm`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmConfig {
    /// Master opt-in switch required before outbound LLM calls are ever issued.
    pub enabled: bool,
    /// Active profile ID selected from [`Self::profiles`].
    pub active_profile_id: Option<String>,
    /// Configured non-secret provider profiles (keys live strictly in OS keychain or env vars).
    pub profiles: Vec<LlmProfile>,
    /// Maximum UTF-8 byte size for sanitized outbound prompt payloads (`default = 16 KiB`).
    #[serde(default = "default_max_prompt_bytes")]
    pub max_prompt_bytes: usize,
    /// Redact local home directory usernames and hostnames before sending payloads (`default = true`).
    #[serde(default = "default_true")]
    pub redact_home_paths: bool,
    /// When `true`, preserves OS platform label without hostnames or usernames (`default = false`).
    pub include_host_details: bool,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            active_profile_id: None,
            profiles: Vec::new(),
            max_prompt_bytes: default_max_prompt_bytes(),
            redact_home_paths: true,
            include_host_details: false,
        }
    }
}

impl LlmConfig {
    /// Returns the active [`LlmProfile`] matching `active_profile_id`, or the first configured
    /// profile when `active_profile_id` is unset and exactly one/some profile exists.
    #[must_use]
    pub fn active_profile(&self) -> Option<&LlmProfile> {
        if let Some(ref active_id) = self.active_profile_id {
            self.profiles
                .iter()
                .find(|p| p.id.eq_ignore_ascii_case(active_id))
        } else {
            self.profiles.first()
        }
    }

    /// Looks up a profile by ID (`case-insensitive`).
    #[must_use]
    pub fn profile(&self, profile_id: &str) -> Option<&LlmProfile> {
        let trimmed = profile_id.trim();
        self.profiles
            .iter()
            .find(|p| p.id.eq_ignore_ascii_case(trimmed))
    }

    /// Inserts or replaces a validated [`LlmProfile`].
    pub fn upsert_profile(&mut self, profile: LlmProfile) -> Result<(), LlmError> {
        validate_profile_id(&profile.id)?;
        if let Some(slot) = self
            .profiles
            .iter_mut()
            .find(|p| p.id.eq_ignore_ascii_case(&profile.id))
        {
            *slot = profile;
        } else {
            self.profiles.push(profile);
        }
        Ok(())
    }
}

/// Summary of one-time legacy explainer migration (`explainer_byok_api_key` /
/// `explainer_ollama_endpoint`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LlmLegacyMigrationOutcome {
    pub migrated_openai_profile: bool,
    pub migrated_ollama_profile: bool,
    pub migrated_keychain_secret: bool,
}

/// Validates a BYOK profile ID so `"llm_profile:<id>"` obeys [`broomie_platform::validate_keychain_identifier`].
pub fn validate_profile_id(id: &str) -> Result<(), LlmError> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed != id {
        return Err(LlmError::InvalidProfile(format!(
            "profile id `{id}` must be 1..=64 ASCII characters with no leading/trailing whitespace"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(LlmError::InvalidProfile(format!(
            "profile id `{id}` must match `[A-Za-z0-9._-]+`"
        )));
    }
    Ok(())
}

/// Performs idempotent 1-time migration from legacy `BroomieConfig::{explainer_byok_api_key,
/// explainer_ollama_endpoint, explainer_ai_opt_in}` into `BroomieConfig::llm` + per-profile OS
/// keychain `"llm_profile:<id>"`.
pub fn migrate_legacy_explainer_to_llm(
    cfg: &mut BroomieConfig,
    keychain: &dyn KeychainBackend,
    allow_keychain_write: bool,
) -> Result<LlmLegacyMigrationOutcome, LlmError> {
    let mut outcome = LlmLegacyMigrationOutcome::default();

    if let Some(raw_key) = cfg
        .explainer_byok_api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    {
        if cfg.llm.profile(LEGACY_OPENAI_PROFILE_ID).is_none()
            && let Some(preset) = find_llm_preset("openai-chat")
        {
            let mut prof = preset.to_profile(LEGACY_OPENAI_PROFILE_ID, None);
            prof.display_name = "Legacy BYOK OpenAI".to_string();
            cfg.llm.upsert_profile(prof)?;
            outcome.migrated_openai_profile = true;
        }
        if allow_keychain_write && keychain.is_available() {
            let acct = llm_profile_keychain_account(LEGACY_OPENAI_PROFILE_ID)?;
            let already_has_key = matches!(
                keychain.get_secret(crate::config::BROOMIE_KEYCHAIN_SERVICE, &acct),
                Ok(Some(existing)) if !existing.trim().is_empty()
            );
            if !already_has_key {
                store_profile_api_key(keychain, LEGACY_OPENAI_PROFILE_ID, &raw_key)?;
                outcome.migrated_keychain_secret = true;
            }
        }
        if cfg.llm.active_profile_id.is_none() {
            cfg.llm.active_profile_id = Some(LEGACY_OPENAI_PROFILE_ID.to_string());
        }
    }

    if let Some(raw_endpoint) = cfg
        .explainer_ollama_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        && cfg.llm.profile(LEGACY_OLLAMA_PROFILE_ID).is_none()
        && let Some(preset) = find_llm_preset("ollama")
    {
        let mut prof = preset.to_profile(LEGACY_OLLAMA_PROFILE_ID, None);
        prof.display_name = "Legacy Ollama".to_string();
        prof.network_policy = infer_network_policy_for_legacy_endpoint(&raw_endpoint);
        prof.endpoint = raw_endpoint;
        cfg.llm.upsert_profile(prof)?;
        outcome.migrated_ollama_profile = true;
        if cfg.llm.active_profile_id.is_none() {
            cfg.llm.active_profile_id = Some(LEGACY_OLLAMA_PROFILE_ID.to_string());
        }
    }

    if cfg.explainer_ai_opt_in && !cfg.llm.enabled && !cfg.llm.profiles.is_empty() {
        cfg.llm.enabled = true;
    }

    Ok(outcome)
}

fn infer_network_policy_for_legacy_endpoint(endpoint: &str) -> LlmNetworkPolicy {
    let lower = endpoint.trim().to_ascii_lowercase();
    if lower.starts_with("http://127.0.0.1")
        || lower.starts_with("https://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("https://localhost")
        || lower.starts_with("http://[::1]")
        || lower.starts_with("https://[::1]")
    {
        LlmNetworkPolicy::LocalOnly
    } else if lower.starts_with("https://") {
        LlmNetworkPolicy::PrivateNetworkHttps
    } else {
        LlmNetworkPolicy::TrustedCloudHttps
    }
}
