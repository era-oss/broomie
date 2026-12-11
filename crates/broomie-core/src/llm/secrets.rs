//! Per-profile OS keychain storage (`"llm_profile:<id>"`) backed by [`Zeroizing`].

use broomie_platform::KeychainBackend;
use zeroize::Zeroizing;

use crate::config::BROOMIE_KEYCHAIN_SERVICE;

use super::config::validate_profile_id;
use super::error::LlmError;
use super::types::{LlmAuthKind, LlmProfile};

/// Prefix used for every per-profile LLM API key stored in the host OS keychain.
pub const LLM_PROFILE_KEYCHAIN_PREFIX: &str = "llm_profile:";

/// Computes and validates the keychain account key `"llm_profile:<profile_id>"`.
pub fn llm_profile_keychain_account(profile_id: &str) -> Result<String, LlmError> {
    validate_profile_id(profile_id)?;
    Ok(format!("{LLM_PROFILE_KEYCHAIN_PREFIX}{profile_id}"))
}

/// Persists a profile API key into `keychain` under `"llm_profile:<profile_id>"`.
pub fn store_profile_api_key(
    keychain: &dyn KeychainBackend,
    profile_id: &str,
    api_key: &str,
) -> Result<(), LlmError> {
    let account = llm_profile_keychain_account(profile_id)?;
    let trimmed = api_key.trim();
    if trimmed.is_empty() {
        return Err(LlmError::InvalidProfile(
            "API key must not be empty".to_string(),
        ));
    }
    if !keychain.is_available() {
        return Err(LlmError::KeychainError(
            "OS keychain backend is unavailable".to_string(),
        ));
    }
    keychain
        .set_secret(BROOMIE_KEYCHAIN_SERVICE, &account, trimmed)
        .map_err(|e| LlmError::KeychainError(e.to_string()))
}

/// Deletes any stored API key for `profile_id` from `keychain`.
pub fn delete_profile_api_key(
    keychain: &dyn KeychainBackend,
    profile_id: &str,
) -> Result<(), LlmError> {
    let account = llm_profile_keychain_account(profile_id)?;
    if !keychain.is_available() {
        return Ok(());
    }
    let _ = keychain
        .delete_secret(BROOMIE_KEYCHAIN_SERVICE, &account)
        .map_err(|e| LlmError::KeychainError(e.to_string()))?;
    Ok(())
}

/// Resolves an optional credential for `profile` into [`Zeroizing<String>`] from:
/// 1. OS keychain (`"llm_profile:<id>"`) when `keychain.is_available()`, else
/// 2. Explicit non-empty env var named in `profile.api_key_env`, if set.
pub fn resolve_profile_api_key<F>(
    profile: &LlmProfile,
    keychain: &dyn KeychainBackend,
    env_lookup: F,
) -> Result<Option<Zeroizing<String>>, LlmError>
where
    F: Fn(&str) -> Option<String>,
{
    if profile.auth_kind == LlmAuthKind::None {
        return Ok(None);
    }
    let account = llm_profile_keychain_account(&profile.id)?;
    if keychain.is_available() {
        match keychain.get_secret(BROOMIE_KEYCHAIN_SERVICE, &account) {
            Ok(Some(mut secret)) => {
                let trimmed = secret.trim().to_string();
                zeroize::Zeroize::zeroize(&mut secret);
                if !trimmed.is_empty() {
                    return Ok(Some(Zeroizing::new(trimmed)));
                }
            }
            Ok(None) => {}
            Err(err) => {
                tracing::debug!(profile_id = %profile.id, %err, "failed reading LLM profile key from keychain");
            }
        }
    }

    if let Some(env_name) = profile
        .api_key_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some(mut val) = env_lookup(env_name)
    {
        let trimmed = val.trim().to_string();
        zeroize::Zeroize::zeroize(&mut val);
        if !trimmed.is_empty() {
            return Ok(Some(Zeroizing::new(trimmed)));
        }
    }

    Err(LlmError::MissingCredential {
        profile_id: profile.id.clone(),
        detail: format!(
            "no secret stored in OS keychain (`{account}`) and env fallback `{}` is unset",
            profile.api_key_env.as_deref().unwrap_or("<none>")
        ),
    })
}
