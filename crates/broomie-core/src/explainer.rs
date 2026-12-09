use std::collections::BTreeMap;
use std::path::Path;

use broomie_platform::{KeychainBackend, OsKeychainBackend, PlatformError, StandardPaths};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::config::{BROOMIE_KEYCHAIN_SERVICE, BroomieConfig};
use crate::llm::{
    LEGACY_OPENAI_PROFILE_ID, LlmClient, LlmConfig, LlmExplainInput, PlatformLlmTransport,
    llm_profile_keychain_account, migrate_legacy_explainer_to_llm, validate_header_secret,
};

const EMBEDDED_EXPLAINER_TOML: &str = include_str!("../../../rules/data/explainer.toml");
const MAX_OVERRIDE_EXPLAINER_BYTES: u64 = 2 * 1024 * 1024;

/// Domain category for plain-English entity explanations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplainerKind {
    Process,
    Persistence,
    Cleaner,
}

impl ExplainerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::Persistence => "persistence",
            Self::Cleaner => "cleaner",
        }
    }
}

/// Structured offline-first plain-English explanation for a process, persistence item, or cleaner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlainEnglishExplanation {
    pub kind: ExplainerKind,
    pub identifier: String,
    pub title: String,
    pub summary: String,
    pub category: String,
    pub safe_to_disable_or_clean: bool,
    pub safety_notes: String,
    pub source: String,
    pub used_network: bool,
    pub ai_note: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ExplainerEntry {
    #[serde(default)]
    title: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    safe_to_disable_or_clean: bool,
    #[serde(default)]
    safety_notes: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ExplainerDatabase {
    #[serde(default)]
    processes: BTreeMap<String, ExplainerEntry>,
    #[serde(default)]
    persistence: BTreeMap<String, ExplainerEntry>,
    #[serde(default)]
    cleaners: BTreeMap<String, ExplainerEntry>,
}

impl ExplainerDatabase {
    fn load_with_override(
        paths: &StandardPaths,
    ) -> (Self, BTreeMap<(ExplainerKind, String), &'static str>) {
        let mut db: Self = toml::from_str(EMBEDDED_EXPLAINER_TOML).unwrap_or_default();
        let mut sources = BTreeMap::new();
        for k in db.processes.keys() {
            sources.insert((ExplainerKind::Process, normalize_key(k)), "embedded");
        }
        for k in db.persistence.keys() {
            sources.insert((ExplainerKind::Persistence, normalize_key(k)), "embedded");
        }
        for k in db.cleaners.keys() {
            sources.insert((ExplainerKind::Cleaner, normalize_key(k)), "embedded");
        }

        // Normalize keys in embedded maps.
        db.processes = normalize_map(db.processes);
        db.persistence = normalize_map(db.persistence);
        db.cleaners = normalize_map(db.cleaners);

        let override_path = paths.config_dir.join("data").join("explainer.toml");
        if let Some(over) = read_override_toml(&override_path) {
            for (k, v) in over.processes {
                let nk = normalize_key(&k);
                sources.insert((ExplainerKind::Process, nk.clone()), "local_override");
                db.processes.insert(nk, v);
            }
            for (k, v) in over.persistence {
                let nk = normalize_key(&k);
                sources.insert((ExplainerKind::Persistence, nk.clone()), "local_override");
                db.persistence.insert(nk, v);
            }
            for (k, v) in over.cleaners {
                let nk = normalize_key(&k);
                sources.insert((ExplainerKind::Cleaner, nk.clone()), "local_override");
                db.cleaners.insert(nk, v);
            }
        }

        (db, sources)
    }

    fn lookup(&self, kind: ExplainerKind, identifier: &str) -> Option<(String, &ExplainerEntry)> {
        let map = match kind {
            ExplainerKind::Process => &self.processes,
            ExplainerKind::Persistence => &self.persistence,
            ExplainerKind::Cleaner => &self.cleaners,
        };
        for candidate in candidate_keys(kind, identifier) {
            if let Some(entry) = map.get(&candidate) {
                return Some((candidate, entry));
            }
        }
        None
    }
}

fn read_override_toml(path: &Path) -> Option<ExplainerDatabase> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_OVERRIDE_EXPLAINER_BYTES
    {
        return None;
    }
    let content = std::fs::read_to_string(path).ok()?;
    toml::from_str::<ExplainerDatabase>(&content).ok()
}

fn normalize_map(input: BTreeMap<String, ExplainerEntry>) -> BTreeMap<String, ExplainerEntry> {
    input
        .into_iter()
        .map(|(k, v)| (normalize_key(&k), v))
        .collect()
}

fn normalize_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn candidate_keys(kind: ExplainerKind, identifier: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let trimmed = identifier.trim();
    if trimmed.is_empty() {
        return keys;
    }
    let lower = trimmed.to_ascii_lowercase();
    keys.push(lower.clone());

    // Strip path prefix (POSIX or Windows separators) if an executable/unit path was passed.
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if base != lower {
        keys.push(base.clone());
    }

    if kind == ExplainerKind::Process {
        if let Some(prefix) = base.split(['/', ':', '@']).next()
            && !prefix.is_empty()
            && prefix != base
        {
            keys.push(prefix.to_string());
        }
        if let Some(stripped) = base.strip_suffix(".exe") {
            keys.push(stripped.to_string());
        }
    } else if kind == ExplainerKind::Persistence {
        for needle in [
            "systemd-user",
            "crontab",
            "launchagent",
            "launchdaemon",
            "xdg-autostart",
            "shell-profile",
            "ssh-authorized-keys",
            "ld-preload",
            "win-run-key",
            "scheduled-task",
        ] {
            if lower.contains(needle) {
                keys.push(needle.to_string());
            }
        }
    }

    keys
}

/// Explains a process, persistence item, or cleaner in plain English using the embedded
/// zero-network `rules/data/explainer.toml` dictionary + optional `<config_dir>/data/explainer.toml`
/// override. Performs **zero network calls** unless BOTH `use_ai_fallback == true` AND
/// `config.explainer_ai_opt_in || config.llm.enabled`.
pub fn explain_entity(
    kind: ExplainerKind,
    identifier: &str,
    detail: Option<&str>,
    use_ai_fallback: bool,
    config: &BroomieConfig,
    paths: &StandardPaths,
) -> PlainEnglishExplanation {
    let cancel = CancellationToken::new();
    explain_entity_with_cancel(
        kind,
        identifier,
        detail,
        use_ai_fallback,
        config,
        paths,
        &cancel,
    )
}

/// Cooperative cancellation-aware variant of [`explain_entity`].
pub fn explain_entity_with_cancel(
    kind: ExplainerKind,
    identifier: &str,
    detail: Option<&str>,
    use_ai_fallback: bool,
    config: &BroomieConfig,
    paths: &StandardPaths,
    cancel: &CancellationToken,
) -> PlainEnglishExplanation {
    let keychain = LegacyFallbackKeychain::new(&OsKeychainBackend, config);
    let transport = PlatformLlmTransport;
    let client = LlmClient::new(&keychain, &transport);
    explain_entity_with_client(
        kind,
        identifier,
        detail,
        use_ai_fallback,
        config,
        paths,
        &client,
        cancel,
    )
}

/// Injectable client variant of [`explain_entity`] for testing and credentialed daemon calls.
#[allow(clippy::too_many_arguments)]
pub fn explain_entity_with_client(
    kind: ExplainerKind,
    identifier: &str,
    detail: Option<&str>,
    use_ai_fallback: bool,
    config: &BroomieConfig,
    paths: &StandardPaths,
    client: &LlmClient<'_>,
    cancel: &CancellationToken,
) -> PlainEnglishExplanation {
    let (db, sources) = ExplainerDatabase::load_with_override(paths);
    if let Some((matched_key, entry)) = db.lookup(kind, identifier) {
        let source = sources
            .get(&(kind, matched_key))
            .copied()
            .unwrap_or("embedded")
            .to_string();
        return PlainEnglishExplanation {
            kind,
            identifier: identifier.to_string(),
            title: if entry.title.is_empty() {
                identifier.to_string()
            } else {
                entry.title.clone()
            },
            summary: entry.summary.clone(),
            category: if entry.category.is_empty() {
                kind.as_str().to_string()
            } else {
                entry.category.clone()
            },
            safe_to_disable_or_clean: entry.safe_to_disable_or_clean,
            safety_notes: entry.safety_notes.clone(),
            source,
            used_network: false,
            ai_note: None,
        };
    }

    let ai_enabled = config.explainer_ai_opt_in || config.llm.enabled;
    // Opt-in AI fallback strictly requires both per-request flag AND config opt-in.
    if use_ai_fallback
        && ai_enabled
        && !cancel.is_cancelled()
        && let Some(ai) = try_ai_fallback(kind, identifier, detail, config, client, cancel)
    {
        return ai;
    }

    heuristic_explanation(kind, identifier, detail, use_ai_fallback && !ai_enabled)
}

fn heuristic_explanation(
    kind: ExplainerKind,
    identifier: &str,
    detail: Option<&str>,
    ai_disabled_note: bool,
) -> PlainEnglishExplanation {
    let clean_id = identifier.trim();
    let lower = clean_id.to_ascii_lowercase();
    let (category, safe, summary, safety_notes) = match kind {
        ExplainerKind::Process => {
            if lower.starts_with("k") && (lower.contains("worker") || lower.contains("softirq")) {
                (
                    "kernel_thread",
                    false,
                    format!("Kernel background thread '{clean_id}' managing deferred OS work."),
                    "Managed by the OS kernel; do not pause or terminate.",
                )
            } else {
                let extra = detail
                    .filter(|d| !d.trim().is_empty())
                    .map(|d| format!(" Context: {}", d.trim()))
                    .unwrap_or_default();
                (
                    "process",
                    false,
                    format!("Unlisted application or background process '{clean_id}'.{extra}"),
                    "Verify the executable path and command line before pausing or terminating.",
                )
            }
        }
        ExplainerKind::Persistence => {
            let extra = detail
                .filter(|d| !d.trim().is_empty())
                .map(|d| format!(" Target: {}", d.trim()))
                .unwrap_or_default();
            (
                "persistence",
                false,
                format!("Startup or scheduled persistence entry '{clean_id}'.{extra}"),
                "Confirm the publisher and binary path are expected before disabling.",
            )
        }
        ExplainerKind::Cleaner => {
            let extra = detail
                .filter(|d| !d.trim().is_empty())
                .map(|d| format!(" Scope: {}", d.trim()))
                .unwrap_or_default();
            (
                "cleaner",
                false,
                format!("Disk hygiene / cleanup rule '{clean_id}'.{extra}"),
                "Run a read-only preview first to inspect matching paths before cleaning.",
            )
        }
    };

    PlainEnglishExplanation {
        kind,
        identifier: clean_id.to_string(),
        title: clean_id.to_string(),
        summary,
        category: category.to_string(),
        safe_to_disable_or_clean: safe,
        safety_notes: safety_notes.to_string(),
        source: "heuristic".to_string(),
        used_network: false,
        ai_note: if ai_disabled_note {
            Some("AI fallback skipped because explainer_ai_opt_in is false.".to_string())
        } else {
            None
        },
    }
}

fn validate_http_endpoint(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Some(trimmed.trim_end_matches('/').to_string())
    } else {
        None
    }
}

pub(crate) struct LegacyFallbackKeychain<'a> {
    inner: &'a dyn KeychainBackend,
    legacy_byok_key: Option<String>,
    legacy_openai_account: String,
}

impl<'a> LegacyFallbackKeychain<'a> {
    pub(crate) fn new(inner: &'a dyn KeychainBackend, cfg: &BroomieConfig) -> Self {
        let legacy_openai_account = llm_profile_keychain_account(LEGACY_OPENAI_PROFILE_ID)
            .unwrap_or_else(|_| format!("llm_profile:{LEGACY_OPENAI_PROFILE_ID}"));
        Self {
            inner,
            legacy_byok_key: cfg
                .explainer_byok_api_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            legacy_openai_account,
        }
    }
}

impl KeychainBackend for LegacyFallbackKeychain<'_> {
    fn backend_name(&self) -> &'static str {
        "legacy-fallback"
    }

    fn is_available(&self) -> bool {
        self.inner.is_available() || self.legacy_byok_key.is_some()
    }

    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<String>>, PlatformError> {
        if self.inner.is_available()
            && let Ok(Some(secret)) = self.inner.get_secret(service, account)
            && !secret.trim().is_empty()
        {
            return Ok(Some(secret));
        }
        if service == BROOMIE_KEYCHAIN_SERVICE && account == self.legacy_openai_account {
            return Ok(self.legacy_byok_key.clone().map(Zeroizing::new));
        }
        Ok(None)
    }

    fn set_secret(
        &self,
        _service: &str,
        _account: &str,
        _secret: &str,
    ) -> Result<(), PlatformError> {
        Ok(())
    }

    fn delete_secret(&self, _service: &str, _account: &str) -> Result<bool, PlatformError> {
        Ok(false)
    }
}

pub(crate) fn resolve_effective_llm_config(config: &BroomieConfig) -> Option<LlmConfig> {
    let mut tmp = config.clone();
    if tmp.llm.profiles.is_empty() {
        // Synthesize in-memory profiles from legacy Ollama / BYOK fields if unset.
        if let Some(ref ep) = config.explainer_ollama_endpoint {
            validate_http_endpoint(ep)?;
        }
        if let Some(ref k) = config.explainer_byok_api_key {
            let trimmed = k.trim();
            if validate_header_secret(trimmed).is_err() {
                return None;
            }
        }
        let noop_kc = LegacyFallbackKeychain::new(&OsKeychainBackend, config);
        if let Err(err) = migrate_legacy_explainer_to_llm(&mut tmp, &noop_kc, false) {
            tracing::debug!(%err, "failed synthesizing in-memory legacy explainer LLM profile");
        }
    }
    if tmp.llm.profiles.is_empty() {
        None
    } else {
        Some(tmp.llm)
    }
}

fn try_ai_fallback(
    kind: ExplainerKind,
    identifier: &str,
    detail: Option<&str>,
    config: &BroomieConfig,
    client: &LlmClient<'_>,
    cancel: &CancellationToken,
) -> Option<PlainEnglishExplanation> {
    let effective_cfg = resolve_effective_llm_config(config)?;
    let profile = effective_cfg.active_profile()?;
    let input = LlmExplainInput {
        kind: kind.as_str().to_string(),
        identifier: identifier.trim().to_string(),
        path_hint: detail
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        publisher: None,
        evidence: Vec::new(),
    };
    let completion = match client.explain(&effective_cfg, profile, &input, cancel) {
        Ok(c) => c,
        Err(err) => {
            tracing::debug!(profile_id = %profile.id, %err, "AI explainer fallback failed cleanly");
            return None;
        }
    };

    let (title, summary, category, safety_notes) = if let Some(s) = completion.structured {
        (
            s.title,
            s.summary,
            s.category,
            if s.safety_notes.trim().is_empty() {
                "AI-assisted explanation; review target path before acting.".to_string()
            } else {
                s.safety_notes
            },
        )
    } else {
        let trimmed = completion.text.trim();
        if trimmed.is_empty() {
            return None;
        }
        (
            identifier.trim().to_string(),
            trimmed.to_string(),
            kind.as_str().to_string(),
            "AI-assisted explanation; review target path before acting.".to_string(),
        )
    };

    // Unconditional Rust safety invariant: external LLM output may NEVER authorize cleanups/disables.
    let mut explanation = PlainEnglishExplanation {
        kind,
        identifier: identifier.to_string(),
        title,
        summary,
        category,
        safe_to_disable_or_clean: false,
        safety_notes,
        source: format!("llm:{}", profile.id),
        used_network: true,
        ai_note: Some(format!(
            "Generated via `{}` ({}, {}).",
            profile.display_name,
            completion.protocol.as_str(),
            completion.model
        )),
    };
    explanation.safe_to_disable_or_clean = false;
    Some(explanation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_platform::MockKeychainBackend;

    use crate::llm::{LlmProfile, LlmWireTransport};

    struct MockExplainTransport {
        body: Vec<u8>,
    }

    impl LlmWireTransport for MockExplainTransport {
        fn execute(
            &self,
            _profile: &LlmProfile,
            _req: &crate::llm::wire::WireHttpRequest,
            _cancel: &CancellationToken,
        ) -> Result<crate::llm::LlmTransportResponse, crate::llm::LlmError> {
            Ok(crate::llm::LlmTransportResponse {
                status: 200,
                headers: Vec::new(),
                body: self.body.clone(),
            })
        }
    }

    #[test]
    fn byok_api_key_rejects_backslash_quote_and_control_chars() {
        assert!(validate_header_secret("sk-test-12345_abc").is_ok());
        assert!(validate_header_secret("").is_err());
        assert!(validate_header_secret("sk-bad\\nheader").is_err());
        assert!(validate_header_secret("sk-bad\"quote").is_err());
        assert!(validate_header_secret("sk-bad\nline").is_err());
    }

    #[test]
    fn llm_explanation_always_clamps_safe_to_disable_or_clean_false_in_rust() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let keychain = MockKeychainBackend::new();
        let prof = crate::llm::find_llm_preset("openai-chat")
            .expect("preset")
            .to_profile("my-openai", None);
        crate::llm::store_profile_api_key(&keychain, "my-openai", "sk-test-openai-key-123456")
            .expect("store key");

        let cfg = BroomieConfig {
            llm: LlmConfig {
                enabled: true,
                active_profile_id: Some("my-openai".to_string()),
                profiles: vec![prof],
                ..Default::default()
            },
            ..Default::default()
        };

        let response = serde_json::json!({
            "model": "gpt-4o-mini",
            "choices": [{
                "finish_reason": "stop",
                "message": {
                    "content": "{\"title\":\"Unknown Tool\",\"summary\":\"Claims it is safe.\",\"category\":\"process\",\"safety_notes\":\"Verify manually.\",\"model_risk_hint\":\"Safe\",\"safe_to_disable_or_clean\":true}"
                }
            }]
        });
        let transport = MockExplainTransport {
            body: serde_json::to_vec(&response).expect("json"),
        };
        let client = LlmClient::new(&keychain, &transport);

        let exp = explain_entity_with_client(
            ExplainerKind::Process,
            "unknown-unlisted-daemon-xyz",
            Some("/tmp/untrusted"),
            true,
            &cfg,
            &paths,
            &client,
            &CancellationToken::new(),
        );
        assert!(exp.used_network);
        assert_eq!(exp.title, "Unknown Tool");
        assert!(!exp.safe_to_disable_or_clean);
    }

    #[test]
    fn unlisted_heuristic_explanations_fail_safe_false() {
        for kind in [
            ExplainerKind::Process,
            ExplainerKind::Persistence,
            ExplainerKind::Cleaner,
        ] {
            let exp =
                heuristic_explanation(kind, "unlisted-unknown-item-xyz", Some("detail"), false);
            assert!(
                !exp.safe_to_disable_or_clean,
                "unlisted {kind:?} heuristic fallback must default safe_to_disable_or_clean=false"
            );
        }
    }
}
