use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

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

/// Where a structured explanation's trust claims come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplainerProvenance {
    /// Documented OS-standard location, daemon, or service.
    OsStandard,
    /// Third-party vendor documentation for the app or tool.
    VendorDocs,
    /// Backed by a shipped Broomie cleaner module or TOML rule.
    BroomieRule,
    /// Backed by a curated Broomie app install-trace blueprint.
    AppBlueprint,
    /// Backed by an opt-in community dataset (Winapp2, Homebrew Cask `zap`, ...).
    CommunityDataset,
    /// User-provided `<config_dir>/data/explainer.toml` override without a declared provenance.
    LocalOverride,
    /// Offline heuristic fallback for unlisted entities.
    Heuristic,
    /// Opt-in AI fallback (never authorizes cleanup).
    AiAssisted,
}

impl ExplainerProvenance {
    /// Stable snake_case identifier (matches the TOML `provenance` value).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OsStandard => "os_standard",
            Self::VendorDocs => "vendor_docs",
            Self::BroomieRule => "broomie_rule",
            Self::AppBlueprint => "app_blueprint",
            Self::CommunityDataset => "community_dataset",
            Self::LocalOverride => "local_override",
            Self::Heuristic => "heuristic",
            Self::AiAssisted => "ai_assisted",
        }
    }

    /// Parses a TOML `provenance` value; unknown values return `None` so a single typo in a user
    /// override never invalidates the whole dictionary.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "os_standard" | "os" => Some(Self::OsStandard),
            "vendor_docs" | "vendor" => Some(Self::VendorDocs),
            "broomie_rule" | "rule" => Some(Self::BroomieRule),
            "app_blueprint" | "blueprint" => Some(Self::AppBlueprint),
            "community_dataset" | "community" => Some(Self::CommunityDataset),
            "local_override" => Some(Self::LocalOverride),
            "heuristic" => Some(Self::Heuristic),
            "ai_assisted" => Some(Self::AiAssisted),
            _ => None,
        }
    }

    /// i18n key for the provenance chip label.
    pub fn label_key(&self) -> &'static str {
        match self {
            Self::OsStandard => "explainer.provenance.os_standard",
            Self::VendorDocs => "explainer.provenance.vendor_docs",
            Self::BroomieRule => "explainer.provenance.broomie_rule",
            Self::AppBlueprint => "explainer.provenance.app_blueprint",
            Self::CommunityDataset => "explainer.provenance.community_dataset",
            Self::LocalOverride => "explainer.provenance.local_override",
            Self::Heuristic => "explainer.provenance.heuristic",
            Self::AiAssisted => "explainer.provenance.ai_assisted",
        }
    }
}

/// Optional structured trust metadata rendered as inline
/// *"Why safe · Rebuild cost · Never touches · Provenance"* chips.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainerTrust {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why_safe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuild_cost: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub never_touches: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ExplainerProvenance>,
}

impl ExplainerTrust {
    /// Trust metadata carrying only a provenance marker.
    pub fn provenance_only(provenance: ExplainerProvenance) -> Self {
        Self {
            provenance: Some(provenance),
            ..Self::default()
        }
    }

    /// `true` when any of the textual trust fields is present.
    pub fn has_details(&self) -> bool {
        [&self.why_safe, &self.rebuild_cost, &self.never_touches]
            .iter()
            .any(|f| f.as_deref().is_some_and(|s| !s.trim().is_empty()))
    }

    /// `true` when there is anything at all to render.
    pub fn is_empty(&self) -> bool {
        !self.has_details() && self.provenance.is_none()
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
    /// Structured trust chips (backward-compatible: absent in older payloads).
    #[serde(default)]
    pub trust: ExplainerTrust,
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
    #[serde(default)]
    why_safe: Option<String>,
    #[serde(default)]
    rebuild_cost: Option<String>,
    #[serde(default)]
    never_touches: Option<String>,
    #[serde(default)]
    provenance: Option<String>,
}

fn non_empty(raw: Option<&String>) -> Option<String> {
    raw.map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

impl ExplainerEntry {
    fn trust(&self, source: &str) -> ExplainerTrust {
        let provenance = self
            .provenance
            .as_deref()
            .and_then(ExplainerProvenance::parse)
            .or_else(|| (source == "local_override").then_some(ExplainerProvenance::LocalOverride));
        ExplainerTrust {
            why_safe: non_empty(self.why_safe.as_ref()),
            rebuild_cost: non_empty(self.rebuild_cost.as_ref()),
            never_touches: non_empty(self.never_touches.as_ref()),
            provenance,
        }
    }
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
    fn normalized(mut self) -> Self {
        self.processes = normalize_map(self.processes);
        self.persistence = normalize_map(self.persistence);
        self.cleaners = normalize_map(self.cleaners);
        self
    }

    fn map(&self, kind: ExplainerKind) -> &BTreeMap<String, ExplainerEntry> {
        match kind {
            ExplainerKind::Process => &self.processes,
            ExplainerKind::Persistence => &self.persistence,
            ExplainerKind::Cleaner => &self.cleaners,
        }
    }
}

/// Parsed + key-normalized embedded dictionary, parsed once per process (the embedded TOML is
/// several hundred KiB, so re-parsing it on every explain request would be wasteful).
fn embedded_db() -> &'static ExplainerDatabase {
    static DB: OnceLock<ExplainerDatabase> = OnceLock::new();
    DB.get_or_init(|| {
        toml::from_str::<ExplainerDatabase>(EMBEDDED_EXPLAINER_TOML)
            .unwrap_or_default()
            .normalized()
    })
}

/// Layered lookup: for each candidate key (most specific first) a local override entry wins over
/// the embedded entry, preserving the historical merged-map precedence.
fn lookup_layered<'a>(
    override_db: Option<&'a ExplainerDatabase>,
    kind: ExplainerKind,
    identifier: &str,
) -> Option<(&'a ExplainerEntry, &'static str)> {
    let embedded = embedded_db();
    for candidate in candidate_keys(kind, identifier) {
        if let Some(entry) = override_db.and_then(|db| db.map(kind).get(&candidate)) {
            return Some((entry, "local_override"));
        }
        if let Some(entry) = embedded.map(kind).get(&candidate) {
            return Some((entry, "embedded"));
        }
    }
    None
}

/// Entry counts for the embedded offline explainer dictionary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainerCatalogStats {
    pub processes: usize,
    pub persistence: usize,
    pub cleaners: usize,
    /// Entries carrying at least one structured trust field (`why_safe`, `rebuild_cost`,
    /// `never_touches`).
    pub with_trust_details: usize,
    /// Entries declaring a recognised `provenance`.
    pub with_provenance: usize,
}

impl ExplainerCatalogStats {
    /// Total number of embedded entries across all kinds.
    pub fn total(&self) -> usize {
        self.processes + self.persistence + self.cleaners
    }
}

/// Strictly parses the embedded `rules/data/explainer.toml` and returns its entry counts.
///
/// Unlike the lenient runtime loader, this surfaces TOML errors so tests and Settings can prove
/// the shipped dictionary is intact.
pub fn embedded_explainer_stats() -> Result<ExplainerCatalogStats, String> {
    let db: ExplainerDatabase = toml::from_str(EMBEDDED_EXPLAINER_TOML)
        .map_err(|e| format!("embedded explainer.toml failed to parse: {e}"))?;
    let mut stats = ExplainerCatalogStats {
        processes: db.processes.len(),
        persistence: db.persistence.len(),
        cleaners: db.cleaners.len(),
        ..Default::default()
    };
    for entry in db
        .processes
        .values()
        .chain(db.persistence.values())
        .chain(db.cleaners.values())
    {
        let trust = entry.trust("embedded");
        if trust.has_details() {
            stats.with_trust_details += 1;
        }
        if trust.provenance.is_some() {
            stats.with_provenance += 1;
        }
    }
    Ok(stats)
}

fn read_override_toml(path: &Path) -> Option<ExplainerDatabase> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_OVERRIDE_EXPLAINER_BYTES
    {
        return None;
    }
    let content = std::fs::read_to_string(path).ok()?;
    toml::from_str::<ExplainerDatabase>(&content)
        .ok()
        .map(ExplainerDatabase::normalized)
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
        for suffix in [
            ".plist", ".service", ".desktop", ".timer", ".socket", ".lnk",
        ] {
            if let Some(stripped) = base.strip_suffix(suffix)
                && !stripped.is_empty()
            {
                keys.push(stripped.to_string());
            }
        }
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
    let override_db = read_override_toml(&paths.config_dir.join("data").join("explainer.toml"));
    if let Some((entry, source)) = lookup_layered(override_db.as_ref(), kind, identifier) {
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
            trust: entry.trust(source),
            source: source.to_string(),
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
        trust: ExplainerTrust::provenance_only(ExplainerProvenance::Heuristic),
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
        trust: ExplainerTrust::provenance_only(ExplainerProvenance::AiAssisted),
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
    fn embedded_explainer_has_500_plus_entries_with_structured_trust_and_valid_provenance() {
        let stats =
            embedded_explainer_stats().expect("embedded explainer.toml must parse strictly");
        assert!(
            stats.total() >= 500,
            "expected 500+ embedded explainer entries, found {stats:?}"
        );
        assert!(stats.processes >= 250, "processes: {stats:?}");
        assert!(stats.persistence >= 40, "persistence: {stats:?}");
        assert!(stats.cleaners >= 100, "cleaners: {stats:?}");
        assert_eq!(
            stats.with_provenance,
            stats.total(),
            "every embedded entry must declare a recognised provenance: {stats:?}"
        );
        assert!(
            stats.with_trust_details * 10 >= stats.total() * 9,
            "at least 90% of entries must carry why_safe/rebuild_cost/never_touches: {stats:?}"
        );
        // The embedded dictionary stays a small slice of the `< 2 MiB` rules budget.
        assert!(
            EMBEDDED_EXPLAINER_TOML.len() < 768 * 1024,
            "explainer.toml is {} bytes",
            EMBEDDED_EXPLAINER_TOML.len()
        );
    }

    #[test]
    fn embedded_explainer_schema_is_strict_and_keys_are_canonical() {
        let raw: toml::Value = toml::from_str(EMBEDDED_EXPLAINER_TOML).expect("valid TOML");
        let top = raw.as_table().expect("table");
        let allowed_tables = ["processes", "persistence", "cleaners"];
        let allowed_fields = [
            "title",
            "summary",
            "category",
            "safe_to_disable_or_clean",
            "safety_notes",
            "why_safe",
            "rebuild_cost",
            "never_touches",
            "provenance",
        ];
        for (table, entries) in top {
            assert!(
                allowed_tables.contains(&table.as_str()),
                "unknown table {table}"
            );
            for (key, entry) in entries.as_table().expect("entries table") {
                assert_eq!(
                    key,
                    &normalize_key(key),
                    "[{table}] key '{key}' must be lowercase"
                );
                let fields = entry.as_table().expect("entry table");
                for field in fields.keys() {
                    assert!(
                        allowed_fields.contains(&field.as_str()),
                        "[{table}.\"{key}\"] unknown field '{field}'"
                    );
                }
                for required in ["title", "summary", "category", "safety_notes"] {
                    assert!(
                        fields
                            .get(required)
                            .and_then(toml::Value::as_str)
                            .is_some_and(|s| !s.trim().is_empty()),
                        "[{table}.\"{key}\"] missing non-empty '{required}'"
                    );
                }
                assert!(
                    fields
                        .get("safe_to_disable_or_clean")
                        .is_some_and(toml::Value::is_bool),
                    "[{table}.\"{key}\"] safe_to_disable_or_clean must be a bool"
                );
                if let Some(p) = fields.get("provenance") {
                    let p = p.as_str().expect("provenance string");
                    assert!(
                        matches!(
                            ExplainerProvenance::parse(p),
                            Some(
                                ExplainerProvenance::OsStandard
                                    | ExplainerProvenance::VendorDocs
                                    | ExplainerProvenance::BroomieRule
                                    | ExplainerProvenance::AppBlueprint
                                    | ExplainerProvenance::CommunityDataset
                            )
                        ),
                        "[{table}.\"{key}\"] invalid embedded provenance '{p}'"
                    );
                }
            }
        }
    }

    #[test]
    fn critical_os_processes_are_never_marked_safe() {
        let db = embedded_db();
        for key in [
            "systemd",
            "launchd",
            "kernel_task",
            "kthreadd",
            "windowserver",
            "dwm.exe",
            "csrss",
            "csrss.exe",
            "lsass",
            "lsass.exe",
            "smss",
            "wininit",
            "winlogon",
            "loginwindow",
            "securityd",
            "trustd",
            "polkitd",
            "systemd-logind",
            "systemd-journald",
            "broomie",
        ] {
            if let Some(entry) = db.processes.get(key) {
                assert!(
                    !entry.safe_to_disable_or_clean,
                    "critical process '{key}' must never be safe_to_disable_or_clean"
                );
            }
        }
        assert!(db.processes.contains_key("systemd"));
        assert!(db.processes.contains_key("launchd"));
    }

    #[test]
    fn trust_fields_flow_through_override_and_tolerate_unknown_provenance() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let data_dir = paths.config_dir.join("data");
        std::fs::create_dir_all(&data_dir).expect("mkdir");
        std::fs::write(
            data_dir.join("explainer.toml"),
            r#"
[cleaners."my.custom.cache"]
title = "My Cache"
category = "cache_cleaner"
safe_to_disable_or_clean = true
summary = "Custom cache."
safety_notes = "Preview first."
why_safe = "Rebuilt automatically."
rebuild_cost = "Low"
never_touches = "Source files"
provenance = "broomie_rule"

[persistence."com.example.agent"]
title = "Example Agent"
summary = "Example."
safety_notes = "Check."
provenance = "made-up-value"
"#,
        )
        .expect("write override");
        let cfg = BroomieConfig::default();

        let exp = explain_entity(
            ExplainerKind::Cleaner,
            "my.custom.cache",
            None,
            false,
            &cfg,
            &paths,
        );
        assert_eq!(exp.source, "local_override");
        assert_eq!(
            exp.trust.why_safe.as_deref(),
            Some("Rebuilt automatically.")
        );
        assert_eq!(exp.trust.rebuild_cost.as_deref(), Some("Low"));
        assert_eq!(exp.trust.never_touches.as_deref(), Some("Source files"));
        assert_eq!(exp.trust.provenance, Some(ExplainerProvenance::BroomieRule));
        assert!(!exp.used_network);

        // `.plist` suffix is stripped for persistence lookups; unknown provenance falls back to
        // `LocalOverride` instead of invalidating the override file.
        let pers = explain_entity(
            ExplainerKind::Persistence,
            "/Users/me/Library/LaunchAgents/com.example.agent.plist",
            None,
            false,
            &cfg,
            &paths,
        );
        assert_eq!(pers.title, "Example Agent");
        assert_eq!(
            pers.trust.provenance,
            Some(ExplainerProvenance::LocalOverride)
        );

        // Embedded entries still resolve alongside the override.
        let sysd = explain_entity(ExplainerKind::Process, "systemd", None, false, &cfg, &paths);
        assert_eq!(sysd.source, "embedded");
        assert!(sysd.trust.provenance.is_some());

        // Unlisted entities carry the heuristic provenance marker.
        let unk = explain_entity(
            ExplainerKind::Process,
            "zz-unlisted-proc",
            None,
            false,
            &cfg,
            &paths,
        );
        assert_eq!(unk.trust.provenance, Some(ExplainerProvenance::Heuristic));
        assert!(!unk.trust.has_details());
    }

    #[test]
    fn trust_serde_is_backward_compatible_with_legacy_payloads() {
        let legacy = serde_json::json!({
            "kind": "cleaner",
            "identifier": "x",
            "title": "X",
            "summary": "s",
            "category": "c",
            "safe_to_disable_or_clean": false,
            "safety_notes": "n",
            "source": "embedded",
            "used_network": false,
            "ai_note": null
        });
        let exp: PlainEnglishExplanation =
            serde_json::from_value(legacy).expect("legacy payload deserializes");
        assert!(exp.trust.is_empty());
        let round = serde_json::to_value(&exp).expect("serialize");
        let back: PlainEnglishExplanation = serde_json::from_value(round).expect("roundtrip");
        assert_eq!(back, exp);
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
