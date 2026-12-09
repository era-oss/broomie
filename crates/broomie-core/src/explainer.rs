use std::collections::BTreeMap;
use std::path::Path;
#[cfg(feature = "http-client")]
use std::time::Duration;

#[cfg(feature = "http-client")]
use broomie_platform::http::{HttpRequestOptions, SsrfPolicy, execute as execute_http};
use serde::{Deserialize, Serialize};
#[cfg(feature = "http-client")]
use tokio_util::sync::CancellationToken;

use broomie_platform::StandardPaths;

use crate::config::BroomieConfig;

const EMBEDDED_EXPLAINER_TOML: &str = include_str!("../../../rules/data/explainer.toml");
const MAX_OVERRIDE_EXPLAINER_BYTES: u64 = 2 * 1024 * 1024;
const BYOK_OPENAI_CHAT_URL: &str = "https://api.openai.com/v1/chat/completions";
#[cfg(feature = "http-client")]
const MAX_AI_RESPONSE_BYTES: usize = 512 * 1024;
#[cfg(feature = "http-client")]
const AI_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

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
/// `config.explainer_ai_opt_in == true`.
pub fn explain_entity(
    kind: ExplainerKind,
    identifier: &str,
    detail: Option<&str>,
    use_ai_fallback: bool,
    config: &BroomieConfig,
    paths: &StandardPaths,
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

    // Opt-in AI fallback strictly requires both per-request flag AND config opt-in.
    if use_ai_fallback
        && config.explainer_ai_opt_in
        && let Some(ai) = try_ai_fallback(kind, identifier, detail, config)
    {
        return ai;
    }

    heuristic_explanation(
        kind,
        identifier,
        detail,
        use_ai_fallback && !config.explainer_ai_opt_in,
    )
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

fn try_ai_fallback(
    kind: ExplainerKind,
    identifier: &str,
    detail: Option<&str>,
    config: &BroomieConfig,
) -> Option<PlainEnglishExplanation> {
    let prompt = format!(
        "In 2 short plain-English sentences, explain this {} named '{}'{} and note whether it is safe to pause/disable/clean.",
        kind.as_str(),
        identifier.trim(),
        detail
            .filter(|d| !d.trim().is_empty())
            .map(|d| format!(" (context: {})", d.trim()))
            .unwrap_or_default()
    );

    if let Some(ep) = config
        .explainer_ollama_endpoint
        .as_deref()
        .and_then(validate_http_endpoint)
    {
        let url = if ep.ends_with("/api/generate") {
            ep
        } else {
            format!("{ep}/api/generate")
        };
        let body = serde_json::json!({
            "model": "llama3.2",
            "prompt": prompt,
            "stream": false,
        });
        if let Some(reply) = post_json_http(&url, &body.to_string(), None)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&reply)
            && let Some(text) = val.get("response").and_then(|v| v.as_str())
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(PlainEnglishExplanation {
                    kind,
                    identifier: identifier.to_string(),
                    title: identifier.to_string(),
                    summary: trimmed.to_string(),
                    category: kind.as_str().to_string(),
                    safe_to_disable_or_clean: false,
                    safety_notes: "AI-assisted explanation; review target path before acting."
                        .to_string(),
                    source: "ollama".to_string(),
                    used_network: true,
                    ai_note: Some("Generated via configured Ollama endpoint.".to_string()),
                });
            }
        }
    }

    if let Some(api_key) = config
        .explainer_byok_api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| is_valid_byok_api_key(k))
    {
        let body = serde_json::json!({
            "model": "gpt-4o-mini",
            "messages": [
                {"role": "system", "content": "Be concise, accurate, and conservative about system safety."},
                {"role": "user", "content": prompt}
            ],
            "max_tokens": 180
        });
        if let Some(reply) = post_json_http(BYOK_OPENAI_CHAT_URL, &body.to_string(), Some(api_key))
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&reply)
            && let Some(text) = val["choices"][0]["message"]["content"].as_str()
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(PlainEnglishExplanation {
                    kind,
                    identifier: identifier.to_string(),
                    title: identifier.to_string(),
                    summary: trimmed.to_string(),
                    category: kind.as_str().to_string(),
                    safe_to_disable_or_clean: false,
                    safety_notes: "AI-assisted explanation; review target path before acting."
                        .to_string(),
                    source: "byok".to_string(),
                    used_network: true,
                    ai_note: Some("Generated via BYOK API fallback.".to_string()),
                });
            }
        }
    }

    None
}

fn is_valid_byok_api_key(key: &str) -> bool {
    // Reject control chars, `"`, and `\` so curl's `--config -` parser cannot interpret escapes
    // or break out of the double-quoted Authorization header value.
    !key.is_empty() && !key.chars().any(|c| c.is_control() || c == '"' || c == '\\')
}

#[cfg(feature = "http-client")]
fn build_explainer_http_options(
    url: &str,
    json_body: &str,
    bearer_key: Option<&str>,
) -> Option<HttpRequestOptions> {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return None;
    }
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    let is_byok = if let Some(key) = bearer_key {
        if !is_valid_byok_api_key(key) {
            return None;
        }
        headers.push(("Authorization".to_string(), format!("Bearer {key}")));
        true
    } else {
        false
    };

    let mut opts = HttpRequestOptions::post(url, json_body.as_bytes().to_vec());
    opts.headers = headers;
    opts.timeout = AI_HTTP_TIMEOUT.min(Duration::from_secs(5));
    opts.connect_timeout = Some(Duration::from_secs(3));
    opts.max_response_bytes = MAX_AI_RESPONSE_BYTES as u64;
    opts.max_redirects = 3;
    opts.https_only = if is_byok {
        true
    } else {
        url.starts_with("https://")
    };
    // Public-only SSRF enforcement for remote BYOK APIs; Ollama endpoints intentionally run
    // on localhost or a user-configured homelab LAN server (cloud metadata stays blocked).
    opts.ssrf_policy = if is_byok {
        SsrfPolicy::public_only()
    } else {
        SsrfPolicy::allow_local_and_private_lan()
    };
    Some(opts)
}

#[cfg(feature = "http-client")]
fn post_json_http(url: &str, json_body: &str, bearer_key: Option<&str>) -> Option<String> {
    let opts = build_explainer_http_options(url, json_body, bearer_key)?;
    let resp = execute_http(&opts, &CancellationToken::new()).ok()?;
    if !(200..300).contains(&resp.status) {
        return None;
    }
    String::from_utf8(resp.body).ok()
}

#[cfg(not(feature = "http-client"))]
fn post_json_http(_url: &str, _json_body: &str, _bearer_key: Option<&str>) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byok_api_key_rejects_backslash_quote_and_control_chars() {
        assert!(is_valid_byok_api_key("sk-test-12345_abc"));
        assert!(!is_valid_byok_api_key(""));
        assert!(!is_valid_byok_api_key("sk-bad\\nheader"));
        assert!(!is_valid_byok_api_key("sk-bad\"quote"));
        assert!(!is_valid_byok_api_key("sk-bad\nline"));
    }

    #[cfg(feature = "http-client")]
    #[test]
    fn http_options_enforce_https_ssrf_and_max_response_bytes() {
        let byok = build_explainer_http_options(
            "https://api.openai.com/v1/chat/completions",
            "{}",
            Some("sk-valid"),
        )
        .expect("byok options");
        assert!(byok.https_only);
        assert_eq!(byok.ssrf_policy, SsrfPolicy::public_only());
        assert_eq!(byok.max_response_bytes, MAX_AI_RESPONSE_BYTES as u64);
        assert_eq!(byok.max_redirects, 3);

        let ollama =
            build_explainer_http_options("http://127.0.0.1:11434/api/generate", "{}", None)
                .expect("ollama options");
        assert!(!ollama.https_only);
        assert_eq!(
            ollama.ssrf_policy,
            SsrfPolicy::allow_local_and_private_lan()
        );
        assert!(
            ollama
                .ssrf_policy
                .check_ip("169.254.169.254".parse().expect("ip"))
                .is_err()
        );
        assert!(build_explainer_http_options("file:///etc/passwd", "{}", None).is_none());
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
