//! Per-server Turn-1 MCP Context-Tax Profiler.
//!
//! Discovers installed MCP servers across Claude, Cursor, Zed, Codex, Windsurf, and
//! Antigravity configurations, attributes Turn-1 tool-schema token overhead (using pinned
//! `mcp_baselines` manifests when available, Broomie profile counts, or known-server
//! heuristics), and estimates weekly USD spend per server.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
use broomie_storage::{McpBaselineRecord, StorageDb};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_CONFIG_READ_BYTES: u64 = 4 * 1024 * 1024;
const BASELINE_WEEKLY_SESSIONS: u64 = 14;
const BASELINE_TURNS_PER_SESSION: u64 = 5;
const INPUT_USD_PER_MTOK: f64 = 3.0;
const CACHE_READ_USD_PER_MTOK: f64 = 0.30;

/// Per-installed-MCP-server Turn-1 tool-schema context-tax attribution and weekly USD estimate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpServerContextTax {
    /// Coding agent harness (`"claude"`, `"cursor"`, `"zed"`, `"codex"`, `"windsurf"`, `"antigravity"`).
    pub harness_id: String,
    /// Configured MCP server key name (e.g. `"broomie"`, `"github"`, `"playwright"`).
    pub server_name: String,
    /// Config file where this server is defined.
    pub config_path: PathBuf,
    /// Transport (`"stdio"`, `"http"`, `"sse"`).
    pub transport: String,
    /// Number of tools exposed (from pinned `mcp_baselines` manifest or heuristic estimate).
    pub tools_count: u64,
    /// Estimated Turn-1 tool-schema token overhead injected on every new session.
    pub turn1_schema_tokens: u64,
    /// Percentage share of this harness's total MCP Turn-1 schema tokens (`0.0..=100.0`).
    pub share_of_harness_pct: f64,
    /// Estimated weekly USD spend attributable to re-sending this server's schemas.
    pub estimated_weekly_usd: f64,
    /// Number of sessions observed in the trailing 7 days for this harness.
    pub weekly_sessions_observed: u64,
    /// `true` when derived from baseline projection because no 7-day logs exist for this harness.
    pub is_projected: bool,
    /// Attribution source (`"baseline_manifest"`, `"broomie_profile"`, `"heuristic"`).
    pub attribution_source: String,
    /// Optional profile or optimization suggestion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<String>,
}

/// Trailing 7-day usage stats aggregated per harness for context-tax USD attribution.
#[derive(Debug, Clone, Default)]
pub(crate) struct HarnessWeeklyObservation {
    pub weekly_sessions: u64,
    pub weekly_usd: f64,
    pub prompt_cache_hit_ratio_pct: f64,
}

#[derive(Debug, Clone)]
struct DiscoveredServerEntry {
    harness_id: &'static str,
    server_name: String,
    config_path: PathBuf,
    transport: String,
    command: Option<String>,
    args: Vec<String>,
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn read_bounded_utf8(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_CONFIG_READ_BYTES {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_CONFIG_READ_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_CONFIG_READ_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn strip_jsonc_comments_and_trailing_commas(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut no_comments = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_str = false;
    let mut escape = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_str {
            no_comments.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_str = true;
            no_comments.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        no_comments.push(ch);
        i += 1;
    }

    let c2: Vec<char> = no_comments.chars().collect();
    let mut cleaned = String::with_capacity(no_comments.len());
    let mut j = 0usize;
    in_str = false;
    escape = false;
    while j < c2.len() {
        let ch = c2[j];
        if in_str {
            cleaned.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if ch == '"' {
            in_str = true;
            cleaned.push(ch);
            j += 1;
            continue;
        }
        if ch == ',' {
            let mut k = j + 1;
            while k < c2.len() && c2[k].is_whitespace() {
                k += 1;
            }
            if k < c2.len() && matches!(c2[k], '}' | ']') {
                j += 1;
                continue;
            }
        }
        cleaned.push(ch);
        j += 1;
    }
    cleaned
}

fn parse_json_lenient(raw: &str) -> Option<Value> {
    serde_json::from_str(raw)
        .ok()
        .or_else(|| serde_json::from_str(&strip_jsonc_comments_and_trailing_commas(raw)).ok())
}

fn xdg_config_dir(paths: &StandardPaths) -> PathBuf {
    if paths.config_dir.file_name().and_then(|n| n.to_str()) == Some("broomie")
        && let Some(parent) = paths.config_dir.parent()
    {
        return parent.to_path_buf();
    }
    paths.home.join(".config")
}

fn candidate_harness_config_files(paths: &StandardPaths) -> Vec<(&'static str, PathBuf)> {
    let home = &paths.home;
    let xdg = xdg_config_dir(paths);

    let mut candidates = vec![
        // Claude Code + Claude Desktop
        ("claude", home.join(".claude.json")),
        (
            "claude",
            home.join("Library")
                .join("Application Support")
                .join("Claude")
                .join("claude_desktop_config.json"),
        ),
        (
            "claude",
            xdg.join("Claude").join("claude_desktop_config.json"),
        ),
        (
            "claude",
            home.join("AppData")
                .join("Roaming")
                .join("Claude")
                .join("claude_desktop_config.json"),
        ),
        // Cursor
        ("cursor", home.join(".cursor").join("mcp.json")),
        // Zed
        ("zed", xdg.join("zed").join("settings.json")),
        (
            "zed",
            home.join(".config").join("zed").join("settings.json"),
        ),
        (
            "zed",
            home.join("AppData")
                .join("Roaming")
                .join("Zed")
                .join("settings.json"),
        ),
        // Codex
        ("codex", home.join(".codex").join("config.toml")),
        // Windsurf
        (
            "windsurf",
            home.join(".codeium")
                .join("windsurf")
                .join("mcp_config.json"),
        ),
        // Antigravity
        (
            "antigravity",
            home.join(".gemini")
                .join("antigravity")
                .join("mcp_config.json"),
        ),
        (
            "antigravity",
            home.join(".gemini").join("config").join("mcp_config.json"),
        ),
    ];

    let claude_dir = home.join(".claude");
    if claude_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&claude_dir)
    {
        for entry in rd.flatten() {
            let p = entry.path();
            if let Some(name) = p.file_name().and_then(|n| n.to_str())
                && name.starts_with("settings")
                && name.ends_with(".json")
            {
                candidates.push(("claude", p));
            }
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (harness_id, path) in candidates {
        if is_regular_non_symlink(&path) {
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen.insert(key) {
                out.push((harness_id, path));
            }
        }
    }
    out
}

fn parse_config_entries(
    harness_id: &'static str,
    path: &Path,
    content: &str,
) -> Vec<DiscoveredServerEntry> {
    let is_toml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
    if is_toml {
        return parse_toml_entries(harness_id, path, content);
    }
    let Some(root) = parse_json_lenient(content) else {
        return Vec::new();
    };
    parse_json_entries(harness_id, path, &root)
}

fn parse_json_entries(
    harness_id: &'static str,
    path: &Path,
    root: &Value,
) -> Vec<DiscoveredServerEntry> {
    let mut entries = Vec::new();
    let Some(obj) = root.as_object() else {
        return entries;
    };

    for container_key in ["mcpServers", "context_servers", "servers", "mcp"] {
        let Some(servers) = obj.get(container_key).and_then(Value::as_object) else {
            continue;
        };
        for (server_name, cfg) in servers {
            let Some(cfg_obj) = cfg.as_object() else {
                continue;
            };
            if cfg_obj.get("disabled").and_then(Value::as_bool) == Some(true)
                || cfg_obj.get("enabled").and_then(Value::as_bool) == Some(false)
            {
                continue;
            }

            let (command, mut args) =
                if let Some(cmd_arr) = cfg_obj.get("command").and_then(Value::as_array) {
                    let mut parts: Vec<String> = cmd_arr
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect();
                    let first = (!parts.is_empty()).then(|| parts.remove(0));
                    (first, parts)
                } else if let Some(cmd_obj) = cfg_obj.get("command").and_then(Value::as_object) {
                    // Zed context_servers supports `{ "command": { "path": "...", "args": [...] } }`
                    let cmd = cmd_obj
                        .get("path")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let args = cmd_obj
                        .get("args")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    (cmd, args)
                } else {
                    let cmd = cfg_obj
                        .get("command")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let args = cfg_obj
                        .get("args")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    (cmd, args)
                };

            let command = if let Some(ref cmd_str) = command
                && args.is_empty()
                && cmd_str.split_whitespace().count() > 1
            {
                let mut toks: Vec<String> =
                    cmd_str.split_whitespace().map(str::to_string).collect();
                let first = toks.remove(0);
                args = toks;
                Some(first)
            } else {
                command
            };

            let url = cfg_obj
                .get("url")
                .or_else(|| cfg_obj.get("serverUrl"))
                .or_else(|| cfg_obj.get("httpUrl"))
                .or_else(|| cfg_obj.get("sseUrl"))
                .and_then(Value::as_str);

            let transport = if url.is_some() && command.is_none() {
                if cfg_obj
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.eq_ignore_ascii_case("sse"))
                    || url.is_some_and(|u| u.contains("/sse"))
                {
                    "sse".to_string()
                } else {
                    "http".to_string()
                }
            } else {
                "stdio".to_string()
            };

            entries.push(DiscoveredServerEntry {
                harness_id,
                server_name: server_name.clone(),
                config_path: path.to_path_buf(),
                transport,
                command,
                args,
            });
        }
    }
    entries
}

fn parse_toml_entries(
    harness_id: &'static str,
    path: &Path,
    content: &str,
) -> Vec<DiscoveredServerEntry> {
    let mut entries = Vec::new();
    let Ok(val) = toml::from_str::<toml::Value>(content) else {
        return entries;
    };
    let Some(root_tbl) = val.as_table() else {
        return entries;
    };
    for key in ["mcp_servers", "mcpServers"] {
        let Some(servers_tbl) = root_tbl.get(key).and_then(toml::Value::as_table) else {
            continue;
        };
        for (server_name, srv_val) in servers_tbl {
            let Some(tbl) = srv_val.as_table() else {
                continue;
            };
            if tbl.get("enabled").and_then(toml::Value::as_bool) == Some(false)
                || tbl.get("disabled").and_then(toml::Value::as_bool) == Some(true)
            {
                continue;
            }
            let command = tbl
                .get("command")
                .and_then(toml::Value::as_str)
                .map(str::to_string);
            let args = tbl
                .get("args")
                .and_then(toml::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let url = tbl
                .get("url")
                .or_else(|| tbl.get("http_url"))
                .and_then(toml::Value::as_str);
            let transport = if url.is_some() && command.is_none() {
                "http".to_string()
            } else {
                "stdio".to_string()
            };

            entries.push(DiscoveredServerEntry {
                harness_id,
                server_name: server_name.clone(),
                config_path: path.to_path_buf(),
                transport,
                command,
                args,
            });
        }
    }
    entries
}

fn estimate_tokens_from_baseline(rec: &McpBaselineRecord) -> Option<(u64, u64)> {
    let manifest: Value = serde_json::from_str(&rec.canonical_manifest).ok()?;
    let tools = manifest.get("tools")?;
    let serialized = serde_json::to_string(tools).ok()?;
    if rec.tools_count == 0 && serialized == "[]" {
        return None;
    }
    let tools_count = rec
        .tools_count
        .max(tools.as_array().map_or(0, |a| a.len() as u64));
    let tokens = ((serialized.len() as f64) / 3.8).ceil() as u64 + tools_count.saturating_mul(12);
    Some((tools_count, tokens.max(1)))
}

fn extract_broomie_profile(args: &[String]) -> Option<&'static str> {
    for (idx, arg) in args.iter().enumerate() {
        if let Some(val) = arg.strip_prefix("--profile=") {
            return normalize_broomie_profile(val);
        }
        if arg == "--profile"
            && let Some(next) = args.get(idx + 1)
        {
            return normalize_broomie_profile(next);
        }
    }
    None
}

fn normalize_broomie_profile(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "core" => Some("core"),
        "dev" => Some("dev"),
        "security" => Some("security"),
        "recovery" => Some("recovery"),
        "full" => Some("full"),
        _ => None,
    }
}

fn is_broomie_mcp_server(entry: &DiscoveredServerEntry) -> bool {
    if entry.server_name.eq_ignore_ascii_case("broomie") {
        return true;
    }
    let cmd_is_broomie = entry
        .command
        .as_deref()
        .is_some_and(|c| c.to_ascii_lowercase().contains("broomie"));
    let args_has_mcp = entry.args.iter().any(|a| a == "mcp");
    cmd_is_broomie && args_has_mcp
}

fn estimate_server_schema_overhead(
    entry: &DiscoveredServerEntry,
    baseline: Option<&McpBaselineRecord>,
) -> (u64, u64, String, Option<String>) {
    if let Some(rec) = baseline
        && let Some((tools_count, tokens)) = estimate_tokens_from_baseline(rec)
    {
        let recommendation = (tokens >= 8_000).then(|| {
            format!(
                "Pinned schema uses ~{tokens} Turn-1 tokens ({tools_count} tools); consider disabling unused tools"
            )
        });
        return (
            tools_count,
            tokens,
            "baseline_manifest".to_string(),
            recommendation,
        );
    }

    if is_broomie_mcp_server(entry) {
        let profile = extract_broomie_profile(&entry.args).unwrap_or("full");
        let (tools, tokens, rec) = match profile {
            "core" => (12, 3_600, None),
            "dev" => (15, 4_500, None),
            "security" => (14, 4_200, None),
            "recovery" => (12, 3_600, None),
            _ => (
                66,
                19_800,
                Some(
                    "Switch to `broomie mcp --profile core|dev|security` to cut Turn-1 schema tokens by ~75%"
                        .to_string(),
                ),
            ),
        };
        return (tools, tokens, "broomie_profile".to_string(), rec);
    }

    let mut corpus = entry.server_name.to_ascii_lowercase();
    if let Some(ref c) = entry.command {
        corpus.push(' ');
        corpus.push_str(&c.to_ascii_lowercase());
    }
    for a in &entry.args {
        corpus.push(' ');
        corpus.push_str(&a.to_ascii_lowercase());
    }

    let (tools, tokens): (u64, u64) = if corpus.contains("github") {
        (26, 7_800)
    } else if corpus.contains("playwright") {
        (22, 6_600)
    } else if corpus.contains("puppeteer") {
        (12, 3_400)
    } else if corpus.contains("filesystem") {
        (11, 2_800)
    } else if corpus.contains("jira") || corpus.contains("atlassian") {
        (20, 5_800)
    } else if corpus.contains("linear") {
        (18, 5_200)
    } else if corpus.contains("notion") {
        (14, 4_100)
    } else if corpus.contains("slack") {
        (10, 2_900)
    } else if corpus.contains("postgres") || corpus.contains("mysql") || corpus.contains("sqlite") {
        (6, 1_650)
    } else if corpus.contains("memory") {
        (9, 2_200)
    } else if corpus.contains("context7") {
        (2, 700)
    } else if corpus.contains("fetch") {
        (2, 650)
    } else if corpus.contains("sequential") {
        (1, 450)
    } else {
        (8, 2_200)
    };

    let recommendation = (tokens >= 6_000).then(|| {
        "High estimated Turn-1 schema footprint; run `broomie audit mcp --pin` to verify exact tool count"
            .to_string()
    });
    (tools, tokens, "heuristic".to_string(), recommendation)
}

fn canonical_path_key(path: &Path) -> String {
    let normalized: PathBuf = path.components().collect();
    normalized
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

/// Computes per-installed-MCP-server Turn-1 context-tax attributions across all discovered configs.
pub(crate) fn compute_mcp_server_context_tax(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
    harness_weekly: &HashMap<String, HarnessWeeklyObservation>,
) -> Vec<McpServerContextTax> {
    let config_files = candidate_harness_config_files(paths);
    if config_files.is_empty() {
        return Vec::new();
    }

    let baselines = storage
        .and_then(|db| db.list_mcp_baselines().ok())
        .unwrap_or_default();
    let mut baseline_by_path_and_name: HashMap<(String, String), &McpBaselineRecord> =
        HashMap::new();
    let mut baseline_by_name: HashMap<String, &McpBaselineRecord> = HashMap::new();
    for b in &baselines {
        baseline_by_path_and_name.insert(
            (
                canonical_path_key(Path::new(&b.config_path)),
                b.server_name.to_ascii_lowercase(),
            ),
            b,
        );
        baseline_by_name
            .entry(b.server_name.to_ascii_lowercase())
            .or_insert(b);
    }

    let mut entries = Vec::new();
    for (harness_id, path) in config_files {
        if let Some(content) = read_bounded_utf8(&path) {
            entries.extend(parse_config_entries(harness_id, &path, &content));
        }
    }
    if entries.is_empty() {
        return Vec::new();
    }

    let mut raw_rows: Vec<(DiscoveredServerEntry, u64, u64, String, Option<String>)> =
        Vec::with_capacity(entries.len());
    let mut harness_token_sums: HashMap<&'static str, u64> = HashMap::new();
    for entry in entries {
        let key = (
            canonical_path_key(&entry.config_path),
            entry.server_name.to_ascii_lowercase(),
        );
        let baseline = baseline_by_path_and_name.get(&key).copied().or_else(|| {
            baseline_by_name
                .get(&entry.server_name.to_ascii_lowercase())
                .copied()
        });
        let (tools_count, turn1_schema_tokens, attribution_source, recommendation) =
            estimate_server_schema_overhead(&entry, baseline);
        *harness_token_sums.entry(entry.harness_id).or_insert(0) += turn1_schema_tokens;
        raw_rows.push((
            entry,
            tools_count,
            turn1_schema_tokens,
            attribution_source,
            recommendation,
        ));
    }

    // Group indices by harness so we can normalize/cap weekly USD per harness.
    let mut by_harness_indices: BTreeMap<&'static str, Vec<usize>> = BTreeMap::new();
    let mut results = Vec::with_capacity(raw_rows.len());

    for (idx, (entry, tools_count, turn1_schema_tokens, attribution_source, recommendation)) in
        raw_rows.into_iter().enumerate()
    {
        let harness_total_tokens = harness_token_sums
            .get(entry.harness_id)
            .copied()
            .unwrap_or(turn1_schema_tokens)
            .max(1);
        let share_of_harness_pct =
            (turn1_schema_tokens as f64 / harness_total_tokens as f64) * 100.0;

        let obs = harness_weekly.get(entry.harness_id);
        let weekly_sessions_observed = obs.map_or(0, |o| o.weekly_sessions);
        let is_projected = weekly_sessions_observed == 0;
        let sessions = if is_projected {
            BASELINE_WEEKLY_SESSIONS
        } else {
            weekly_sessions_observed
        };
        let replay_rate = if let Some(o) = obs
            && !is_projected
            && o.prompt_cache_hit_ratio_pct < 10.0
        {
            INPUT_USD_PER_MTOK
        } else {
            CACHE_READ_USD_PER_MTOK
        };
        let per_session_usd = (turn1_schema_tokens as f64 * INPUT_USD_PER_MTOK
            + (BASELINE_TURNS_PER_SESSION.saturating_sub(1) as f64)
                * turn1_schema_tokens as f64
                * replay_rate)
            / 1_000_000.0;
        let estimated_weekly_usd = sessions as f64 * per_session_usd;

        by_harness_indices
            .entry(entry.harness_id)
            .or_default()
            .push(idx);
        results.push(McpServerContextTax {
            harness_id: entry.harness_id.to_string(),
            server_name: entry.server_name,
            config_path: entry.config_path,
            transport: entry.transport,
            tools_count,
            turn1_schema_tokens,
            share_of_harness_pct,
            estimated_weekly_usd,
            weekly_sessions_observed,
            is_projected,
            attribution_source,
            recommendation,
        });
    }

    // Cap observed harnesses so attributed MCP schema spend never exceeds observed 7d USD.
    for (harness_id, indices) in by_harness_indices {
        if let Some(obs) = harness_weekly.get(harness_id)
            && obs.weekly_sessions > 0
            && obs.weekly_usd > 0.0
        {
            let sum_usd: f64 = indices
                .iter()
                .map(|&i| results[i].estimated_weekly_usd)
                .sum();
            if sum_usd > obs.weekly_usd && sum_usd > 0.0 {
                let scale = obs.weekly_usd / sum_usd;
                for i in indices {
                    results[i].estimated_weekly_usd *= scale;
                }
            }
        }
    }

    results.sort_by(|a, b| {
        b.turn1_schema_tokens
            .cmp(&a.turn1_schema_tokens)
            .then_with(|| b.estimated_weekly_usd.total_cmp(&a.estimated_weekly_usd))
            .then_with(|| a.harness_id.cmp(&b.harness_id))
            .then_with(|| a.server_name.cmp(&b.server_name))
    });
    results
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    #[test]
    fn attributes_turn1_tokens_and_weekly_usd_across_all_six_harnesses_and_baselines()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let home = tmp.path().to_path_buf();
        let config_dir = home.join(".config").join("broomie");
        let data_dir = home.join(".local").join("share").join("broomie");
        fs::create_dir_all(&config_dir)?;
        fs::create_dir_all(&data_dir)?;

        let paths = StandardPaths {
            home: home.clone(),
            config_dir: config_dir.clone(),
            data_dir: data_dir.clone(),
            cache_dir: home.join(".cache").join("broomie"),
            state_dir: home.join(".local").join("state").join("broomie"),
            temp_dir: home.join("tmp"),
            trash_dirs: Vec::new(),
        };

        // 1. Claude (.claude.json)
        let claude_cfg = home.join(".claude.json");
        fs::write(
            &claude_cfg,
            serde_json::to_string(&serde_json::json!({
                "mcpServers": {
                    "broomie": { "command": "broomie", "args": ["mcp", "--profile", "core"] },
                    "github": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"] }
                }
            }))?,
        )?;

        // 2. Cursor (.cursor/mcp.json)
        fs::create_dir_all(home.join(".cursor"))?;
        fs::write(
            home.join(".cursor").join("mcp.json"),
            serde_json::to_string(&serde_json::json!({
                "mcpServers": {
                    "playwright": { "command": "npx", "args": ["@playwright/mcp"] }
                }
            }))?,
        )?;

        // 3. Zed (.config/zed/settings.json with JSONC comments + context_servers)
        fs::create_dir_all(home.join(".config").join("zed"))?;
        fs::write(
            home.join(".config").join("zed").join("settings.json"),
            r#"{
              // Zed MCP context_servers
              "context_servers": {
                "postgres": { "command": { "path": "postgres-mcp", "args": [] } }
              }
            }"#,
        )?;

        // 4. Codex (.codex/config.toml)
        fs::create_dir_all(home.join(".codex"))?;
        fs::write(
            home.join(".codex").join("config.toml"),
            "[mcp_servers.fetch]\ncommand = \"uvx\"\nargs = [\"mcp-server-fetch\"]\n",
        )?;

        // 5. Windsurf (.codeium/windsurf/mcp_config.json)
        fs::create_dir_all(home.join(".codeium").join("windsurf"))?;
        fs::write(
            home.join(".codeium")
                .join("windsurf")
                .join("mcp_config.json"),
            serde_json::to_string(&serde_json::json!({
                "mcpServers": {
                    "filesystem": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"] }
                }
            }))?,
        )?;

        // 6. Antigravity (.gemini/antigravity/mcp_config.json)
        fs::create_dir_all(home.join(".gemini").join("antigravity"))?;
        fs::write(
            home.join(".gemini")
                .join("antigravity")
                .join("mcp_config.json"),
            serde_json::to_string(&serde_json::json!({
                "mcpServers": {
                    "linear": { "command": "npx", "args": ["-y", "linear-mcp"] }
                }
            }))?,
        )?;

        // Seed a pinned baseline for Claude's `github` server to verify manifest token attribution.
        let db = StorageDb::open(&paths.broomie_telemetry_db())?;
        let now = Utc::now();
        let manifest = serde_json::json!({
            "tools": [
                { "name": "create_issue", "description": "Create GitHub issue with title and body" },
                { "name": "list_prs", "description": "List open pull requests in a repository" }
            ],
            "resources": [],
            "prompts": []
        });
        db.upsert_mcp_baseline(&McpBaselineRecord {
            server_id: format!("{}::github", claude_cfg.display()),
            config_path: claude_cfg.to_string_lossy().into_owned(),
            server_name: "github".to_string(),
            entrypoint_cmd: "npx".to_string(),
            entrypoint_blake3: "aa".repeat(32),
            lockfile_blake3: None,
            schema_blake3: "bb".repeat(32),
            tools_count: 2,
            resources_count: 0,
            prompts_count: 0,
            canonical_manifest: serde_json::to_string(&manifest)?,
            approved_at: now,
            updated_at: now,
        })?;

        let mut weekly = HashMap::new();
        weekly.insert(
            "claude".to_string(),
            HarnessWeeklyObservation {
                weekly_sessions: 20,
                weekly_usd: 10.0,
                prompt_cache_hit_ratio_pct: 80.0,
            },
        );

        let rows = compute_mcp_server_context_tax(&paths, Some(&db), &weekly);
        assert_eq!(
            rows.len(),
            7,
            "expected all 7 MCP servers across 6 harnesses"
        );

        for expected_harness in [
            "claude",
            "cursor",
            "zed",
            "codex",
            "windsurf",
            "antigravity",
        ] {
            assert!(
                rows.iter().any(|r| r.harness_id == expected_harness),
                "missing harness {expected_harness}"
            );
        }

        let broomie_row = rows
            .iter()
            .find(|r| r.harness_id == "claude" && r.server_name == "broomie")
            .expect("claude broomie row");
        assert_eq!(broomie_row.tools_count, 12);
        assert_eq!(broomie_row.turn1_schema_tokens, 3_600);
        assert_eq!(broomie_row.attribution_source, "broomie_profile");
        assert!(!broomie_row.is_projected);
        assert_eq!(broomie_row.weekly_sessions_observed, 20);
        assert!(broomie_row.estimated_weekly_usd > 0.0);

        let gh_row = rows
            .iter()
            .find(|r| r.harness_id == "claude" && r.server_name == "github")
            .expect("claude github row");
        assert_eq!(gh_row.tools_count, 2);
        assert_eq!(gh_row.attribution_source, "baseline_manifest");
        assert!(gh_row.turn1_schema_tokens > 0);

        let claude_share_sum: f64 = rows
            .iter()
            .filter(|r| r.harness_id == "claude")
            .map(|r| r.share_of_harness_pct)
            .sum();
        assert!((claude_share_sum - 100.0).abs() < 0.01);

        let zed_row = rows
            .iter()
            .find(|r| r.harness_id == "zed" && r.server_name == "postgres")
            .expect("zed postgres row");
        assert!(zed_row.is_projected);
        assert!(zed_row.estimated_weekly_usd > 0.0);

        // Windows-style path normalization check.
        assert_eq!(
            canonical_path_key(Path::new(r"C:\Users\Alice\.cursor\mcp.json")),
            "c:/users/alice/.cursor/mcp.json"
        );
        Ok(())
    }
}
