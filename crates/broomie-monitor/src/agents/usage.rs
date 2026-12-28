use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::UNIX_EPOCH;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use broomie_platform::StandardPaths;
use broomie_storage::{AgentUsageOffsetRecord, StorageDb};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};

pub use super::mcp_context_tax::McpServerContextTax;
use super::mcp_context_tax::{HarnessWeeklyObservation, compute_mcp_server_context_tax};
use crate::error::MonitorError;

const EMBEDDED_PRICING_TOML: &str = include_str!("../../../../rules/agents/pricing.toml");

const BUCKET_SECONDS: i64 = 900; // 15 minutes
const BUCKET_RETENTION_SECS: i64 = 24 * 3600; // Keep 24h of compact 15m buckets in aggregated_json
const ROLLING_WINDOW_HOURS: u32 = 5;
const DEFAULT_5H_SOFT_USD_CAP: f64 = 20.0;
const MCP_BLOAT_TURN1_TOKEN_THRESHOLD: u64 = 60_000;
const MAX_BLOAT_ALERTS_PER_FILE: usize = 16;
const MAX_DISCOVERY_DEPTH: usize = 8;
const READER_BUFFER_BYTES: usize = 256 * 1024;
const MAX_WHOLE_JSON_BYTES: u64 = 32 * 1024 * 1024;

/// Per-model token pricing (USD per 1M tokens) and context window metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelPricingEntry {
    /// USD per 1,000,000 uncached input tokens.
    pub input_per_1m_usd: f64,
    /// USD per 1,000,000 output tokens.
    pub output_per_1m_usd: f64,
    /// USD per 1,000,000 prompt-cache creation tokens.
    #[serde(default)]
    pub cache_create_per_1m_usd: f64,
    /// USD per 1,000,000 prompt-cache read tokens.
    #[serde(default)]
    pub cache_read_per_1m_usd: f64,
    /// Nominal context window size in tokens.
    #[serde(default)]
    pub context_window_tokens: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct PricingTomlFile {
    #[serde(default)]
    models: BTreeMap<String, ModelPricingEntry>,
}

/// Bundled + user-overridden model pricing catalog (`0` startup network calls).
#[derive(Debug, Clone)]
pub struct PricingCatalog {
    /// Sorted longest-pattern-first for deterministic specific-over-generic matching.
    patterns: Vec<(String, ModelPricingEntry)>,
}

impl Default for PricingCatalog {
    fn default() -> Self {
        Self::from_toml_str(EMBEDDED_PRICING_TOML).unwrap_or(Self {
            patterns: Vec::new(),
        })
    }
}

impl PricingCatalog {
    /// Loads embedded `rules/agents/pricing.toml` and merges any user override file from
    /// `~/.config/broomie/data/pricing.toml` (or `paths.config_dir/data/pricing.toml`).
    pub fn load(paths: &StandardPaths) -> Result<Self, MonitorError> {
        let mut map = Self::parse_map(EMBEDDED_PRICING_TOML)?;

        let mut candidates = vec![paths.config_dir.join("data").join("pricing.toml")];
        let dot_config_override = paths
            .home
            .join(".config")
            .join("broomie")
            .join("data")
            .join("pricing.toml");
        if !candidates.contains(&dot_config_override) {
            candidates.push(dot_config_override);
        }

        for candidate in candidates {
            if candidate.is_file() {
                let raw = std::fs::read_to_string(&candidate)?;
                let overrides = Self::parse_map(&raw)?;
                for (k, v) in overrides {
                    map.insert(k, v);
                }
                tracing::debug!(path = %candidate.display(), "merged user agent pricing overrides");
            }
        }

        Ok(Self::from_map(map))
    }

    /// Parses a pricing catalog from TOML text.
    pub fn from_toml_str(content: &str) -> Result<Self, MonitorError> {
        let map = Self::parse_map(content)?;
        Ok(Self::from_map(map))
    }

    fn parse_map(content: &str) -> Result<BTreeMap<String, ModelPricingEntry>, MonitorError> {
        let parsed: PricingTomlFile = toml::from_str(content)?;
        let mut out = BTreeMap::new();
        for (k, v) in parsed.models {
            let norm = k.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                out.insert(norm, v);
            }
        }
        Ok(out)
    }

    fn from_map(map: BTreeMap<String, ModelPricingEntry>) -> Self {
        let mut patterns: Vec<(String, ModelPricingEntry)> = map.into_iter().collect();
        patterns.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        Self { patterns }
    }

    /// Resolves a model identifier (stripping provider prefixes/variant tags) to a pricing entry.
    pub fn lookup(&self, model: &str) -> Option<&ModelPricingEntry> {
        let norm = strip_model_id_affixes(model);
        if norm.is_empty() {
            return None;
        }
        if let Some((_, entry)) = self
            .patterns
            .iter()
            .find(|(pat, _)| pat.eq_ignore_ascii_case(norm))
        {
            return Some(entry);
        }
        self.patterns
            .iter()
            .find(|(pat, _)| matches_model_pattern_ascii_ci(norm, pat))
            .map(|(_, entry)| entry)
    }

    /// Computes USD cost for raw token counts under `model`. Returns `(usd, is_unpriced)`.
    fn calculate_usd(&self, model: Option<&str>, counts: &RawTokenCounts) -> (f64, bool) {
        if counts.total_tokens() == 0 {
            return (0.0, false);
        }
        let Some(model_name) = model.map(str::trim).filter(|m| !m.is_empty()) else {
            return (0.0, false);
        };
        let Some(entry) = self.lookup(model_name) else {
            return (0.0, true);
        };
        let usd = (counts.input_tokens as f64 * entry.input_per_1m_usd
            + counts.output_tokens as f64 * entry.output_per_1m_usd
            + counts.cache_create_tokens as f64 * entry.cache_create_per_1m_usd
            + counts.cache_read_tokens as f64 * entry.cache_read_per_1m_usd)
            / 1_000_000.0;
        (usd, false)
    }
}

fn strip_model_id_affixes(raw: &str) -> &str {
    let mut s = raw.trim();
    if let Some((_, tail)) = s.rsplit_once('/') {
        s = tail;
    }
    if let Some((head, _)) = s.split_once(':') {
        s = head;
    }
    if let Some((head, _)) = s.split_once('@') {
        s = head;
    }
    s
}

fn matches_model_pattern_ascii_ci(norm: &str, pat: &str) -> bool {
    if pat.is_empty() || norm.len() < pat.len() {
        return false;
    }
    if !pat.is_ascii() {
        let norm_lower = norm.to_ascii_lowercase();
        let bytes = norm_lower.as_bytes();
        return norm_lower.match_indices(pat).any(|(start, _)| {
            let end = start + pat.len();
            let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            left_ok && right_ok
        });
    }
    let norm_bytes = norm.as_bytes();
    let pat_bytes = pat.as_bytes();
    norm_bytes
        .windows(pat_bytes.len())
        .enumerate()
        .any(|(start, window)| {
            if !window.eq_ignore_ascii_case(pat_bytes) {
                return false;
            }
            let end = start + pat_bytes.len();
            let left_ok = start == 0 || !norm_bytes[start - 1].is_ascii_alphanumeric();
            let right_ok = end == norm_bytes.len() || !norm_bytes[end].is_ascii_alphanumeric();
            left_ok && right_ok
        })
}

fn contains_ascii_ignore_case(haystack: &str, needle: &[u8]) -> bool {
    let h = haystack.as_bytes();
    if needle.is_empty() || h.len() < needle.len() {
        return false;
    }
    h.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Aggregated token counts, prompt-cache hit ratio, and estimated USD spend.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UsageTokenTotals {
    /// Non-cached input tokens.
    pub input_tokens: u64,
    /// Generated output tokens (including reasoning/thinking output where reported).
    pub output_tokens: u64,
    /// Prompt-cache creation / write tokens.
    pub cache_create_tokens: u64,
    /// Prompt-cache read / hit tokens.
    pub cache_read_tokens: u64,
    /// Sum of input + output + cache_create + cache_read tokens.
    pub total_tokens: u64,
    /// `cache_read / (input + cache_create + cache_read) * 100.0` (0..=100).
    pub prompt_cache_hit_ratio_pct: f64,
    /// Estimated USD cost computed from `rules/agents/pricing.toml` (plus user overrides).
    pub estimated_usd: f64,
}

impl UsageTokenTotals {
    fn from_raw(raw: &RawTokenCounts, estimated_usd: f64) -> Self {
        let total_tokens = raw.total_tokens();
        let prompt_denom = raw
            .input_tokens
            .saturating_add(raw.cache_create_tokens)
            .saturating_add(raw.cache_read_tokens);
        let prompt_cache_hit_ratio_pct = if prompt_denom == 0 {
            0.0
        } else {
            (raw.cache_read_tokens as f64 / prompt_denom as f64) * 100.0
        };
        Self {
            input_tokens: raw.input_tokens,
            output_tokens: raw.output_tokens,
            cache_create_tokens: raw.cache_create_tokens,
            cache_read_tokens: raw.cache_read_tokens,
            total_tokens,
            prompt_cache_hit_ratio_pct,
            estimated_usd,
        }
    }
}

/// Dynamic 5-hour rolling quota and burn-rate window computed against `Utc::now()`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RollingQuotaWindow {
    /// Rolling window duration in hours (`5`).
    pub window_hours: u32,
    /// Total tokens consumed within the rolling 5-hour window.
    pub window_tokens: u64,
    /// Estimated USD spend within the rolling 5-hour window.
    pub window_usd: f64,
    /// Observed USD burn rate per hour over active window duration.
    pub burn_rate_usd_per_hour: f64,
    /// Observed token burn rate per minute over active window duration.
    pub burn_rate_tokens_per_min: f64,
    /// Estimated minutes until soft 5h spend limit is reached, if burning.
    pub estimated_minutes_to_limit: Option<u64>,
    /// Earliest active bucket + 5 hours, indicating when window capacity starts rolling off.
    pub window_reset_at: Option<DateTime<Utc>>,
}

/// Alert indicating excessive initial context / MCP schema bloat in an agent session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpContextBloatAlert {
    /// Harness identifier (`"claude"`, `"codex"`, etc.).
    pub harness_id: String,
    /// Session identifier or log file stem.
    pub session_id: String,
    /// Associated project/working directory if known.
    pub project_path: Option<String>,
    /// Turn-1 or single-turn cache creation tokens.
    pub cache_create_tokens: u64,
    /// Total prompt context tokens (`input + cache_create + cache_read`).
    pub context_tokens: u64,
    /// Human-readable explanation of the bloat trigger.
    pub reason: String,
    /// Timestamp of the offending turn.
    pub detected_at: DateTime<Utc>,
}

/// Token and USD summary grouped by coding agent harness.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessUsageSummary {
    /// Harness identifier (`"claude"`, `"codex"`, `"opencode"`, `"cline"`, `"cursor"`, `"gemini"`, `"copilot"`).
    pub harness_id: String,
    /// Aggregated token and USD metrics.
    pub totals: UsageTokenTotals,
    /// Number of discovered log/DB files for this harness.
    pub file_count: usize,
    /// Most recent observed event or file activity timestamp.
    pub last_activity_at: Option<DateTime<Utc>>,
}

/// Token and USD summary grouped by project working directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectUsageSummary {
    /// Project working directory path (or `"(unknown)"`).
    pub project_path: String,
    /// Primary harness identifier associated with this project bucket.
    pub harness_id: String,
    /// Aggregated token and USD metrics.
    pub totals: UsageTokenTotals,
}

/// Token and USD summary grouped by calendar day (`YYYY-MM-DD`, UTC).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DailyUsageSummary {
    /// Calendar date string (`YYYY-MM-DD`).
    pub day: String,
    /// Aggregated token and USD metrics.
    pub totals: UsageTokenTotals,
}

/// Complete `ccusage` telemetry report across all discovered AI coding agent logs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentUsageReport {
    /// UTC timestamp when this report was computed.
    pub generated_at: DateTime<Utc>,
    /// Grand totals across all harnesses and files.
    pub totals: UsageTokenTotals,
    /// Dynamic 5-hour rolling quota and burn-rate metrics.
    pub rolling_window: RollingQuotaWindow,
    /// Usage breakdown by coding agent harness, sorted by USD then tokens descending.
    pub by_harness: Vec<HarnessUsageSummary>,
    /// Usage breakdown by project `cwd`, sorted by USD then tokens descending.
    pub by_project: Vec<ProjectUsageSummary>,
    /// Usage breakdown by UTC calendar day, sorted newest day first.
    pub by_day: Vec<DailyUsageSummary>,
    /// Sessions flagged for excessive MCP/initial context bloat.
    pub mcp_bloat_alerts: Vec<McpContextBloatAlert>,
    /// Per-installed-MCP-server Turn-1 schema token overhead and estimated weekly USD spend.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_context_tax: Vec<McpServerContextTax>,
    /// Count of turns with non-zero tokens whose model lacked a pricing entry.
    pub unpriced_model_count: u64,
    /// Total number of log/DB files inspected.
    pub files_scanned: usize,
    /// Number of files satisfied via `O(1)` stat-only cache hit without reading file contents.
    pub files_cache_hit: usize,
    /// Compact single-line status summary for terminal prompts / HUDs.
    pub statusline_compact: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RawTokenCounts {
    input_tokens: u64,
    output_tokens: u64,
    cache_create_tokens: u64,
    cache_read_tokens: u64,
}

impl RawTokenCounts {
    fn add_assign(&mut self, other: &Self) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_create_tokens = self
            .cache_create_tokens
            .saturating_add(other.cache_create_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
    }

    fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_create_tokens)
            .saturating_add(self.cache_read_tokens)
    }

    fn prompt_context_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_create_tokens)
            .saturating_add(self.cache_read_tokens)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CachedBucketTotals {
    #[serde(flatten)]
    counts: RawTokenCounts,
    estimated_usd: f64,
}

impl CachedBucketTotals {
    fn add_turn(&mut self, counts: &RawTokenCounts, usd: f64) {
        self.counts.add_assign(counts);
        self.estimated_usd += usd;
    }

    fn merge_from(&mut self, other: &Self) {
        self.counts.add_assign(&other.counts);
        self.estimated_usd += other.estimated_usd;
    }
}

/// Compact per-file cached aggregation stored in `agent_usage_offsets.aggregated_json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CachedFileUsageAggregate {
    totals: RawTokenCounts,
    estimated_usd: f64,
    unpriced_model_count: u64,
    #[serde(default)]
    by_project: BTreeMap<String, CachedBucketTotals>,
    #[serde(default)]
    by_day: BTreeMap<String, CachedBucketTotals>,
    /// 15-minute buckets keyed by `bucket_start_epoch_secs` (pruned to last 24h).
    #[serde(default)]
    buckets_15m: BTreeMap<i64, CachedBucketTotals>,
    #[serde(default)]
    mcp_bloat_alerts: Vec<McpContextBloatAlert>,
    /// Legacy string-keyed session set; accepted on deserialization for cache compatibility,
    /// never persisted again.
    #[serde(default, skip_serializing)]
    seen_sessions: BTreeMap<String, bool>,
    /// Compact 64-bit session ID hashes (avoids storing/allocating up to 2,048 session Strings).
    #[serde(default)]
    seen_session_hashes: BTreeSet<u64>,
    #[serde(default)]
    last_model: Option<String>,
    #[serde(default)]
    last_cwd: Option<String>,
    #[serde(default)]
    last_activity_ms: Option<i64>,
    #[serde(default)]
    header_hash: Option<u64>,
    #[serde(default)]
    last_codex_totals: Option<RawTokenCounts>,
}

impl CachedFileUsageAggregate {
    fn record_turn(
        &mut self,
        harness_id: &str,
        default_session_id: &str,
        turn: &ParsedUsageTurn,
        pricing: &PricingCatalog,
    ) {
        let counts = &turn.counts;
        if counts.total_tokens() == 0 && turn.explicit_cost_usd.unwrap_or(0.0) <= 0.0 {
            return;
        }

        let model_opt = turn.model.as_deref().or(self.last_model.as_deref());
        let (usd, is_unpriced) = if let Some(explicit) = turn.explicit_cost_usd
            && explicit > 0.0
        {
            (explicit, false)
        } else {
            pricing.calculate_usd(model_opt, counts)
        };

        self.totals.add_assign(counts);
        self.estimated_usd += usd;
        if is_unpriced {
            self.unpriced_model_count = self.unpriced_model_count.saturating_add(1);
        }

        let project_key = turn
            .cwd
            .as_deref()
            .or(self.last_cwd.as_deref())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("(unknown)");
        self.by_project
            .entry(project_key.to_string())
            .or_default()
            .add_turn(counts, usd);

        if let Some(ts) = turn.timestamp {
            let day = ts.format("%Y-%m-%d").to_string();
            self.by_day.entry(day).or_default().add_turn(counts, usd);

            let bucket_secs = ts.timestamp().div_euclid(BUCKET_SECONDS) * BUCKET_SECONDS;
            self.buckets_15m
                .entry(bucket_secs)
                .or_default()
                .add_turn(counts, usd);

            let ts_ms = ts.timestamp_millis();
            self.last_activity_ms =
                Some(self.last_activity_ms.map_or(ts_ms, |prev| prev.max(ts_ms)));
        }

        let session_id = turn
            .session_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(default_session_id);
        let session_hash = fnv1a_64(session_id.as_bytes());
        let is_first_turn = !self.seen_session_hashes.contains(&session_hash)
            && !self.seen_sessions.contains_key(session_id);
        if is_first_turn {
            // Bound seen_session_hashes set to avoid unbounded growth on multi-session mega logs.
            if self.seen_session_hashes.len() >= 2048 {
                self.seen_session_hashes.pop_first();
            }
            self.seen_session_hashes.insert(session_hash);

            let context_tokens = counts.prompt_context_tokens();
            if (counts.cache_create_tokens >= MCP_BLOAT_TURN1_TOKEN_THRESHOLD
                || context_tokens >= MCP_BLOAT_TURN1_TOKEN_THRESHOLD)
                && self.mcp_bloat_alerts.len() < MAX_BLOAT_ALERTS_PER_FILE
            {
                self.mcp_bloat_alerts.push(McpContextBloatAlert {
                    harness_id: harness_id.to_string(),
                    session_id: session_id.to_string(),
                    project_path: turn
                        .cwd
                        .as_deref()
                        .or(self.last_cwd.as_deref())
                        .map(str::to_string),
                    cache_create_tokens: counts.cache_create_tokens,
                    context_tokens,
                    reason: format!(
                        "Turn-1 prompt context reached {} tokens ({} cache_create); check MCP tool schema count",
                        context_tokens, counts.cache_create_tokens
                    ),
                    detected_at: turn.timestamp.unwrap_or_else(Utc::now),
                });
            }
        }
    }

    fn prune_old_buckets(&mut self, reference_now: DateTime<Utc>) {
        let newest_event_secs = self.buckets_15m.keys().next_back().copied().unwrap_or(0);
        let anchor_secs = reference_now.timestamp().max(newest_event_secs);
        let cutoff_secs = anchor_secs.saturating_sub(BUCKET_RETENTION_SECS);
        self.buckets_15m.retain(|&ts, _| ts >= cutoff_secs);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceFormat {
    Jsonl,
    WholeJson,
    OpenCodeSqlite,
    CursorVscdb,
}

#[derive(Debug, Clone)]
struct DiscoveredUsageFile {
    harness_id: &'static str,
    path: PathBuf,
    format: SourceFormat,
}

#[derive(Debug, Clone, Default)]
struct ParsedUsageTurn {
    counts: RawTokenCounts,
    model: Option<String>,
    session_id: Option<String>,
    cwd: Option<String>,
    timestamp: Option<DateTime<Utc>>,
    explicit_cost_usd: Option<f64>,
}

/// Scans AI coding agent logs/databases under `paths`, using incremental byte-offset tailing
/// persisted via `storage` (`agent_usage_offsets`), and computes [`AgentUsageReport`].
///
/// - Unchanged files hit an `O(1)` stat-only fast path (`< 5ms`) while still recomputing
///   the 5-hour rolling quota window dynamically against `Utc::now()`.
/// - Appended `.jsonl` logs tail only new `\n`-terminated lines from `byte_offset` (`O(delta)`).
/// - Rotated or truncated files reset cleanly to offset `0`.
pub fn scan_agent_usage(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
    persist_offsets: bool,
) -> Result<AgentUsageReport, MonitorError> {
    scan_agent_usage_at(paths, storage, persist_offsets, Utc::now())
}

/// Deterministic timestamp variant of [`scan_agent_usage`] for testing dynamic 5h rolling windows.
pub fn scan_agent_usage_at(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
    persist_offsets: bool,
    now: DateTime<Utc>,
) -> Result<AgentUsageReport, MonitorError> {
    let pricing = PricingCatalog::load(paths)?;
    let discovered = discover_agent_usage_files(paths);

    let existing_offsets: HashMap<String, AgentUsageOffsetRecord> = match storage {
        Some(db) => db
            .list_agent_usage_offsets()?
            .into_iter()
            .map(|rec| (rec.file_path.clone(), rec))
            .collect(),
        None => HashMap::new(),
    };

    let mut report_totals = RawTokenCounts::default();
    let mut total_usd = 0.0_f64;
    let mut unpriced_model_count = 0_u64;
    let mut files_cache_hit = 0_usize;

    let mut harness_acc: HashMap<String, (RawTokenCounts, f64, usize, Option<i64>)> =
        HashMap::new();
    let mut project_acc: HashMap<(String, String), CachedBucketTotals> = HashMap::new();
    let mut day_acc: HashMap<String, CachedBucketTotals> = HashMap::new();
    let mut rolling_buckets: BTreeMap<i64, CachedBucketTotals> = BTreeMap::new();
    let mut mcp_bloat_alerts: Vec<McpContextBloatAlert> = Vec::new();
    let mut records_to_persist: Vec<AgentUsageOffsetRecord> = Vec::new();
    let seven_days_ago_date = (now - chrono::Duration::days(7))
        .format("%Y-%m-%d")
        .to_string();
    let seven_days_ago_ms = (now - chrono::Duration::days(7)).timestamp_millis();
    let mut harness_weekly: HashMap<String, HarnessWeeklyObservation> = HashMap::new();

    for file in &discovered {
        let Ok(meta) = std::fs::symlink_metadata(&file.path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }

        let file_key = file.path.to_string_lossy().into_owned();
        let raw_len = meta.len();
        let raw_mtime_ms = metadata_mtime_ms(&meta);
        let inode = metadata_inode(&meta);

        // For SQLite DBs, incorporate `-wal` metadata so uncommitted WAL writes invalidate cache hits.
        let (effective_size, effective_mtime_ms) = if matches!(
            file.format,
            SourceFormat::OpenCodeSqlite | SourceFormat::CursorVscdb
        ) {
            sqlite_effective_stat(&file.path, raw_len, raw_mtime_ms)
        } else {
            (raw_len, raw_mtime_ms)
        };

        let cached_rec = existing_offsets.get(&file_key);
        let is_unchanged_cache_hit = cached_rec.is_some_and(|rec| {
            let size_matches = if file.format == SourceFormat::Jsonl {
                effective_size == rec.byte_offset
            } else {
                effective_size == rec.file_size_bytes
            };
            size_matches && effective_mtime_ms == rec.mtime_ms && inode == rec.inode
        });

        let agg = if is_unchanged_cache_hit
            && let Some(rec) = cached_rec
            && let Ok(parsed_agg) =
                serde_json::from_str::<CachedFileUsageAggregate>(&rec.aggregated_json)
            && (inode != 0
                || file.format != SourceFormat::Jsonl
                || file_prefix_matches(&file.path, parsed_agg.header_hash))
        {
            files_cache_hit += 1;
            parsed_agg
        } else {
            let (updated_agg, new_offset) = match file.format {
                SourceFormat::Jsonl => process_jsonl_file(
                    &file.path,
                    file.harness_id,
                    raw_len,
                    inode,
                    cached_rec,
                    &pricing,
                    now,
                )?,
                SourceFormat::WholeJson => {
                    let agg = process_whole_json_file(&file.path, file.harness_id, &pricing, now)?;
                    (agg, raw_len)
                }
                SourceFormat::OpenCodeSqlite => {
                    let agg = process_opencode_sqlite(&file.path, &pricing, now)?;
                    (agg, effective_size)
                }
                SourceFormat::CursorVscdb => {
                    let agg = process_cursor_vscdb(&file.path, &pricing, now)?;
                    (agg, effective_size)
                }
            };

            if persist_offsets {
                let aggregated_json = serde_json::to_string(&updated_agg)?;
                records_to_persist.push(AgentUsageOffsetRecord {
                    file_path: file_key,
                    harness_id: file.harness_id.to_string(),
                    inode,
                    byte_offset: new_offset,
                    mtime_ms: effective_mtime_ms,
                    file_size_bytes: effective_size,
                    aggregated_json,
                    updated_at: now,
                });
            }

            updated_agg
        };

        report_totals.add_assign(&agg.totals);
        total_usd += agg.estimated_usd;
        unpriced_model_count = unpriced_model_count.saturating_add(agg.unpriced_model_count);

        let effective_last_ms = agg.last_activity_ms.or(Some(effective_mtime_ms));
        let h_entry = harness_acc
            .entry(file.harness_id.to_string())
            .or_insert_with(|| (RawTokenCounts::default(), 0.0, 0, None));
        h_entry.0.add_assign(&agg.totals);
        h_entry.1 += agg.estimated_usd;
        h_entry.2 += 1;
        if let Some(ts_ms) = effective_last_ms {
            h_entry.3 = Some(h_entry.3.map_or(ts_ms, |prev| prev.max(ts_ms)));
        }

        let mut file_weekly_usd = 0.0_f64;
        let mut file_has_weekly_day = false;
        for (day, bucket) in &agg.by_day {
            if day.as_str() >= seven_days_ago_date.as_str() {
                file_weekly_usd += bucket.estimated_usd;
                file_has_weekly_day = true;
            }
        }
        if file_has_weekly_day || effective_last_ms.is_some_and(|ms| ms >= seven_days_ago_ms) {
            let hw = harness_weekly
                .entry(file.harness_id.to_string())
                .or_default();
            let sess_cnt = agg
                .seen_session_hashes
                .len()
                .max(agg.seen_sessions.len())
                .max(1) as u64;
            hw.weekly_sessions = hw.weekly_sessions.saturating_add(sess_cnt);
            hw.weekly_usd += file_weekly_usd;
        }

        for (project_path, bucket) in &agg.by_project {
            project_acc
                .entry((project_path.clone(), file.harness_id.to_string()))
                .or_default()
                .merge_from(bucket);
        }

        for (day, bucket) in &agg.by_day {
            day_acc.entry(day.clone()).or_default().merge_from(bucket);
        }

        for (&bucket_ts, bucket) in &agg.buckets_15m {
            rolling_buckets
                .entry(bucket_ts)
                .or_default()
                .merge_from(bucket);
        }

        mcp_bloat_alerts.extend(agg.mcp_bloat_alerts);
    }

    if persist_offsets
        && !records_to_persist.is_empty()
        && let Some(db) = storage
        && !db.is_read_only()
    {
        db.upsert_agent_usage_offsets_batch(&records_to_persist)?;
    }

    let rolling_window = compute_rolling_window(&rolling_buckets, now);
    let totals = UsageTokenTotals::from_raw(&report_totals, total_usd);

    let mut by_harness: Vec<HarnessUsageSummary> = harness_acc
        .into_iter()
        .map(
            |(harness_id, (raw, usd, file_count, last_ms))| HarnessUsageSummary {
                harness_id,
                totals: UsageTokenTotals::from_raw(&raw, usd),
                file_count,
                last_activity_at: last_ms.and_then(DateTime::from_timestamp_millis),
            },
        )
        .collect();
    for h in &by_harness {
        if let Some(hw) = harness_weekly.get_mut(&h.harness_id) {
            hw.prompt_cache_hit_ratio_pct = h.totals.prompt_cache_hit_ratio_pct;
        }
    }
    by_harness.sort_by(|a, b| {
        b.totals
            .estimated_usd
            .total_cmp(&a.totals.estimated_usd)
            .then_with(|| b.totals.total_tokens.cmp(&a.totals.total_tokens))
            .then_with(|| a.harness_id.cmp(&b.harness_id))
    });

    let mut by_project: Vec<ProjectUsageSummary> = project_acc
        .into_iter()
        .map(|((project_path, harness_id), b)| ProjectUsageSummary {
            project_path,
            harness_id,
            totals: UsageTokenTotals::from_raw(&b.counts, b.estimated_usd),
        })
        .collect();
    by_project.sort_by(|a, b| {
        b.totals
            .estimated_usd
            .total_cmp(&a.totals.estimated_usd)
            .then_with(|| b.totals.total_tokens.cmp(&a.totals.total_tokens))
            .then_with(|| a.project_path.cmp(&b.project_path))
    });

    let mut by_day: Vec<DailyUsageSummary> = day_acc
        .into_iter()
        .map(|(day, b)| DailyUsageSummary {
            day,
            totals: UsageTokenTotals::from_raw(&b.counts, b.estimated_usd),
        })
        .collect();
    by_day.sort_by(|a, b| b.day.cmp(&a.day));

    mcp_bloat_alerts.sort_by(|a, b| {
        b.context_tokens
            .cmp(&a.context_tokens)
            .then_with(|| b.detected_at.cmp(&a.detected_at))
    });

    let statusline_compact = format_statusline_compact(&totals, &rolling_window);
    let mcp_context_tax = compute_mcp_server_context_tax(paths, storage, &harness_weekly);

    Ok(AgentUsageReport {
        generated_at: now,
        totals,
        rolling_window,
        by_harness,
        by_project,
        by_day,
        mcp_bloat_alerts,
        mcp_context_tax,
        unpriced_model_count,
        files_scanned: discovered.len(),
        files_cache_hit,
        statusline_compact,
    })
}

/// Formats a compact single-line telemetry string for prompts, tmux, or status bars.
pub fn format_statusline_compact(
    totals: &UsageTokenTotals,
    rolling: &RollingQuotaWindow,
) -> String {
    format!(
        "5h ${:.2} · {:.0}% cache · {}",
        rolling.window_usd,
        totals.prompt_cache_hit_ratio_pct,
        format_compact_tokens(rolling.window_tokens)
    )
}

fn format_compact_tokens(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        format!("{:.2}M tok", tokens as f64 / 1_000_000.0)
    } else if tokens >= 1_000 {
        format!("{:.1}k tok", tokens as f64 / 1_000.0)
    } else {
        format!("{tokens} tok")
    }
}

fn compute_rolling_window(
    buckets: &BTreeMap<i64, CachedBucketTotals>,
    now: DateTime<Utc>,
) -> RollingQuotaWindow {
    let now_secs = now.timestamp();
    let window_start_secs = now_secs.saturating_sub(i64::from(ROLLING_WINDOW_HOURS) * 3600);

    let mut window_raw = RawTokenCounts::default();
    let mut window_usd = 0.0_f64;
    let mut earliest_bucket_secs: Option<i64> = None;

    for (&bucket_start, bucket) in buckets {
        // Include any 15-minute bucket overlapping (window_start_secs, now_secs].
        if bucket_start + BUCKET_SECONDS > window_start_secs && bucket_start <= now_secs {
            window_raw.add_assign(&bucket.counts);
            window_usd += bucket.estimated_usd;
            if bucket.counts.total_tokens() > 0 || bucket.estimated_usd > 0.0 {
                earliest_bucket_secs =
                    Some(earliest_bucket_secs.map_or(bucket_start, |prev| prev.min(bucket_start)));
            }
        }
    }

    let window_tokens = window_raw.total_tokens();
    let (burn_rate_usd_per_hour, burn_rate_tokens_per_min, estimated_minutes_to_limit) =
        if window_tokens == 0 && window_usd <= 0.0 {
            (0.0, 0.0, None)
        } else {
            let active_secs = earliest_bucket_secs
                .map(|start| (now_secs - start).clamp(60, i64::from(ROLLING_WINDOW_HOURS) * 3600))
                .unwrap_or(i64::from(ROLLING_WINDOW_HOURS) * 3600);
            let active_mins = active_secs as f64 / 60.0;
            let active_hours = active_secs as f64 / 3600.0;
            let usd_per_hr = window_usd / active_hours;
            let tok_per_min = window_tokens as f64 / active_mins;
            let est_mins = if usd_per_hr > 0.001 {
                let remaining_usd = (DEFAULT_5H_SOFT_USD_CAP - window_usd).max(0.0);
                Some(((remaining_usd / usd_per_hr) * 60.0).round() as u64)
            } else {
                None
            };
            (usd_per_hr, tok_per_min, est_mins)
        };

    let window_reset_at = earliest_bucket_secs
        .and_then(|s| DateTime::from_timestamp(s + i64::from(ROLLING_WINDOW_HOURS) * 3600, 0));

    RollingQuotaWindow {
        window_hours: ROLLING_WINDOW_HOURS,
        window_tokens,
        window_usd,
        burn_rate_usd_per_hour,
        burn_rate_tokens_per_min,
        estimated_minutes_to_limit,
        window_reset_at,
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn read_prefix_hash_from_file(file: &mut File) -> Result<Option<u64>, MonitorError> {
    file.seek(SeekFrom::Start(0))?;
    let mut prefix = [0u8; 256];
    let n = file.read(&mut prefix)?;
    if n == 0 {
        Ok(None)
    } else {
        Ok(Some(fnv1a_64(&prefix[..n])))
    }
}

fn file_prefix_matches(path: &Path, expected: Option<u64>) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    match read_prefix_hash_from_file(&mut f) {
        Ok(actual) => match expected {
            Some(prev) => actual == Some(prev),
            None => actual.is_none(),
        },
        Err(_) => false,
    }
}

fn process_jsonl_file(
    path: &Path,
    harness_id: &str,
    file_len: u64,
    inode: u64,
    cached_rec: Option<&AgentUsageOffsetRecord>,
    pricing: &PricingCatalog,
    now: DateTime<Utc>,
) -> Result<(CachedFileUsageAggregate, u64), MonitorError> {
    let mut file = File::open(path)?;
    let cur_header_hash = read_prefix_hash_from_file(&mut file)?;

    let (mut agg, start_offset) = match cached_rec {
        Some(rec) if rec.inode == inode && file_len >= rec.byte_offset => {
            let parsed = serde_json::from_str::<CachedFileUsageAggregate>(&rec.aggregated_json)
                .unwrap_or_default();
            let header_ok = parsed
                .header_hash
                .is_none_or(|prev| cur_header_hash == Some(prev));
            if header_ok {
                (parsed, rec.byte_offset)
            } else {
                (CachedFileUsageAggregate::default(), 0)
            }
        }
        _ => (CachedFileUsageAggregate::default(), 0),
    };
    agg.header_hash = cur_header_hash;

    if start_offset > 0 {
        file.seek(SeekFrom::Start(start_offset))?;
    } else {
        file.seek(SeekFrom::Start(0))?;
    }

    let default_session_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("session")
        .to_string();

    let mut reader = BufReader::with_capacity(READER_BUFFER_BYTES, file);
    let mut line_buf = Vec::with_capacity(4096);
    let mut current_offset = start_offset;

    loop {
        line_buf.clear();
        let bytes_read = reader.read_until(b'\n', &mut line_buf)?;
        if bytes_read == 0 {
            break;
        }
        // Only consume complete '\n'-terminated lines so partial trailing writes remain at previous boundary.
        if line_buf.last() != Some(&b'\n') {
            break;
        }
        current_offset = current_offset.saturating_add(bytes_read as u64);

        let trimmed = trim_ascii_line(&line_buf);
        if trimmed.is_empty() {
            continue;
        }
        // Fast prefilter before JSON deserialization for non-usage lines on large logs.
        if !contains_usage_hint(trimmed) {
            continue;
        }

        if let Some(turn) = parse_jsonl_line(harness_id, trimmed, &mut agg) {
            agg.record_turn(harness_id, &default_session_id, &turn, pricing);
        }
    }

    agg.prune_old_buckets(now);
    Ok((agg, current_offset))
}

fn trim_ascii_line(mut bytes: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b'\n' || last == b'\r' || last == b' ' || last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b' ' || first == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn contains_usage_hint(line: &[u8]) -> bool {
    static USAGE_HINT_MATCHER: LazyLock<AhoCorasick> = LazyLock::new(|| {
        AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .build([
                b"usage".as_slice(),
                b"token".as_slice(),
                b"turn_context".as_slice(),
                b"session_meta".as_slice(),
                b"model".as_slice(),
            ])
            .unwrap_or_else(|err| unreachable!("static AhoCorasick usage patterns valid: {err}"))
    });
    USAGE_HINT_MATCHER.is_match(line)
}

#[derive(Debug, Default, Deserialize)]
struct FastJsonlLine<'a> {
    #[serde(default, borrow, rename = "type")]
    kind: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    model: Option<Cow<'a, str>>,
    #[serde(default, borrow, rename = "sessionId")]
    session_id: Option<Cow<'a, str>>,
    #[serde(default, borrow, rename = "session_id")]
    session_id_snake: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    cwd: Option<Cow<'a, str>>,
    #[serde(default)]
    timestamp: Option<serde_json::Value>,
    #[serde(default)]
    cost: Option<f64>,
    #[serde(default)]
    cost_usd: Option<f64>,
    #[serde(default)]
    usage: Option<FastUsageBlock>,
    #[serde(default)]
    message: Option<FastMessageBlock<'a>>,
    #[serde(default)]
    payload: Option<FastPayloadBlock<'a>>,
    #[serde(default)]
    response: Option<FastResponseBlock<'a>>,
    #[serde(default, rename = "usageMetadata")]
    usage_metadata: Option<FastGeminiUsageBlock>,
}

#[derive(Debug, Default, Deserialize)]
struct FastMessageBlock<'a> {
    #[serde(default, borrow)]
    model: Option<Cow<'a, str>>,
    #[serde(default)]
    usage: Option<FastUsageBlock>,
}

#[derive(Debug, Default, Deserialize)]
struct FastResponseBlock<'a> {
    #[serde(default, borrow)]
    model: Option<Cow<'a, str>>,
    #[serde(default)]
    usage: Option<FastUsageBlock>,
}

#[derive(Debug, Default, Deserialize)]
struct FastPayloadBlock<'a> {
    #[serde(default, borrow)]
    model: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    cwd: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    id: Option<Cow<'a, str>>,
    #[serde(default)]
    info: Option<FastCodexInfoBlock>,
    #[serde(default)]
    usage: Option<FastUsageBlock>,
}

#[derive(Debug, Default, Deserialize)]
struct FastCodexInfoBlock {
    #[serde(default)]
    last_token_usage: Option<FastUsageBlock>,
    #[serde(default)]
    total_token_usage: Option<FastUsageBlock>,
}

#[derive(Debug, Default, Deserialize)]
struct FastUsageBlock {
    #[serde(default)]
    input_tokens: Option<u64>,
    #[serde(default)]
    output_tokens: Option<u64>,
    #[serde(default)]
    cache_creation_input_tokens: Option<u64>,
    #[serde(default)]
    cache_read_input_tokens: Option<u64>,
    #[serde(default)]
    cached_input_tokens: Option<u64>,
    #[serde(default)]
    reasoning_output_tokens: Option<u64>,
    #[serde(default)]
    prompt_tokens: Option<u64>,
    #[serde(default)]
    completion_tokens: Option<u64>,
    #[serde(default)]
    input: Option<u64>,
    #[serde(default)]
    output: Option<u64>,
    #[serde(default)]
    cache_read: Option<u64>,
    #[serde(default)]
    cache_write: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct FastGeminiUsageBlock {
    #[serde(default, rename = "promptTokenCount")]
    prompt_token_count: Option<u64>,
    #[serde(default, rename = "candidatesTokenCount")]
    candidates_token_count: Option<u64>,
    #[serde(default, rename = "cachedContentTokenCount")]
    cached_content_token_count: Option<u64>,
    #[serde(default, rename = "thoughtsTokenCount")]
    thoughts_token_count: Option<u64>,
}

fn counts_from_fast_usage(u: &FastUsageBlock) -> RawTokenCounts {
    let raw_input = u.input_tokens.or(u.prompt_tokens).or(u.input).unwrap_or(0);
    let output_tokens = u
        .output_tokens
        .or(u.completion_tokens)
        .or(u.output)
        .unwrap_or(0)
        .saturating_add(u.reasoning_output_tokens.unwrap_or(0));
    let cache_create_tokens = u.cache_creation_input_tokens.or(u.cache_write).unwrap_or(0);
    let cache_read_tokens = u
        .cache_read_input_tokens
        .or(u.cached_input_tokens)
        .or(u.cache_read)
        .unwrap_or(0);
    // OpenAI / Codex reports `cached_input_tokens` as an inclusive subset of `input_tokens`;
    // Anthropic's `input_tokens` excludes `cache_read_input_tokens`.
    let is_openai_cached = u.cached_input_tokens.is_some()
        && u.cache_read_input_tokens.is_none()
        && u.cache_read.is_none();
    let input_tokens = if is_openai_cached {
        raw_input.saturating_sub(cache_read_tokens)
    } else {
        raw_input
    };
    RawTokenCounts {
        input_tokens,
        output_tokens,
        cache_create_tokens,
        cache_read_tokens,
    }
}

fn delta_cumulative_counts(prev: &RawTokenCounts, cur: &RawTokenCounts) -> RawTokenCounts {
    if cur.input_tokens < prev.input_tokens
        || cur.output_tokens < prev.output_tokens
        || cur.cache_create_tokens < prev.cache_create_tokens
        || cur.cache_read_tokens < prev.cache_read_tokens
    {
        // Cumulative counter reset (e.g. restarted session inside the same log).
        return *cur;
    }
    RawTokenCounts {
        input_tokens: cur.input_tokens - prev.input_tokens,
        output_tokens: cur.output_tokens - prev.output_tokens,
        cache_create_tokens: cur.cache_create_tokens - prev.cache_create_tokens,
        cache_read_tokens: cur.cache_read_tokens - prev.cache_read_tokens,
    }
}

fn parse_jsonl_line(
    _harness_id: &str,
    line_bytes: &[u8],
    agg: &mut CachedFileUsageAggregate,
) -> Option<ParsedUsageTurn> {
    let parsed: FastJsonlLine<'_> = serde_json::from_slice(line_bytes).ok()?;

    if let Some(ref model) = parsed.model {
        agg.last_model = Some(model.as_ref().to_string());
    }
    if let Some(ref msg) = parsed.message
        && let Some(ref model) = msg.model
    {
        agg.last_model = Some(model.as_ref().to_string());
    }
    if let Some(ref payload) = parsed.payload {
        if let Some(ref model) = payload.model {
            agg.last_model = Some(model.as_ref().to_string());
        }
        if let Some(ref cwd) = payload.cwd {
            agg.last_cwd = Some(cwd.as_ref().to_string());
        }
    }
    if let Some(ref cwd) = parsed.cwd {
        agg.last_cwd = Some(cwd.as_ref().to_string());
    }

    let codex_info = parsed.payload.as_ref().and_then(|p| p.info.as_ref());
    let direct_usage = parsed
        .message
        .as_ref()
        .and_then(|m| m.usage.as_ref())
        .or(parsed.usage.as_ref())
        .or_else(|| parsed.response.as_ref().and_then(|r| r.usage.as_ref()))
        .or_else(|| codex_info.and_then(|i| i.last_token_usage.as_ref()))
        .or_else(|| parsed.payload.as_ref().and_then(|p| p.usage.as_ref()));

    let counts = if let Some(u) = direct_usage {
        if let Some(tot) = codex_info.and_then(|i| i.total_token_usage.as_ref()) {
            agg.last_codex_totals = Some(counts_from_fast_usage(tot));
        }
        counts_from_fast_usage(u)
    } else if let Some(tot) = codex_info.and_then(|i| i.total_token_usage.as_ref()) {
        let cur_tot = counts_from_fast_usage(tot);
        let delta = match agg.last_codex_totals.as_ref() {
            Some(prev) => delta_cumulative_counts(prev, &cur_tot),
            None => cur_tot,
        };
        agg.last_codex_totals = Some(cur_tot);
        delta
    } else {
        let gm = parsed.usage_metadata.as_ref()?;
        let cached = gm.cached_content_token_count.unwrap_or(0);
        let prompt = gm.prompt_token_count.unwrap_or(0).saturating_sub(cached);
        let output = gm
            .candidates_token_count
            .unwrap_or(0)
            .saturating_add(gm.thoughts_token_count.unwrap_or(0));
        RawTokenCounts {
            input_tokens: prompt,
            output_tokens: output,
            cache_create_tokens: 0,
            cache_read_tokens: cached,
        }
    };

    if counts.total_tokens() == 0 && parsed.cost.or(parsed.cost_usd).unwrap_or(0.0) <= 0.0 {
        return None;
    }

    let model = parsed
        .message
        .as_ref()
        .and_then(|m| m.model.as_deref())
        .or(parsed.model.as_deref())
        .or_else(|| parsed.response.as_ref().and_then(|r| r.model.as_deref()))
        .or_else(|| parsed.payload.as_ref().and_then(|p| p.model.as_deref()))
        .map(str::to_string);

    let session_id = parsed
        .session_id
        .as_deref()
        .or(parsed.session_id_snake.as_deref())
        .or_else(|| parsed.payload.as_ref().and_then(|p| p.id.as_deref()))
        .or(parsed.kind.as_deref())
        .map(str::to_string);

    let cwd = parsed
        .cwd
        .as_deref()
        .or_else(|| parsed.payload.as_ref().and_then(|p| p.cwd.as_deref()))
        .map(str::to_string);

    let timestamp = parsed.timestamp.as_ref().and_then(parse_timestamp_value);

    Some(ParsedUsageTurn {
        counts,
        model,
        session_id,
        cwd,
        timestamp,
        explicit_cost_usd: parsed.cost.or(parsed.cost_usd),
    })
}

fn process_whole_json_file(
    path: &Path,
    harness_id: &str,
    pricing: &PricingCatalog,
    now: DateTime<Utc>,
) -> Result<CachedFileUsageAggregate, MonitorError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_WHOLE_JSON_BYTES {
        return Ok(CachedFileUsageAggregate::default());
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() || opened_meta.len() > MAX_WHOLE_JSON_BYTES {
        return Ok(CachedFileUsageAggregate::default());
    }
    let mut bytes = Vec::new();
    file.take(MAX_WHOLE_JSON_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > MAX_WHOLE_JSON_BYTES {
        return Ok(CachedFileUsageAggregate::default());
    }
    let val: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return Ok(CachedFileUsageAggregate::default()),
    };

    let mut agg = CachedFileUsageAggregate::default();
    let default_session_id = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .or_else(|| path.file_stem().and_then(|s| s.to_str()))
        .unwrap_or("session")
        .to_string();

    let mut turns = Vec::new();
    collect_turns_from_json_value(&val, &mut turns, 0);
    for turn in &turns {
        agg.record_turn(harness_id, &default_session_id, turn, pricing);
    }
    agg.prune_old_buckets(now);
    Ok(agg)
}

fn collect_turns_from_json_value(
    val: &serde_json::Value,
    out: &mut Vec<ParsedUsageTurn>,
    depth: usize,
) {
    if depth > 12 {
        return;
    }
    match val {
        serde_json::Value::Array(items) => {
            for item in items {
                collect_turns_from_json_value(item, out, depth + 1);
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(turn) = extract_turn_from_object(map) {
                out.push(turn);
            }
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "messages" | "history" | "turns" | "chats" | "entries"
                ) {
                    collect_turns_from_json_value(v, out, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn extract_turn_from_object(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Option<ParsedUsageTurn> {
    let model = map
        .get("model")
        .or_else(|| map.get("modelID"))
        .or_else(|| map.get("modelId"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let session_id = map
        .get("sessionId")
        .or_else(|| map.get("sessionID"))
        .or_else(|| map.get("session_id"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let cwd = map
        .get("cwd")
        .or_else(|| map.get("directory"))
        .or_else(|| map.get("workspace"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let timestamp = map
        .get("timestamp")
        .or_else(|| map.get("createdAt"))
        .or_else(|| map.get("ts"))
        .or_else(|| map.get("time").and_then(|t| t.get("created")))
        .and_then(parse_timestamp_value);

    let explicit_cost_usd = map
        .get("cost")
        .or_else(|| map.get("costUsd"))
        .or_else(|| map.get("cost_usd"))
        .and_then(|v| v.as_f64());

    let counts = if let Some(tokens) = map.get("tokens").and_then(|v| v.as_object()) {
        extract_counts_from_map(tokens)
    } else if let Some(usage) = map.get("usage").and_then(|v| v.as_object()) {
        extract_counts_from_map(usage)
    } else if let Some(um) = map.get("usageMetadata").and_then(|v| v.as_object()) {
        extract_counts_from_map(um)
    } else if let Some(tc) = map.get("tokenCount").and_then(|v| v.as_object()) {
        extract_counts_from_map(tc)
    } else if map.contains_key("tokensIn")
        || map.contains_key("tokensOut")
        || map.contains_key("input_tokens")
    {
        extract_counts_from_map(map)
    } else {
        return None;
    };

    if counts.total_tokens() == 0 && explicit_cost_usd.unwrap_or(0.0) <= 0.0 {
        return None;
    }

    Some(ParsedUsageTurn {
        counts,
        model,
        session_id,
        cwd,
        timestamp,
        explicit_cost_usd,
    })
}

fn extract_counts_from_map(map: &serde_json::Map<String, serde_json::Value>) -> RawTokenCounts {
    let input_tokens = get_u64(map, &["input_tokens", "input", "tokensIn", "prompt_tokens"])
        .unwrap_or_else(|| {
            let prompt = get_u64(map, &["promptTokenCount"]).unwrap_or(0);
            let cached = get_u64(map, &["cachedContentTokenCount"]).unwrap_or(0);
            prompt.saturating_sub(cached)
        });
    let output_tokens = get_u64(
        map,
        &[
            "output_tokens",
            "output",
            "tokensOut",
            "completion_tokens",
            "candidatesTokenCount",
        ],
    )
    .unwrap_or(0)
    .saturating_add(get_u64(map, &["thoughtsTokenCount", "reasoning_output_tokens"]).unwrap_or(0));

    let nested_cache = map.get("cache").and_then(|v| v.as_object());
    let cache_create_tokens = get_u64(
        map,
        &["cache_creation_input_tokens", "cacheWrites", "cache_write"],
    )
    .or_else(|| nested_cache.and_then(|c| get_u64(c, &["write", "create"])))
    .unwrap_or(0);
    let cache_read_tokens = get_u64(
        map,
        &[
            "cache_read_input_tokens",
            "cached_input_tokens",
            "cacheReads",
            "cache_read",
            "cachedContentTokenCount",
        ],
    )
    .or_else(|| nested_cache.and_then(|c| get_u64(c, &["read"])))
    .unwrap_or(0);

    let is_openai_cached = map.contains_key("cached_input_tokens")
        && !map.contains_key("cache_read_input_tokens")
        && !map.contains_key("cache_read")
        && !map.contains_key("cacheReads")
        && !map.contains_key("cachedContentTokenCount")
        && nested_cache.is_none();
    let adjusted_input = if is_openai_cached {
        input_tokens.saturating_sub(cache_read_tokens)
    } else {
        input_tokens
    };

    RawTokenCounts {
        input_tokens: adjusted_input,
        output_tokens,
        cache_create_tokens,
        cache_read_tokens,
    }
}

fn get_u64(map: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<u64> {
    for k in keys {
        if let Some(val) = map.get(*k)
            && let Some(n) = val.as_u64()
        {
            return Some(n);
        }
    }
    None
}

fn process_opencode_sqlite(
    db_path: &Path,
    pricing: &PricingCatalog,
    now: DateTime<Utc>,
) -> Result<CachedFileUsageAggregate, MonitorError> {
    let conn = match open_sqlite_readonly_no_mutex(db_path) {
        Ok(c) => c,
        Err(_) => return Ok(CachedFileUsageAggregate::default()),
    };

    let mut agg = CachedFileUsageAggregate::default();

    // Map session_id -> directory if `session` table exists.
    let mut session_dirs: HashMap<String, String> = HashMap::new();
    if table_exists(&conn, "session")
        && let Ok(mut stmt) = conn.prepare("SELECT id, directory FROM session")
        && let Ok(rows) = stmt.query_map([], |row| {
            let id: String = row.get(0)?;
            let dir: Option<String> = row.get(1)?;
            Ok((id, dir))
        })
    {
        for row in rows.flatten() {
            if let Some(dir) = row.1 {
                session_dirs.insert(row.0, dir);
            }
        }
    }

    if table_exists(&conn, "message") {
        // Support both `(session_id, time_created, data)` and `(id, data)` layouts cleanly.
        let sql = if column_exists(&conn, "message", "session_id") {
            "SELECT session_id, time_created, data FROM message"
        } else {
            "SELECT '', 0, data FROM message"
        };
        if let Ok(mut stmt) = conn.prepare(sql)
            && let Ok(rows) = stmt.query_map([], |row| {
                let session_id: String = row.get(0)?;
                let time_created: Option<i64> = row.get(1).ok();
                let data: String = row.get(2)?;
                Ok((session_id, time_created, data))
            })
        {
            for row in rows.flatten() {
                let (session_id, time_created, data) = row;
                let Ok(val) = serde_json::from_str::<serde_json::Value>(&data) else {
                    continue;
                };
                let Some(obj) = val.as_object() else {
                    continue;
                };
                if let Some(mut turn) = extract_turn_from_object(obj) {
                    if turn.session_id.is_none() && !session_id.is_empty() {
                        turn.session_id = Some(session_id.clone());
                    }
                    if turn.cwd.is_none() {
                        turn.cwd = session_dirs.get(&session_id).cloned();
                    }
                    if turn.timestamp.is_none()
                        && let Some(ms) = time_created.filter(|&v| v > 0)
                    {
                        turn.timestamp = parse_epoch_number(ms);
                    }
                    agg.record_turn("opencode", "opencode-db", &turn, pricing);
                }
            }
        }
    }

    agg.prune_old_buckets(now);
    Ok(agg)
}

fn process_cursor_vscdb(
    db_path: &Path,
    pricing: &PricingCatalog,
    now: DateTime<Utc>,
) -> Result<CachedFileUsageAggregate, MonitorError> {
    let conn = match open_sqlite_readonly_no_mutex(db_path) {
        Ok(c) => c,
        Err(_) => return Ok(CachedFileUsageAggregate::default()),
    };

    let mut agg = CachedFileUsageAggregate::default();
    for table in ["cursorDiskKV", "ItemTable"] {
        if !table_exists(&conn, table) {
            continue;
        }
        let sql = format!(
            "SELECT key, value FROM {table}
             WHERE key LIKE 'bubbleId:%'
                OR key LIKE 'composerData:%'
                OR key LIKE 'aiService.%'"
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            continue;
        };
        let Ok(rows) = stmt.query_map([], |row| {
            let decode_col = |idx: usize| -> rusqlite::Result<String> {
                match row.get_ref(idx)? {
                    rusqlite::types::ValueRef::Text(b) | rusqlite::types::ValueRef::Blob(b) => {
                        Ok(String::from_utf8_lossy(b).into_owned())
                    }
                    _ => Ok(String::new()),
                }
            };
            Ok((decode_col(0)?, decode_col(1)?))
        }) else {
            continue;
        };
        for row in rows.flatten() {
            let (key, value) = row;
            if !contains_ascii_ignore_case(&value, b"token")
                && !contains_ascii_ignore_case(&value, b"usage")
            {
                continue;
            }
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&value) else {
                continue;
            };
            let mut turns = Vec::new();
            collect_turns_from_json_value(&val, &mut turns, 0);
            for turn in &turns {
                agg.record_turn("cursor", &key, turn, pricing);
            }
        }
    }

    agg.prune_old_buckets(now);
    Ok(agg)
}

fn open_sqlite_readonly_no_mutex(path: &Path) -> Result<Connection, rusqlite::Error> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_millis(250))?;
    conn.pragma_update(None, "query_only", "ON")?;
    Ok(conn)
}

fn table_exists(conn: &Connection, table: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
        [table],
        |_| Ok(()),
    )
    .is_ok()
}

fn column_exists(conn: &Connection, table: &str, col: &str) -> bool {
    let sql = format!("PRAGMA table_info({table})");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1)) else {
        return false;
    };
    rows.flatten().any(|name| name == col)
}

fn parse_timestamp_value(val: &serde_json::Value) -> Option<DateTime<Utc>> {
    match val {
        serde_json::Value::String(s) => {
            if let Ok(dt) = DateTime::parse_from_rfc3339(s.trim()) {
                return Some(dt.with_timezone(&Utc));
            }
            if let Ok(num) = s.trim().parse::<i64>() {
                return parse_epoch_number(num);
            }
            None
        }
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                return parse_epoch_number(i);
            }
            n.as_f64().and_then(|f| parse_epoch_number(f as i64))
        }
        _ => None,
    }
}

fn parse_epoch_number(raw: i64) -> Option<DateTime<Utc>> {
    if raw <= 0 {
        return None;
    }
    if raw >= 100_000_000_000 {
        DateTime::from_timestamp_millis(raw)
    } else {
        DateTime::from_timestamp(raw, 0)
    }
}

fn metadata_mtime_ms(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(unix)]
fn metadata_inode(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn metadata_inode(_meta: &std::fs::Metadata) -> u64 {
    0
}

fn sqlite_effective_stat(db_path: &Path, db_len: u64, db_mtime_ms: i64) -> (u64, i64) {
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    if let Ok(wal_meta) = std::fs::symlink_metadata(&wal_path)
        && !wal_meta.file_type().is_symlink()
        && wal_meta.is_file()
    {
        let wal_mtime = metadata_mtime_ms(&wal_meta);
        return (
            db_len.saturating_add(wal_meta.len()),
            db_mtime_ms.max(wal_mtime),
        );
    }
    (db_len, db_mtime_ms)
}

fn discover_agent_usage_files(paths: &StandardPaths) -> Vec<DiscoveredUsageFile> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    let xdg_config = paths
        .config_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| paths.home.join(".config"));
    let xdg_data = paths
        .data_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| paths.home.join(".local").join("share"));

    // 1. Claude Code (~/.claude/projects/**/*.jsonl)
    for root in [
        paths.home.join(".claude").join("projects"),
        xdg_config.join("claude").join("projects"),
        paths.home.join(".config").join("claude").join("projects"),
    ] {
        collect_matching_files(
            &root,
            "claude",
            SourceFormat::Jsonl,
            |p| p.extension().is_some_and(|e| e == "jsonl"),
            &mut seen,
            &mut out,
        );
    }

    // 2. Codex CLI (~/.codex/sessions/**/*.jsonl)
    for root in [
        paths.home.join(".codex").join("sessions"),
        paths.home.join(".codex").join("archived_sessions"),
    ] {
        collect_matching_files(
            &root,
            "codex",
            SourceFormat::Jsonl,
            |p| p.extension().is_some_and(|e| e == "jsonl"),
            &mut seen,
            &mut out,
        );
    }

    // 3. OpenCode (storage JSON + opencode.db)
    for data_base in [
        paths.home.join(".local").join("share").join("opencode"),
        xdg_data.join("opencode"),
    ] {
        collect_matching_files(
            &data_base.join("storage"),
            "opencode",
            SourceFormat::WholeJson,
            |p| p.extension().is_some_and(|e| e == "json"),
            &mut seen,
            &mut out,
        );
        push_if_regular(
            data_base.join("opencode.db"),
            "opencode",
            SourceFormat::OpenCodeSqlite,
            &mut seen,
            &mut out,
        );
    }

    // 4. Cline (VS Code / Cursor / Windsurf globalStorage tasks/**/api_conversation_history.json)
    let mut editor_global_storage_roots = Vec::new();
    for config_base in [
        paths.home.join(".config"),
        xdg_config.clone(),
        paths.home.join("Library").join("Application Support"),
        paths.home.join("AppData").join("Roaming"),
    ] {
        for editor in ["Code", "Code - Insiders", "VSCodium", "Cursor", "Windsurf"] {
            editor_global_storage_roots.push(
                config_base
                    .join(editor)
                    .join("User")
                    .join("globalStorage")
                    .join("saoudrizwan.claude-dev")
                    .join("tasks"),
            );
        }
    }
    for root in editor_global_storage_roots {
        collect_matching_files(
            &root,
            "cline",
            SourceFormat::WholeJson,
            |p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "api_conversation_history.json")
            },
            &mut seen,
            &mut out,
        );
    }

    // 5. Cursor (state.vscdb + ~/.cursor/**/*.jsonl)
    for cursor_db in [
        paths
            .home
            .join(".config")
            .join("Cursor")
            .join("User")
            .join("globalStorage")
            .join("state.vscdb"),
        xdg_config
            .join("Cursor")
            .join("User")
            .join("globalStorage")
            .join("state.vscdb"),
        paths
            .home
            .join("Library")
            .join("Application Support")
            .join("Cursor")
            .join("User")
            .join("globalStorage")
            .join("state.vscdb"),
        paths
            .home
            .join("AppData")
            .join("Roaming")
            .join("Cursor")
            .join("User")
            .join("globalStorage")
            .join("state.vscdb"),
    ] {
        push_if_regular(
            cursor_db,
            "cursor",
            SourceFormat::CursorVscdb,
            &mut seen,
            &mut out,
        );
    }
    collect_matching_files(
        &paths.home.join(".cursor"),
        "cursor",
        SourceFormat::Jsonl,
        |p| p.extension().is_some_and(|e| e == "jsonl"),
        &mut seen,
        &mut out,
    );

    // 6. Gemini CLI (~/.gemini/tmp/**/chats/*.json + telemetry JSONL)
    collect_matching_files(
        &paths.home.join(".gemini").join("tmp"),
        "gemini",
        SourceFormat::WholeJson,
        |p| {
            p.extension().is_some_and(|e| e == "json")
                && p.parent()
                    .and_then(|d| d.file_name())
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "chats")
        },
        &mut seen,
        &mut out,
    );
    collect_matching_files(
        &paths.home.join(".gemini"),
        "gemini",
        SourceFormat::Jsonl,
        |p| p.extension().is_some_and(|e| e == "jsonl"),
        &mut seen,
        &mut out,
    );

    // 7. Copilot CLI (~/.copilot/session-state/**/*.jsonl + ~/.config/github-copilot/**/*.jsonl)
    for root in [
        paths.home.join(".copilot").join("session-state"),
        paths.home.join(".copilot").join("logs"),
        paths.home.join(".config").join("github-copilot"),
        xdg_config.join("github-copilot"),
    ] {
        collect_matching_files(
            &root,
            "copilot",
            SourceFormat::Jsonl,
            |p| p.extension().is_some_and(|e| e == "jsonl"),
            &mut seen,
            &mut out,
        );
    }

    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn push_if_regular(
    path: PathBuf,
    harness_id: &'static str,
    format: SourceFormat,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredUsageFile>,
) {
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && !meta.file_type().is_symlink()
        && meta.is_file()
        && seen.insert(path.clone())
    {
        out.push(DiscoveredUsageFile {
            harness_id,
            path,
            format,
        });
    }
}

fn collect_matching_files<F>(
    root: &Path,
    harness_id: &'static str,
    format: SourceFormat,
    predicate: F,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredUsageFile>,
) where
    F: Fn(&Path) -> bool,
{
    let Ok(root_meta) = std::fs::symlink_metadata(root) else {
        return;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return;
    }

    let mut stack = vec![(root.to_path_buf(), 0_usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_DISCOVERY_DEPTH {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push((path, depth + 1));
            } else if meta.is_file() && predicate(&path) && seen.insert(path.clone()) {
                out.push(DiscoveredUsageFile {
                    harness_id,
                    path,
                    format,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn mon04_openai_cached_tokens_not_double_counted_and_codex_cumulative_uses_deltas() {
        let now = Utc
            .with_ymd_and_hms(2026, 12, 6, 15, 0, 0)
            .single()
            .unwrap_or_else(Utc::now);
        let ts = now.to_rfc3339();
        let tmp = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir failed: {e}"),
        };
        let log_path = tmp.path().join("codex.jsonl");
        let lines = format!(
            concat!(
                "{{\"type\":\"turn_context\",\"payload\":{{\"model\":\"o3\",\"cwd\":\"/repo\"}}}}\n",
                "{{\"type\":\"event_msg\",\"timestamp\":\"{ts}\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"total_token_usage\":{{\"input_tokens\":1000,\"cached_input_tokens\":800,\"output_tokens\":200}}}}}}}}\n",
                "{{\"type\":\"event_msg\",\"timestamp\":\"{ts}\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"total_token_usage\":{{\"input_tokens\":1500,\"cached_input_tokens\":1000,\"output_tokens\":300}}}}}}}}\n",
                "{{\"type\":\"event_msg\",\"timestamp\":\"{ts}\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"total_token_usage\":{{\"input_tokens\":1500,\"cached_input_tokens\":1000,\"output_tokens\":300}}}}}}}}\n"
            ),
            ts = ts
        );
        assert!(std::fs::write(&log_path, lines).is_ok());

        let pricing = PricingCatalog::default();
        let meta = match std::fs::metadata(&log_path) {
            Ok(m) => m,
            Err(e) => panic!("metadata failed: {e}"),
        };
        let (agg, _) = match process_jsonl_file(
            &log_path,
            "codex",
            meta.len(),
            metadata_inode(&meta),
            None,
            &pricing,
            now,
        ) {
            Ok(res) => res,
            Err(e) => panic!("process_jsonl_file failed: {e}"),
        };

        // Turn 1 cumulative: 200 uncached input + 800 cached + 200 output = 1200.
        // Turn 2 delta: (500 uncached - 200) + (1000 - 800) cached + (300 - 200) output = 600.
        // Turn 3 duplicate cumulative: delta = 0 -> skipped. Total = 1800 (NOT 1200+1800+1800+double cached!).
        assert_eq!(agg.totals.input_tokens, 500);
        assert_eq!(agg.totals.cache_read_tokens, 1000);
        assert_eq!(agg.totals.output_tokens, 300);
        assert_eq!(agg.totals.total_tokens(), 1800);
    }

    #[test]
    fn mon04_pricing_word_boundary_prevents_o3_false_match_and_rotation_prefix_hash() {
        let catalog = PricingCatalog::default();
        assert!(catalog.lookup("o3").is_some());
        assert!(catalog.lookup("o3-2025-04-16").is_some());
        assert!(
            catalog.lookup("pro3").is_none(),
            "2-char 'o3' must NOT match inside 'pro3'"
        );
        assert!(
            catalog.lookup("custom-pro3-turbo").is_none(),
            "2-char 'o3' must NOT match inside 'custom-pro3-turbo'"
        );

        let tmp = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir failed: {e}"),
        };
        let log_path = tmp.path().join("rot.jsonl");
        let now = Utc::now();
        let ts = now.to_rfc3339();
        let pricing = PricingCatalog::default();

        let body1 = format!(
            "{{\"type\":\"assistant\",\"sessionId\":\"first\",\"timestamp\":\"{ts}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":10,\"output_tokens\":5}}}}}}\n"
        );
        assert!(std::fs::write(&log_path, &body1).is_ok());
        let (agg1, off1) = match process_jsonl_file(
            &log_path,
            "claude",
            body1.len() as u64,
            0,
            None,
            &pricing,
            now,
        ) {
            Ok(v) => v,
            Err(e) => panic!("scan 1 failed: {e}"),
        };
        assert_eq!(agg1.totals.total_tokens(), 15);
        let rec = AgentUsageOffsetRecord {
            file_path: log_path.to_string_lossy().into_owned(),
            harness_id: "claude".into(),
            inode: 0,
            byte_offset: off1,
            mtime_ms: 0,
            file_size_bytes: body1.len() as u64,
            aggregated_json: serde_json::to_string(&agg1).unwrap_or_default(),
            updated_at: now,
        };

        // Simulate Windows rotation (inode stays 0, new file is LARGER than previous offset).
        let line_new = format!(
            "{{\"type\":\"assistant\",\"sessionId\":\"rotated\",\"timestamp\":\"{ts}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":20,\"output_tokens\":10}}}}}}\n"
        );
        let body2 = format!("{line_new}{line_new}");
        assert!(body2.len() as u64 > off1);
        assert!(std::fs::write(&log_path, &body2).is_ok());
        assert!(!file_prefix_matches(&log_path, agg1.header_hash));

        let (agg2, _) = match process_jsonl_file(
            &log_path,
            "claude",
            body2.len() as u64,
            0,
            Some(&rec),
            &pricing,
            now,
        ) {
            Ok(v) => v,
            Err(e) => panic!("scan 2 failed: {e}"),
        };
        assert_eq!(agg2.totals.total_tokens(), 60);
    }

    #[test]
    fn mon04_cursor_vscdb_reads_blob_and_camelcase_token_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let db_path = tmp.path().join("state.vscdb");
        let conn = Connection::open(&db_path)?;
        conn.execute_batch("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB);")?;
        let ts = Utc::now().to_rfc3339();
        let json = format!(
            "{{\"model\":\"claude-sonnet-4-5\",\"timestamp\":\"{ts}\",\"tokenUsage\":{{\"inputTokens\":120,\"outputTokens\":30}}}}"
        );
        // Also test BLOB + camelCase keys supported by `extract_counts_from_map` (`tokensIn`/`tokensOut`/`totalTokens`).
        let json_blob = format!(
            "{{\"model\":\"claude-sonnet-4-5\",\"timestamp\":\"{ts}\",\"totalTokens\":150,\"tokensIn\":120,\"tokensOut\":30}}"
        );
        conn.execute(
            "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
            rusqlite::params!["bubbleId:b1", json_blob.as_bytes()],
        )?;
        let _ = json;

        let agg = process_cursor_vscdb(&db_path, &PricingCatalog::default(), Utc::now())?;
        assert_eq!(agg.totals.input_tokens, 120);
        assert_eq!(agg.totals.output_tokens, 30);
        assert_eq!(agg.totals.total_tokens(), 150);
        Ok(())
    }

    #[test]
    fn mon6_pricing_zero_alloc_and_legacy_seen_sessions_compat() {
        let catalog = PricingCatalog::default();
        assert!(
            catalog
                .lookup("anthropic/CLAUDE-SONNET-4-5:20250929@vertex")
                .is_some()
        );
        assert!(catalog.lookup("  OpenAI/O3-2025-04-16  ").is_some());
        assert!(catalog.lookup("pro3").is_none());

        // Legacy JSON containing `seen_sessions` still deserializes, and re-serializing drops it.
        let legacy_json = r#"{
            "totals":{"input_tokens":10,"output_tokens":5,"cache_create_tokens":0,"cache_read_tokens":0},
            "estimated_usd":0.01,
            "unpriced_model_count":0,
            "seen_sessions":{"sess-legacy":true}
        }"#;
        let mut agg: CachedFileUsageAggregate =
            serde_json::from_str(legacy_json).expect("legacy cached json deserializes");
        assert!(agg.seen_sessions.contains_key("sess-legacy"));

        let turn = ParsedUsageTurn {
            counts: RawTokenCounts {
                input_tokens: 100_000,
                output_tokens: 10,
                cache_create_tokens: 100_000,
                cache_read_tokens: 0,
            },
            model: Some("claude-sonnet-4-5".into()),
            session_id: Some("sess-legacy".into()),
            cwd: None,
            timestamp: None,
            explicit_cost_usd: None,
        };
        agg.record_turn("claude", "default", &turn, &catalog);
        // Should recognize legacy seen_sessions entry and not emit duplicate turn-1 bloat alert.
        assert!(agg.mcp_bloat_alerts.is_empty());

        let reserialized = serde_json::to_string(&agg).expect("reserialize");
        assert!(!reserialized.contains("\"seen_sessions\""));
    }

    #[test]
    fn mr4_contains_usage_hint_matches_all_keywords_and_rejects_noise() {
        assert!(contains_usage_hint(br#"{"usage":{"input_tokens":1}}"#));
        assert!(contains_usage_hint(br#"{"total_tokens":42}"#));
        assert!(contains_usage_hint(br#"{"type":"turn_context"}"#));
        assert!(contains_usage_hint(br#"{"type":"session_meta"}"#));
        assert!(contains_usage_hint(br#"{"model":"claude"}"#));
        assert!(!contains_usage_hint(
            br#"{"type":"tool_result","text":"hello world"}"#
        ));
        assert!(!contains_usage_hint(b""));
    }
}
