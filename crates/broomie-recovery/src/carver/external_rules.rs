//! External TOML-driven file carving signature rules (`rules/data/carving_rules.toml` +
//! optional `~/.config/broomie/data/carving_rules.toml` user override).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, OnceLock};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use memchr::memmem;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;

use crate::carver::{CARVE_OVERLAP_BYTES, CombinedPrefilter};
use crate::io_engine::ReadAt;
use crate::model::{ExternalCarvingRule, RecoveryError, ValidationLevel};

/// Embedded baseline external carving rules (`< 2 MiB`).
pub const EMBEDDED_CARVING_RULES_TOML: &str =
    include_str!("../../../../rules/data/carving_rules.toml");

/// Maximum allowed `header_offset` in external TOML rules (strictly `< CARVE_OVERLAP_BYTES`).
pub const MAX_EXTERNAL_HEADER_OFFSET: usize = 32_768;

const MAX_EXTERNAL_TOML_BYTES: u64 = 2 * 1024 * 1024;
const MAX_EXTERNAL_PROBE_BYTES: u64 = 16 * 1024 * 1024;

/// Top-level TOML document structure for `carving_rules.toml`.
#[derive(Debug, Clone, Deserialize)]
pub struct CarvingRuleToml {
    /// Declared carving signature rules.
    #[serde(default)]
    pub rules: Vec<ExternalCarvingRule>,
}

/// Validated, hex-decoded external carving rule ready for Aho-Corasick prefiltering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledExternalRule {
    /// Original TOML rule metadata.
    pub rule: ExternalCarvingRule,
    /// Decoded header magic bytes (`>= 2` non-all-zero bytes).
    pub header_bytes: Vec<u8>,
    /// Optional decoded footer signature bytes.
    pub footer_bytes: Option<Vec<u8>>,
}

struct ExternalPrefilterGroup {
    ac: AhoCorasick,
    rule_indices: Vec<usize>,
}

/// Compiled `AhoCorasick` matcher over a set of active [`CompiledExternalRule`] entries.
pub struct ExternalCarvingMatcher {
    rules: Vec<CompiledExternalRule>,
    groups: Vec<ExternalPrefilterGroup>,
    combined: OnceLock<CombinedPrefilter>,
}

impl ExternalCarvingMatcher {
    /// Compiles an `AhoCorasick` prefilter matcher for `rules` (skipping disabled rules).
    pub fn compile(rules: Vec<CompiledExternalRule>) -> Result<Self, RecoveryError> {
        let active: Vec<CompiledExternalRule> =
            rules.into_iter().filter(|r| r.rule.enabled).collect();
        let mut groups = Vec::new();

        for (chunk_idx, chunk) in active.chunks(16).enumerate() {
            let base = chunk_idx * 16;
            let patterns: Vec<&[u8]> = chunk.iter().map(|r| r.header_bytes.as_slice()).collect();
            let rule_indices: Vec<usize> = (base..base + chunk.len()).collect();
            let ac = AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostFirst)
                .prefilter(true)
                .build(&patterns)
                .map_err(|e| {
                    RecoveryError::InvalidFormat(format!(
                        "failed to build Aho-Corasick matcher for external carving rules: {e}"
                    ))
                })?;
            groups.push(ExternalPrefilterGroup { ac, rule_indices });
        }

        let combined = OnceLock::from(CombinedPrefilter::compile(&active));

        Ok(Self {
            rules: active,
            groups,
            combined,
        })
    }

    pub(crate) fn combined_prefilter(&self) -> &CombinedPrefilter {
        self.combined
            .get_or_init(|| CombinedPrefilter::compile(&self.rules))
    }

    /// Returns the active compiled external rules.
    #[must_use]
    pub fn rules(&self) -> &[CompiledExternalRule] {
        &self.rules
    }

    /// Finds `(match_pos_in_window, rule_index)` hits inside `&window[scan_pos..]`.
    #[must_use]
    pub fn find_matches_in_window(&self, window: &[u8], scan_pos: usize) -> Vec<(usize, usize)> {
        if self.groups.is_empty() || scan_pos >= window.len() {
            return Vec::new();
        }
        let slice = &window[scan_pos..];
        let mut hits = Vec::new();
        for grp in &self.groups {
            for mat in grp.ac.find_iter(slice) {
                let rule_idx = grp.rule_indices[mat.pattern().as_usize()];
                hits.push((scan_pos + mat.start(), rule_idx));
            }
        }
        if hits.len() > 1 {
            hits.sort_unstable_by_key(|&(pos, idx)| (pos, idx));
        }
        hits
    }
}

/// Decodes a hex string into bytes, rejecting odd lengths and non-hex characters.
fn decode_hex_bytes(raw: &str, field_name: &str, rule_id: &str) -> Result<Vec<u8>, RecoveryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err(RecoveryError::InvalidFormat(format!(
            "carving rule '{rule_id}' has invalid {field_name} hex length"
        )));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0], rule_id, field_name)?;
        let lo = hex_nibble(pair[1], rule_id, field_name)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8, rule_id: &str, field_name: &str) -> Result<u8, RecoveryError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(RecoveryError::InvalidFormat(format!(
            "carving rule '{rule_id}' has invalid hex byte '{}' in {field_name}",
            b as char
        ))),
    }
}

/// Validates and compiles a single [`ExternalCarvingRule`] enforcing all parse-time bounds.
pub fn validate_and_compile_rule(
    rule: ExternalCarvingRule,
) -> Result<CompiledExternalRule, RecoveryError> {
    if rule.id.trim().is_empty() || rule.name.trim().is_empty() || rule.extension.trim().is_empty()
    {
        return Err(RecoveryError::InvalidFormat(
            "external carving rule id, name, and extension must be non-empty".to_string(),
        ));
    }
    if rule.header_offset > MAX_EXTERNAL_HEADER_OFFSET || rule.header_offset >= CARVE_OVERLAP_BYTES
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "carving rule '{}' header_offset {} exceeds bound ({MAX_EXTERNAL_HEADER_OFFSET})",
            rule.id, rule.header_offset
        )));
    }
    if rule.min_size > rule.max_size || rule.max_size == 0 {
        return Err(RecoveryError::InvalidFormat(format!(
            "carving rule '{}' has invalid size bounds (min_size={}, max_size={})",
            rule.id, rule.min_size, rule.max_size
        )));
    }

    let header_bytes = decode_hex_bytes(&rule.header_hex, "header_hex", &rule.id)?;
    if header_bytes.len() < 2 {
        return Err(RecoveryError::InvalidFormat(format!(
            "carving rule '{}' header_hex must decode to at least 2 bytes",
            rule.id
        )));
    }
    if header_bytes.iter().all(|&b| b == 0) {
        return Err(RecoveryError::InvalidFormat(format!(
            "carving rule '{}' header_hex must not be all-zero bytes",
            rule.id
        )));
    }

    let footer_bytes = match rule.footer_hex {
        Some(ref fhex) if !fhex.trim().is_empty() => {
            let decoded = decode_hex_bytes(fhex, "footer_hex", &rule.id)?;
            if decoded.len() < 2 {
                return Err(RecoveryError::InvalidFormat(format!(
                    "carving rule '{}' footer_hex must decode to at least 2 bytes",
                    rule.id
                )));
            }
            Some(decoded)
        }
        _ => None,
    };

    Ok(CompiledExternalRule {
        rule,
        header_bytes,
        footer_bytes,
    })
}

/// Parses and validates a `carving_rules.toml` string, enforcing parse-time signature and
/// boundary invariants on every declared rule.
pub fn parse_external_carving_rules(
    toml_str: &str,
) -> Result<Vec<CompiledExternalRule>, RecoveryError> {
    let parsed: CarvingRuleToml = toml::from_str(toml_str).map_err(|e| {
        RecoveryError::InvalidFormat(format!("invalid carving_rules.toml syntax: {e}"))
    })?;
    let mut compiled = Vec::with_capacity(parsed.rules.len());
    for rule in parsed.rules {
        compiled.push(validate_and_compile_rule(rule)?);
    }
    Ok(compiled)
}

fn default_user_carving_rules_path() -> Option<PathBuf> {
    directories::BaseDirs::new()
        .map(|b| b.home_dir().join(".config/broomie/data/carving_rules.toml"))
}

/// Loads embedded `rules/data/carving_rules.toml` merged with optional user overrides from
/// `user_path` (or `~/.config/broomie/data/carving_rules.toml` when `user_path` is `None`).
///
/// User rules with a matching `id` replace the embedded rule; new `id`s are appended. Disabled
/// rules (`enabled = false`) are validated at parse time and omitted from the active returned list.
pub fn load_external_carving_rules(
    user_path: Option<&Path>,
) -> Result<Vec<CompiledExternalRule>, RecoveryError> {
    let embedded = parse_external_carving_rules(EMBEDDED_CARVING_RULES_TOML)?;
    let mut merged: Vec<CompiledExternalRule> = Vec::with_capacity(embedded.len());
    let mut index_by_id: HashMap<String, usize> = HashMap::with_capacity(embedded.len());

    for item in embedded {
        let idx = merged.len();
        index_by_id.insert(item.rule.id.clone(), idx);
        merged.push(item);
    }

    let override_path = user_path
        .map(Path::to_path_buf)
        .or_else(default_user_carving_rules_path);
    if let Some(path) = override_path
        && path.exists()
    {
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(RecoveryError::UnsafeTargetPath {
                path,
                reason: "carving_rules.toml override must be a regular non-symlink file"
                    .to_string(),
            });
        }
        if meta.len() > MAX_EXTERNAL_TOML_BYTES {
            return Err(RecoveryError::InvalidFormat(format!(
                "user carving_rules.toml exceeds {MAX_EXTERNAL_TOML_BYTES} byte cap"
            )));
        }
        let raw = fs::read_to_string(&path)?;
        for user_rule in parse_external_carving_rules(&raw)? {
            if let Some(&existing_idx) = index_by_id.get(&user_rule.rule.id) {
                merged[existing_idx] = user_rule;
            } else {
                let idx = merged.len();
                index_by_id.insert(user_rule.rule.id.clone(), idx);
                merged.push(user_rule);
            }
        }
    }

    Ok(merged.into_iter().filter(|r| r.rule.enabled).collect())
}

static DEFAULT_EXTERNAL_MATCHER: LazyLock<ExternalCarvingMatcher> = LazyLock::new(|| {
    let rules = load_external_carving_rules(None).unwrap_or_default();
    ExternalCarvingMatcher::compile(rules).unwrap_or_else(|_| ExternalCarvingMatcher {
        rules: Vec::new(),
        groups: Vec::new(),
        combined: OnceLock::new(),
    })
});

/// Returns a lazily compiled process-wide [`ExternalCarvingMatcher`] loaded from the embedded
/// `carving_rules.toml` plus optional `~/.config/broomie/data/carving_rules.toml` override.
pub(crate) fn default_external_matcher() -> &'static ExternalCarvingMatcher {
    &DEFAULT_EXTERNAL_MATCHER
}

/// Returns the number of active external TOML carving rules loaded from `carving_rules.toml`
/// (and optional user override).
#[must_use]
pub fn loaded_external_carving_rule_count() -> usize {
    default_external_matcher().rules().len()
}

/// Validates and bounds a candidate matching `compiled` starting at `cand_start`, returning
/// `(byte_length, validation_level)` if valid.
pub(crate) fn validate_external_candidate(
    reader: &dyn ReadAt,
    compiled: &CompiledExternalRule,
    cand_start: u64,
    area_end: u64,
    max_file_size: u64,
    cancel: &CancellationToken,
) -> Option<(u64, ValidationLevel)> {
    let avail = area_end
        .saturating_sub(cand_start)
        .min(max_file_size)
        .min(compiled.rule.max_size);
    if avail < compiled.rule.min_size || cancel.is_cancelled() {
        return None;
    }

    let hdr_end =
        (compiled.rule.header_offset as u64).saturating_add(compiled.header_bytes.len() as u64);
    if hdr_end > avail {
        return None;
    }

    // Verify full header bytes at `cand_start + header_offset` (handles boundary cases cleanly).
    let mut hdr_check = vec![0u8; compiled.header_bytes.len()];
    let got_hdr = reader
        .read_exact_or_eof(
            cand_start.saturating_add(compiled.rule.header_offset as u64),
            &mut hdr_check,
        )
        .ok()?;
    if got_hdr != compiled.header_bytes.len() || hdr_check != compiled.header_bytes {
        return None;
    }

    if let Some(ref footer) = compiled.footer_bytes {
        let search_start = hdr_end.max(compiled.rule.min_size.saturating_sub(footer.len() as u64));
        let limit = avail.min(MAX_EXTERNAL_PROBE_BYTES);
        if search_start >= limit {
            return None;
        }
        const CHUNK_BYTES: usize = 256 * 1024;
        let overlap = footer.len().saturating_sub(1);
        let mut buf = vec![0u8; CHUNK_BYTES];
        let mut pos = search_start;
        let finder = memmem::Finder::new(footer);

        while pos < limit {
            if cancel.is_cancelled() {
                return None;
            }
            let step =
                usize::try_from((limit - pos).min(CHUNK_BYTES as u64)).unwrap_or(CHUNK_BYTES);
            let got = reader
                .read_exact_or_eof(cand_start.saturating_add(pos), &mut buf[..step])
                .ok()?;
            if got < footer.len() {
                break;
            }
            if let Some(hit) = finder.find(&buf[..got]) {
                let end = pos
                    .saturating_add(hit as u64)
                    .saturating_add(footer.len() as u64);
                if end >= compiled.rule.min_size && end <= avail {
                    return Some((end, ValidationLevel::Validated));
                }
            }
            let win_end = pos.saturating_add(got as u64);
            if win_end >= limit || got < step {
                break;
            }
            let adv = (got.saturating_sub(overlap)).max(1) as u64;
            pos = pos.saturating_add(adv);
        }
        None
    } else {
        let limit = avail.min(MAX_EXTERNAL_PROBE_BYTES);
        let mut pos = hdr_end;
        let mut buf = [0u8; 4096];
        let mut zero_run = 0usize;
        let mut last_nonzero = hdr_end;
        while pos < limit {
            if cancel.is_cancelled() {
                return None;
            }
            let step = usize::try_from((limit - pos).min(buf.len() as u64)).unwrap_or(buf.len());
            let got = reader
                .read_exact_or_eof(cand_start.saturating_add(pos), &mut buf[..step])
                .unwrap_or(0);
            if got == 0 {
                break;
            }
            for (idx, &b) in buf[..got].iter().enumerate() {
                if b == 0 {
                    zero_run += 1;
                    if zero_run >= 64 {
                        let len = last_nonzero.max(hdr_end).min(avail);
                        return (len >= compiled.rule.min_size)
                            .then_some((len, ValidationLevel::Heuristic));
                    }
                } else {
                    zero_run = 0;
                    last_nonzero = pos.saturating_add(idx as u64).saturating_add(1);
                }
            }
            pos = pos.saturating_add(got as u64);
        }
        let len = last_nonzero.max(hdr_end).min(avail);
        (len >= compiled.rule.min_size).then_some((len, ValidationLevel::Heuristic))
    }
}
