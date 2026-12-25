//! Live query parser and tree filter evaluator for Space Lens (`space_query`).
//!
//! Supports zero-rescan filtering of an active [`DiskTreeNode`] using predicates such as:
//! - Age comparisons: `age>6m`, `age<7d`, `age>=2w`, `age<=1y`, `age:30d`
//! - Size comparisons: `size>100mb`, `size<10kb`, `size>=1.5gib`, `size:0b`
//! - File extensions: `ext:mp4`, `ext:mp4,mkv`
//! - Entry kind: `type:dir`, `type:file`
//! - Provenance flags: `is:sparse`, `is:cloud`, `is:reflink`, `is:clone`
//! - Glob patterns: `*.iso`, `*.log`, `build-*`, `C:\Logs\*.log`
//! - Plain substring search, quoted terms (`"my file"`), negation (`!term` / `-term`), and `AND`.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::disk_tree::{DiskTreeNode, NodeProvenanceFlags};
use crate::error::AnalyzerError;
use crate::space_lens::DiskSizeBasis;

/// Comparison operator for `age` and `size` predicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueryCompareOp {
    Gt,
    Ge,
    Lt,
    Le,
    Eq,
}

impl QueryCompareOp {
    #[must_use]
    pub const fn matches_u64(self, lhs: u64, rhs: u64) -> bool {
        match self {
            Self::Gt => lhs > rhs,
            Self::Ge => lhs >= rhs,
            Self::Lt => lhs < rhs,
            Self::Le => lhs <= rhs,
            Self::Eq => lhs == rhs,
        }
    }

    #[must_use]
    pub const fn matches_i64(self, lhs: i64, rhs: i64) -> bool {
        match self {
            Self::Gt => lhs > rhs,
            Self::Ge => lhs >= rhs,
            Self::Lt => lhs < rhs,
            Self::Le => lhs <= rhs,
            Self::Eq => lhs == rhs,
        }
    }
}

/// Entry type filter for `type:dir|file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueryEntryType {
    Dir,
    File,
}

/// Provenance flag filter for `is:sparse`, `is:cloud`, `is:reflink`, `is:clone`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueryProvenanceKind {
    /// Sparse file (`NodeProvenanceFlags::SPARSE_FILE`).
    Sparse,
    /// Cloud-only placeholder (`NodeProvenanceFlags::CLOUD_PLACEHOLDER`).
    Cloud,
    /// CoW reflink-reclaimable worktree dependency directory (`NodeProvenanceFlags::REFLINK_RECLAIMABLE`).
    Reflink,
    /// APFS copy-on-write clone (`NodeProvenanceFlags::APFS_CLONE`).
    Clone,
}

impl QueryProvenanceKind {
    /// Returns the matching [`NodeProvenanceFlags`] bit.
    #[must_use]
    pub const fn to_flag(self) -> NodeProvenanceFlags {
        match self {
            Self::Sparse => NodeProvenanceFlags::SPARSE_FILE,
            Self::Cloud => NodeProvenanceFlags::CLOUD_PLACEHOLDER,
            Self::Reflink => NodeProvenanceFlags::REFLINK_RECLAIMABLE,
            Self::Clone => NodeProvenanceFlags::APFS_CLONE,
        }
    }
}

/// Single parsed predicate inside a [`SpaceQuery`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpaceQueryPredicate {
    /// File or directory age in seconds since `modified_at`.
    AgeSeconds { op: QueryCompareOp, seconds: i64 },
    /// File or directory size in bytes.
    SizeBytes { op: QueryCompareOp, bytes: u64 },
    /// One or more lowercase file extensions without leading dot (OR-matched within the token).
    Extensions(Vec<String>),
    /// Explicit entry kind (`dir` or `file`).
    EntryType(QueryEntryType),
    /// Provenance flag filter (`is:sparse`, `is:cloud`, `is:reflink`, `is:clone`).
    Provenance(QueryProvenanceKind),
    /// Glob pattern matched against basename (or normalized full path when pattern contains `/` or `\`).
    Glob(String),
    /// Case-insensitive substring matched against basename or normalized path.
    Substring(String),
}

/// A single (possibly negated) term in a [`SpaceQuery`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceQueryTerm {
    /// `true` when prefixed with `!` or `-`.
    pub negated: bool,
    /// Predicate evaluated for this term.
    pub predicate: SpaceQueryPredicate,
}

/// Parsed Space Lens live query (`AND`-combined [`SpaceQueryTerm`] sequence).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceQuery {
    /// Ordered list of `AND`-combined terms.
    pub terms: Vec<SpaceQueryTerm>,
}

/// Summary statistics for a filtered [`DiskTreeNode`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceQueryStats {
    /// Number of matching leaf files in the filtered tree.
    pub matching_files: u64,
    /// Number of directories retained in the filtered tree.
    pub matching_dirs: u64,
    /// Total bytes under the active sizing basis.
    pub matching_bytes: u64,
}

fn tokenize_query(raw: &str) -> Result<Vec<String>, AnalyzerError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if ch == '\\' && q == '"' {
                    if let Some(&next) = chars.peek() {
                        if next == '"' || next == '\\' {
                            current.push(next);
                            chars.next();
                        } else {
                            current.push(ch);
                        }
                    } else {
                        current.push(ch);
                    }
                } else {
                    current.push(ch);
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else if ch.is_whitespace() {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                } else {
                    current.push(ch);
                }
            }
        }
    }

    if quote.is_some() {
        return Err(AnalyzerError::ParseError(
            "unclosed quote in Space Lens query".to_string(),
        ));
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

fn split_compare_op(rest: &str) -> Option<(QueryCompareOp, &str)> {
    let trimmed = rest.trim();
    if let Some(val) = trimmed.strip_prefix(">=") {
        Some((QueryCompareOp::Ge, val.trim()))
    } else if let Some(val) = trimmed.strip_prefix("<=") {
        Some((QueryCompareOp::Le, val.trim()))
    } else if let Some(val) = trimmed.strip_prefix('>') {
        Some((QueryCompareOp::Gt, val.trim()))
    } else if let Some(val) = trimmed.strip_prefix('<') {
        Some((QueryCompareOp::Lt, val.trim()))
    } else if let Some(val) = trimmed.strip_prefix('=') {
        Some((QueryCompareOp::Eq, val.trim()))
    } else if let Some(val) = trimmed.strip_prefix(':') {
        let inner = val.trim();
        if let Some(sub) = split_compare_op_without_colon(inner) {
            Some(sub)
        } else {
            Some((QueryCompareOp::Eq, inner))
        }
    } else {
        None
    }
}

fn split_compare_op_without_colon(rest: &str) -> Option<(QueryCompareOp, &str)> {
    if let Some(val) = rest.strip_prefix(">=") {
        Some((QueryCompareOp::Ge, val.trim()))
    } else if let Some(val) = rest.strip_prefix("<=") {
        Some((QueryCompareOp::Le, val.trim()))
    } else if let Some(val) = rest.strip_prefix('>') {
        Some((QueryCompareOp::Gt, val.trim()))
    } else if let Some(val) = rest.strip_prefix('<') {
        Some((QueryCompareOp::Lt, val.trim()))
    } else if let Some(val) = rest.strip_prefix('=') {
        Some((QueryCompareOp::Eq, val.trim()))
    } else {
        None
    }
}

fn parse_duration_seconds(raw: &str) -> Result<i64, AnalyzerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AnalyzerError::ParseError(
            "empty age duration in Space Lens query".to_string(),
        ));
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let (num_str, unit_str) = trimmed.split_at(split_idx);
    if num_str.is_empty() {
        return Err(AnalyzerError::ParseError(format!(
            "invalid age duration '{raw}'"
        )));
    }
    let value: f64 = num_str
        .parse()
        .map_err(|_| AnalyzerError::ParseError(format!("invalid age number '{raw}'")))?;
    if !value.is_finite() || value < 0.0 {
        return Err(AnalyzerError::ParseError(format!(
            "invalid age value '{raw}'"
        )));
    }
    let unit = unit_str.trim().to_ascii_lowercase();
    let mult_secs: f64 = match unit.as_str() {
        "s" | "sec" | "secs" | "second" | "seconds" => 1.0,
        "min" | "mins" | "minute" | "minutes" => 60.0,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3600.0,
        "" | "d" | "day" | "days" => 86_400.0,
        "w" | "wk" | "wks" | "week" | "weeks" => 7.0 * 86_400.0,
        "m" | "mo" | "mos" | "mon" | "month" | "months" => 30.0 * 86_400.0,
        "y" | "yr" | "yrs" | "year" | "years" => 365.0 * 86_400.0,
        _ => {
            return Err(AnalyzerError::ParseError(format!(
                "unsupported age unit '{unit_str}' in '{raw}' (use d, w, m, y, h)"
            )));
        }
    };
    let secs = (value * mult_secs).round();
    if secs > i64::MAX as f64 {
        return Err(AnalyzerError::ParseError(format!(
            "age duration '{raw}' is out of range"
        )));
    }
    Ok(secs as i64)
}

fn parse_size_bytes(raw: &str) -> Result<u64, AnalyzerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AnalyzerError::ParseError(
            "empty size value in Space Lens query".to_string(),
        ));
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let (num_str, unit_str) = trimmed.split_at(split_idx);
    if num_str.is_empty() {
        return Err(AnalyzerError::ParseError(format!(
            "invalid size literal '{raw}'"
        )));
    }
    let value: f64 = num_str
        .parse()
        .map_err(|_| AnalyzerError::ParseError(format!("invalid size number '{raw}'")))?;
    if !value.is_finite() || value < 0.0 {
        return Err(AnalyzerError::ParseError(format!(
            "invalid size value '{raw}'"
        )));
    }
    let unit = unit_str.trim().to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "k" | "kib" => 1024.0,
        "kb" => 1000.0,
        "m" | "mib" => 1024.0 * 1024.0,
        "mb" => 1000.0 * 1000.0,
        "g" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "gb" => 1000.0 * 1000.0 * 1000.0,
        "t" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "tb" => 1000.0 * 1000.0 * 1000.0 * 1000.0,
        _ => {
            return Err(AnalyzerError::ParseError(format!(
                "unsupported size unit '{unit_str}' in '{raw}' (use B, KB/KiB, MB/MiB, GB/GiB, TB/TiB)"
            )));
        }
    };
    let bytes = (value * mult).round();
    if bytes > u64::MAX as f64 {
        return Err(AnalyzerError::ParseError(format!(
            "size '{raw}' overflows u64"
        )));
    }
    Ok(bytes as u64)
}

fn parse_single_term(token: &str) -> Result<SpaceQueryTerm, AnalyzerError> {
    let (negated, body) = if let Some(rest) = token.strip_prefix('!') {
        (true, rest)
    } else if let Some(rest) = token.strip_prefix('-') {
        (true, rest)
    } else {
        (false, token)
    };
    if body.is_empty() {
        return Err(AnalyzerError::ParseError(
            "empty negated term in Space Lens query".to_string(),
        ));
    }

    let lower = body.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("age")
        && let Some((op, val)) = split_compare_op(rest)
    {
        let seconds = parse_duration_seconds(val)?;
        return Ok(SpaceQueryTerm {
            negated,
            predicate: SpaceQueryPredicate::AgeSeconds { op, seconds },
        });
    }

    if let Some(rest) = lower.strip_prefix("size")
        && let Some((op, val)) = split_compare_op(rest)
    {
        let bytes = parse_size_bytes(val)?;
        return Ok(SpaceQueryTerm {
            negated,
            predicate: SpaceQueryPredicate::SizeBytes { op, bytes },
        });
    }

    if let Some(raw_ext) = lower.strip_prefix("ext:") {
        let exts: Vec<String> = raw_ext
            .split(',')
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        if exts.is_empty() {
            return Err(AnalyzerError::ParseError(
                "ext: filter requires at least one extension (e.g. ext:mp4)".to_string(),
            ));
        }
        return Ok(SpaceQueryTerm {
            negated,
            predicate: SpaceQueryPredicate::Extensions(exts),
        });
    }

    if let Some(raw_type) = lower.strip_prefix("type:") {
        let kind = match raw_type.trim() {
            "dir" | "dirs" | "directory" | "folder" => QueryEntryType::Dir,
            "file" | "files" => QueryEntryType::File,
            other => {
                return Err(AnalyzerError::ParseError(format!(
                    "unsupported type:{other} filter (expected type:dir or type:file)"
                )));
            }
        };
        return Ok(SpaceQueryTerm {
            negated,
            predicate: SpaceQueryPredicate::EntryType(kind),
        });
    }

    if let Some(raw_prov) = lower.strip_prefix("is:") {
        let kind = match raw_prov.trim() {
            "sparse" => QueryProvenanceKind::Sparse,
            "cloud" | "dataless" | "placeholder" => QueryProvenanceKind::Cloud,
            "reflink" | "reclaimable" => QueryProvenanceKind::Reflink,
            "clone" | "apfs_clone" => QueryProvenanceKind::Clone,
            other => {
                return Err(AnalyzerError::ParseError(format!(
                    "unsupported is:{other} filter (expected is:sparse, is:cloud, is:reflink, or is:clone)"
                )));
            }
        };
        return Ok(SpaceQueryTerm {
            negated,
            predicate: SpaceQueryPredicate::Provenance(kind),
        });
    }

    let predicate = if body.contains('*') || body.contains('?') {
        SpaceQueryPredicate::Glob(body.to_string())
    } else {
        SpaceQueryPredicate::Substring(body.to_string())
    };
    Ok(SpaceQueryTerm { negated, predicate })
}

/// Pure-Rust case-insensitive glob matcher supporting `*` and `?` over UTF-8 strings.
#[must_use]
pub fn glob_matches_ascii_case(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    let t: Vec<char> = text.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Extracts the basename from a POSIX or Windows path lexically (independent of host OS).
fn lexical_basename(path: &Path, fallback_name: &str) -> String {
    if !fallback_name.is_empty() {
        return fallback_name.to_string();
    }
    let raw = path.to_string_lossy();
    raw.rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .unwrap_or(raw.as_ref())
        .to_string()
}

/// Extracts the lowercase file extension without leading dot from a lexical filename.
fn lexical_extension_lower(name: &str) -> Option<String> {
    let (_, ext) = name.rsplit_once('.')?;
    if ext.is_empty() || ext.contains(['/', '\\']) {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

fn normalize_slashes(raw: &str) -> String {
    raw.replace('\\', "/")
}

impl SpaceQuery {
    /// Parses a live Space Lens query string.
    ///
    /// Returns an empty [`SpaceQuery`] for blank input.
    pub fn parse(raw: &str) -> Result<Self, AnalyzerError> {
        let tokens = tokenize_query(raw)?;
        let mut terms = Vec::with_capacity(tokens.len());
        for (idx, tok) in tokens.iter().enumerate() {
            if tok.eq_ignore_ascii_case("AND") && idx > 0 && idx + 1 < tokens.len() {
                continue;
            }
            terms.push(parse_single_term(tok)?);
        }
        Ok(Self { terms })
    }

    /// Returns `true` when no filter predicates are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// Returns `true` when a directory leaf with zero matching children can itself satisfy the
    /// query (for example `type:dir` or a directory-name glob/substring without file-only filters).
    #[must_use]
    pub fn can_match_dir_directly(&self) -> bool {
        if self.terms.is_empty() {
            return true;
        }
        let has_positive_dir_type = self.terms.iter().any(|t| {
            !t.negated
                && matches!(
                    t.predicate,
                    SpaceQueryPredicate::EntryType(QueryEntryType::Dir)
                )
        });
        if has_positive_dir_type {
            return true;
        }
        let has_file_only_constraint = self.terms.iter().any(|t| {
            if t.negated {
                matches!(
                    t.predicate,
                    SpaceQueryPredicate::EntryType(QueryEntryType::Dir)
                )
            } else {
                matches!(
                    t.predicate,
                    SpaceQueryPredicate::Extensions(_)
                        | SpaceQueryPredicate::EntryType(QueryEntryType::File)
                )
            }
        });
        if has_file_only_constraint {
            return false;
        }
        self.terms.iter().any(|t| {
            !t.negated
                && matches!(
                    t.predicate,
                    SpaceQueryPredicate::Glob(_)
                        | SpaceQueryPredicate::Substring(_)
                        | SpaceQueryPredicate::Provenance(
                            QueryProvenanceKind::Reflink | QueryProvenanceKind::Cloud
                        )
                )
        })
    }

    /// Evaluates whether a single entry matches all terms in `self` (without provenance flags).
    #[must_use]
    pub fn matches_entry(
        &self,
        name: &str,
        path: &Path,
        size_bytes: u64,
        modified_at: Option<DateTime<Utc>>,
        is_dir: bool,
        now: DateTime<Utc>,
    ) -> bool {
        self.matches_entry_with_provenance(
            name,
            path,
            size_bytes,
            modified_at,
            is_dir,
            NodeProvenanceFlags::NONE,
            now,
        )
    }

    /// Evaluates whether a single entry matches all terms in `self`, including `provenance` flags
    /// for `is:sparse`, `is:cloud`, `is:reflink`, and `is:clone` predicates.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn matches_entry_with_provenance(
        &self,
        name: &str,
        path: &Path,
        size_bytes: u64,
        modified_at: Option<DateTime<Utc>>,
        is_dir: bool,
        provenance: NodeProvenanceFlags,
        now: DateTime<Utc>,
    ) -> bool {
        let base = lexical_basename(path, name);
        let norm_path = normalize_slashes(&path.to_string_lossy());
        let norm_path_lower = norm_path.to_ascii_lowercase();
        let base_lower = base.to_ascii_lowercase();
        let ext_lower = if is_dir {
            None
        } else {
            lexical_extension_lower(&base)
        };

        for term in &self.terms {
            let matched = match &term.predicate {
                SpaceQueryPredicate::AgeSeconds { op, seconds } => {
                    if let Some(mtime) = modified_at {
                        let age_secs = now.signed_duration_since(mtime).num_seconds().max(0);
                        op.matches_i64(age_secs, *seconds)
                    } else {
                        false
                    }
                }
                SpaceQueryPredicate::SizeBytes { op, bytes } => op.matches_u64(size_bytes, *bytes),
                SpaceQueryPredicate::Extensions(exts) => ext_lower
                    .as_deref()
                    .is_some_and(|e| exts.iter().any(|target| target == e)),
                SpaceQueryPredicate::EntryType(kind) => match kind {
                    QueryEntryType::Dir => is_dir,
                    QueryEntryType::File => !is_dir,
                },
                SpaceQueryPredicate::Provenance(kind) => provenance.contains(kind.to_flag()),
                SpaceQueryPredicate::Glob(pat) => {
                    let norm_pat = normalize_slashes(pat);
                    if norm_pat.contains('/') {
                        glob_matches_ascii_case(&norm_pat, &norm_path)
                    } else {
                        glob_matches_ascii_case(&norm_pat, &base)
                    }
                }
                SpaceQueryPredicate::Substring(needle) => {
                    let norm_needle = normalize_slashes(needle).to_ascii_lowercase();
                    if norm_needle.contains('/') {
                        norm_path_lower.contains(&norm_needle)
                    } else {
                        base_lower.contains(&norm_needle) || norm_path_lower.contains(&norm_needle)
                    }
                }
            };
            let term_ok = if term.negated { !matched } else { matched };
            if !term_ok {
                return false;
            }
        }
        true
    }

    /// Evaluates whether a [`DiskTreeNode`] matches all terms under `basis` at timestamp `now`.
    #[must_use]
    pub fn matches_node(
        &self,
        node: &DiskTreeNode,
        now: DateTime<Utc>,
        basis: DiskSizeBasis,
    ) -> bool {
        self.matches_entry(
            &node.name,
            &node.path,
            basis.node_bytes(node),
            node.modified_at,
            node.is_dir,
            now,
        )
    }

    /// Evaluates whether a [`DiskTreeNode`] matches all terms under `basis` with `provenance`.
    #[must_use]
    pub fn matches_node_with_provenance(
        &self,
        node: &DiskTreeNode,
        provenance: NodeProvenanceFlags,
        now: DateTime<Utc>,
        basis: DiskSizeBasis,
    ) -> bool {
        self.matches_entry_with_provenance(
            &node.name,
            &node.path,
            basis.node_bytes(node),
            node.modified_at,
            node.is_dir,
            provenance,
            now,
        )
    }
}

/// Filters `root` recursively in-memory according to `query` without re-walking the filesystem.
///
/// Retaining ancestor directories only when they contain matching descendants (or when the
/// directory itself directly satisfies a directory-capable query such as `type:dir`), and
/// recomputing parent `size_bytes`, `apparent_bytes`, `file_count`, and `dir_count` from the
/// matching subtree.
#[must_use]
pub fn filter_disk_tree(
    root: &DiskTreeNode,
    query: &SpaceQuery,
    now: DateTime<Utc>,
    basis: DiskSizeBasis,
) -> Option<DiskTreeNode> {
    if query.is_empty() {
        return Some(root.clone());
    }
    filter_disk_tree_inner(root, query, None, now, basis, true)
}

/// Filters `root` recursively using `provenance_by_path` so `is:sparse`, `is:cloud`,
/// `is:reflink`, and `is:clone` match annotated nodes accurately.
#[must_use]
pub fn filter_disk_tree_with_provenance(
    root: &DiskTreeNode,
    query: &SpaceQuery,
    provenance_by_path: &BTreeMap<PathBuf, NodeProvenanceFlags>,
    now: DateTime<Utc>,
    basis: DiskSizeBasis,
) -> Option<DiskTreeNode> {
    if query.is_empty() {
        return Some(root.clone());
    }
    filter_disk_tree_inner(root, query, Some(provenance_by_path), now, basis, true)
}

fn filter_disk_tree_inner(
    node: &DiskTreeNode,
    query: &SpaceQuery,
    provenance_by_path: Option<&BTreeMap<PathBuf, NodeProvenanceFlags>>,
    now: DateTime<Utc>,
    basis: DiskSizeBasis,
    is_root: bool,
) -> Option<DiskTreeNode> {
    let prov = provenance_by_path
        .and_then(|m| m.get(&node.path).copied())
        .unwrap_or(NodeProvenanceFlags::NONE);
    if !node.is_dir {
        return query
            .matches_node_with_provenance(node, prov, now, basis)
            .then(|| node.clone());
    }

    let mut filtered_children = Vec::new();
    for child in &node.children {
        if let Some(kept) =
            filter_disk_tree_inner(child, query, provenance_by_path, now, basis, false)
        {
            filtered_children.push(kept);
        }
    }

    if !filtered_children.is_empty() {
        filtered_children.sort_by(|a, b| {
            let ord = basis.node_bytes(b).cmp(&basis.node_bytes(a));
            if ord == Ordering::Equal {
                a.name.cmp(&b.name)
            } else {
                ord
            }
        });

        let mut size_bytes = 0u64;
        let mut apparent_bytes = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        for ch in &filtered_children {
            size_bytes = size_bytes.saturating_add(ch.size_bytes);
            apparent_bytes = apparent_bytes.saturating_add(ch.apparent_bytes);
            if ch.is_dir {
                dir_count = dir_count.saturating_add(1).saturating_add(ch.dir_count);
                file_count = file_count.saturating_add(ch.file_count);
            } else {
                file_count = file_count.saturating_add(1);
            }
        }

        return Some(DiskTreeNode {
            name: node.name.clone(),
            path: node.path.clone(),
            size_bytes,
            apparent_bytes,
            file_count,
            dir_count,
            is_dir: true,
            modified_at: node.modified_at,
            children: filtered_children,
        });
    }

    if !is_root
        && query.can_match_dir_directly()
        && query.matches_node_with_provenance(node, prov, now, basis)
    {
        return Some(node.clone());
    }

    None
}

/// Computes summary match statistics for a [`DiskTreeNode`] produced by [`filter_disk_tree`].
#[must_use]
pub fn summarize_filtered_disk_tree(node: &DiskTreeNode, basis: DiskSizeBasis) -> SpaceQueryStats {
    SpaceQueryStats {
        matching_files: node.file_count,
        matching_dirs: node.dir_count,
        matching_bytes: basis.node_bytes(node),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chrono::Duration;

    use super::*;

    fn file_node(
        name: &str,
        path: &str,
        size: u64,
        modified_at: Option<DateTime<Utc>>,
    ) -> DiskTreeNode {
        DiskTreeNode {
            name: name.to_string(),
            path: PathBuf::from(path),
            size_bytes: size,
            apparent_bytes: size,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at,
            children: Vec::new(),
        }
    }

    fn dir_node(
        name: &str,
        path: &str,
        modified_at: Option<DateTime<Utc>>,
        children: Vec<DiskTreeNode>,
    ) -> DiskTreeNode {
        let mut size_bytes = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        for c in &children {
            size_bytes += c.size_bytes;
            if c.is_dir {
                dir_count += 1 + c.dir_count;
                file_count += c.file_count;
            } else {
                file_count += 1;
            }
        }
        DiskTreeNode {
            name: name.to_string(),
            path: PathBuf::from(path),
            size_bytes,
            apparent_bytes: size_bytes,
            file_count,
            dir_count,
            is_dir: true,
            modified_at,
            children,
        }
    }

    #[test]
    fn parses_and_evaluates_age_size_glob_ext_type_and_negation() {
        let now = Utc::now();
        let old_iso = file_node(
            "ubuntu-24.04.iso",
            "/home/alice/Downloads/ubuntu-24.04.iso",
            2_500_000_000,
            Some(now - Duration::days(240)),
        );
        let fresh_log = file_node(
            "app.log",
            "/home/alice/Logs/app.log",
            4_096,
            Some(now - Duration::days(2)),
        );
        let video = file_node(
            "demo.mp4",
            "/home/alice/Videos/demo.mp4",
            150_000_000,
            Some(now - Duration::days(30)),
        );
        let tree = dir_node(
            "alice",
            "/home/alice",
            Some(now - Duration::days(1)),
            vec![
                dir_node(
                    "Downloads",
                    "/home/alice/Downloads",
                    Some(now),
                    vec![old_iso],
                ),
                dir_node("Logs", "/home/alice/Logs", Some(now), vec![fresh_log]),
                dir_node("Videos", "/home/alice/Videos", Some(now), vec![video]),
            ],
        );

        let q_iso = SpaceQuery::parse("age>6m AND size>100mb *.iso").unwrap();
        let res_iso = filter_disk_tree(&tree, &q_iso, now, DiskSizeBasis::Allocated).unwrap();
        assert_eq!(res_iso.file_count, 1);
        assert_eq!(res_iso.children.len(), 1);
        assert_eq!(res_iso.children[0].name, "Downloads");

        let q_fresh = SpaceQuery::parse("age<7d size<10kb *.log").unwrap();
        let res_fresh = filter_disk_tree(&tree, &q_fresh, now, DiskSizeBasis::Allocated).unwrap();
        assert_eq!(res_fresh.file_count, 1);
        assert_eq!(res_fresh.children[0].children[0].name, "app.log");

        let q_ext = SpaceQuery::parse("ext:mp4 !*.log type:file").unwrap();
        let res_ext = filter_disk_tree(&tree, &q_ext, now, DiskSizeBasis::Allocated).unwrap();
        assert_eq!(res_ext.file_count, 1);
        assert_eq!(res_ext.children[0].name, "Videos");

        let q_neg_ext = SpaceQuery::parse("-ext:iso -ext:log").unwrap();
        let res_neg = filter_disk_tree(&tree, &q_neg_ext, now, DiskSizeBasis::Allocated).unwrap();
        assert_eq!(res_neg.file_count, 1);
        assert_eq!(res_neg.children[0].children[0].name, "demo.mp4");

        let q_dir = SpaceQuery::parse("type:dir Logs").unwrap();
        let res_dir = filter_disk_tree(&tree, &q_dir, now, DiskSizeBasis::Allocated).unwrap();
        assert_eq!(res_dir.children.len(), 1);
        assert_eq!(res_dir.children[0].name, "Logs");
    }

    #[test]
    fn windows_paths_and_glob_matching_work_cross_platform() {
        let now = Utc::now();
        let win_log = file_node(
            "service.LOG",
            r"C:\Users\Alice\AppData\Local\Temp\service.LOG",
            8_192,
            Some(now - Duration::days(3)),
        );
        let win_iso = file_node(
            "win11.iso",
            r"C:\Users\Alice\Downloads\win11.iso",
            5_000_000_000,
            Some(now - Duration::days(200)),
        );
        let win_tree = dir_node(
            "Alice",
            r"C:\Users\Alice",
            Some(now),
            vec![
                dir_node(
                    "Temp",
                    r"C:\Users\Alice\AppData\Local\Temp",
                    Some(now),
                    vec![win_log],
                ),
                dir_node(
                    "Downloads",
                    r"C:\Users\Alice\Downloads",
                    Some(now),
                    vec![win_iso],
                ),
            ],
        );

        let q_win_path = SpaceQuery::parse(r"C:\Users\Alice\*\*.log age<7d size<10kb").unwrap();
        let res = filter_disk_tree(&win_tree, &q_win_path, now, DiskSizeBasis::Allocated).unwrap();
        assert_eq!(res.file_count, 1);
        assert_eq!(res.children[0].children[0].name, "service.LOG");

        let q_win_ext = SpaceQuery::parse("ext:ISO age>6m").unwrap();
        let res_iso =
            filter_disk_tree(&win_tree, &q_win_ext, now, DiskSizeBasis::Allocated).unwrap();
        assert_eq!(res_iso.file_count, 1);
        assert_eq!(res_iso.children[0].children[0].name, "win11.iso");
    }

    #[test]
    fn rejects_malformed_queries_cleanly() {
        assert!(SpaceQuery::parse("\"unclosed").is_err());
        assert!(SpaceQuery::parse("type:symlink").is_err());
        assert!(SpaceQuery::parse("is:").is_err());
        assert!(SpaceQuery::parse("is:unknown").is_err());
        assert!(SpaceQuery::parse("size>abc").is_err());
        assert!(SpaceQuery::parse("age>10z").is_err());
        assert!(SpaceQuery::parse("ext:").is_err());
        assert!(SpaceQuery::parse("!").is_err());
        assert!(SpaceQuery::parse("   ").unwrap().is_empty());
    }

    #[test]
    fn provenance_predicates_match_flags_and_negations() {
        let now = Utc::now();
        let sparse = file_node("vm.qcow2", "/vms/vm.qcow2", 4096, Some(now));
        let cloud = file_node("movie.mov", "/cloud/movie.mov", 0, Some(now));
        let clone = file_node("dup.bin", "/data/dup.bin", 8192, Some(now));
        let reflink_dir = dir_node("node_modules", "/repo/node_modules", Some(now), Vec::new());
        let plain = file_node("notes.txt", "/docs/notes.txt", 128, Some(now));
        let root = dir_node(
            "root",
            "/",
            Some(now),
            vec![
                sparse.clone(),
                cloud.clone(),
                clone.clone(),
                reflink_dir.clone(),
                plain,
            ],
        );

        let mut prov = BTreeMap::new();
        prov.insert(sparse.path.clone(), NodeProvenanceFlags::SPARSE_FILE);
        prov.insert(cloud.path.clone(), NodeProvenanceFlags::CLOUD_PLACEHOLDER);
        prov.insert(clone.path.clone(), NodeProvenanceFlags::APFS_CLONE);
        prov.insert(
            reflink_dir.path.clone(),
            NodeProvenanceFlags::REFLINK_RECLAIMABLE,
        );

        for (query, expected_name) in [
            ("is:sparse", "vm.qcow2"),
            ("is:cloud", "movie.mov"),
            ("is:dataless", "movie.mov"),
            ("is:clone", "dup.bin"),
            ("is:reflink", "node_modules"),
        ] {
            let parsed = SpaceQuery::parse(query).unwrap();
            let filtered = filter_disk_tree_with_provenance(
                &root,
                &parsed,
                &prov,
                now,
                DiskSizeBasis::Allocated,
            )
            .expect(query);
            assert_eq!(filtered.children.len(), 1, "query={query}");
            assert_eq!(filtered.children[0].name, expected_name, "query={query}");
        }

        // Negation excludes sparse files and keeps remaining entries.
        let q_not_sparse = SpaceQuery::parse("!is:sparse type:file").unwrap();
        let kept = filter_disk_tree_with_provenance(
            &root,
            &q_not_sparse,
            &prov,
            now,
            DiskSizeBasis::Allocated,
        )
        .unwrap();
        assert_eq!(kept.file_count, 3);
        assert!(kept.children.iter().all(|c| c.name != "vm.qcow2"));

        // Without provenance map, is:sparse yields no matches.
        let q_sparse = SpaceQuery::parse("is:sparse").unwrap();
        assert!(filter_disk_tree(&root, &q_sparse, now, DiskSizeBasis::Allocated).is_none());
    }
}
