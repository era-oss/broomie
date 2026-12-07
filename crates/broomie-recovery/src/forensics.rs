//! Stage A Forensic Analysis: SleuthKit-compatible MACB timelines and streaming
//! unallocated-space keyword/regex search.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use aho_corasick::{AhoCorasickBuilder, MatchKind};
use chrono::{DateTime, Utc};
use regex::bytes::{Regex, RegexBuilder, RegexSetBuilder};
use tokio_util::sync::CancellationToken;

use crate::fs_meta::FreeExtentMap;
use crate::io_engine::{ReadAt, ResilientReader};
use crate::model::{
    Extent, KeywordSearchHit, KeywordSearchReport, KeywordSearchRequest, MacbEventKind,
    MacbTimelineCluster, MacbTimelineEntry, MacbTimelineReport, RecoveryCandidate, RecoveryError,
};

/// Streaming search window size (4 MiB).
const SEARCH_WINDOW_BYTES: usize = 4 * 1024 * 1024;
/// Overlap retained across adjacent 4 MiB windows so cross-boundary matches are never missed.
const SEARCH_OVERLAP_BYTES: usize = 4096;
/// Maximum allowed context bytes captured around each hit.
const MAX_CONTEXT_BYTES: usize = 256;
/// Maximum allowed hits returned by a single search invocation.
const MAX_SEARCH_HITS: usize = 5000;

/// Builds a chronologically sorted MACB forensic timeline and time-windowed event clusters
/// from recovered file candidate timestamps.
#[must_use]
pub fn build_macb_timeline(
    candidates: &[RecoveryCandidate],
    cluster_window_secs: i64,
) -> MacbTimelineReport {
    let window_secs = cluster_window_secs.max(1);
    let mut entries = Vec::new();

    for cand in candidates {
        let mut by_ts: BTreeMap<DateTime<Utc>, [bool; 4]> = BTreeMap::new();
        if let Some(ts) = cand.timestamps.modified {
            by_ts.entry(ts).or_insert([false; 4])[0] = true;
        }
        if let Some(ts) = cand.timestamps.accessed {
            by_ts.entry(ts).or_insert([false; 4])[1] = true;
        }
        if let Some(ts) = cand.timestamps.mft_changed {
            by_ts.entry(ts).or_insert([false; 4])[2] = true;
        }
        if let Some(ts) = cand.timestamps.created {
            by_ts.entry(ts).or_insert([false; 4])[3] = true;
        }

        if by_ts.is_empty() {
            continue;
        }

        let virtual_path = cand
            .virtual_path
            .clone()
            .or_else(|| cand.original_name.clone())
            .unwrap_or_else(|| {
                let ext = if cand.extension.is_empty() {
                    "bin"
                } else {
                    cand.extension.as_str()
                };
                format!("candidate_{}.{}", cand.id, ext)
            });

        for (ts, flags) in by_ts {
            let mut event_flags = String::with_capacity(4);
            let mut kinds = Vec::with_capacity(4);

            if flags[0] {
                event_flags.push('m');
                kinds.push(MacbEventKind::Modified);
            } else {
                event_flags.push('.');
            }
            if flags[1] {
                event_flags.push('a');
                kinds.push(MacbEventKind::Accessed);
            } else {
                event_flags.push('.');
            }
            if flags[2] {
                event_flags.push('c');
                kinds.push(MacbEventKind::Changed);
            } else {
                event_flags.push('.');
            }
            if flags[3] {
                event_flags.push('b');
                kinds.push(MacbEventKind::Born);
            } else {
                event_flags.push('.');
            }

            entries.push(MacbTimelineEntry {
                timestamp: ts,
                event_flags,
                kinds,
                size_bytes: cand.size_bytes,
                virtual_path: virtual_path.clone(),
                candidate_id: Some(cand.id),
                kind_label: cand.kind.clone(),
                offset: cand.offset,
            });
        }
    }

    entries.sort_by(|a, b| {
        a.timestamp
            .cmp(&b.timestamp)
            .then_with(|| a.virtual_path.cmp(&b.virtual_path))
            .then_with(|| a.offset.cmp(&b.offset))
            .then_with(|| a.candidate_id.cmp(&b.candidate_id))
    });

    let mut clusters = Vec::new();
    if !entries.is_empty() {
        let mut group: Vec<MacbTimelineEntry> = Vec::new();
        let mut win_start = entries[0].timestamp;

        for entry in &entries {
            if !group.is_empty()
                && entry
                    .timestamp
                    .signed_duration_since(win_start)
                    .num_seconds()
                    > window_secs
            {
                clusters.push(finalize_cluster(win_start, std::mem::take(&mut group)));
                win_start = entry.timestamp;
            }
            group.push(entry.clone());
        }
        if !group.is_empty() {
            clusters.push(finalize_cluster(win_start, group));
        }
    }

    MacbTimelineReport {
        total_events: entries.len(),
        cluster_window_secs: window_secs,
        entries,
        clusters,
    }
}

fn finalize_cluster(
    window_start: DateTime<Utc>,
    entries: Vec<MacbTimelineEntry>,
) -> MacbTimelineCluster {
    let window_end = entries.last().map_or(window_start, |e| e.timestamp);
    let unique_paths: BTreeSet<&str> = entries.iter().map(|e| e.virtual_path.as_str()).collect();
    let summary = format!(
        "{} event(s) across {} path(s)",
        entries.len(),
        unique_paths.len()
    );
    MacbTimelineCluster {
        window_start,
        window_end,
        event_count: entries.len(),
        summary,
        entries,
    }
}

/// Formats a [`MacbTimelineReport`] into SleuthKit `mactime`-compatible CSV output.
#[must_use]
pub fn format_mactime_csv(report: &MacbTimelineReport) -> String {
    let mut out = String::from("Date,Size,Type,Mode,UID,GID,Meta,File Name\n");
    for entry in &report.entries {
        let date = entry.timestamp.format("%Y-%m-%dT%H:%M:%SZ");
        let meta = match entry.candidate_id {
            Some(id) => format!("{id}@0x{:x}", entry.offset),
            None => format!("0x{:x}", entry.offset),
        };
        let escaped_name = csv_escape(&entry.virtual_path);
        let escaped_kind = csv_escape(&entry.kind_label);
        out.push_str(&format!(
            "{date},{},{},{escaped_kind},0,0,{meta},{escaped_name}\n",
            entry.size_bytes, entry.event_flags
        ));
    }
    out
}

fn csv_escape(raw: &str) -> String {
    if raw.contains([',', '"', '\n', '\r']) {
        let mut s = String::with_capacity(raw.len() + 2);
        s.push('"');
        for ch in raw.chars() {
            if ch == '"' {
                s.push('"');
            }
            s.push(ch);
        }
        s.push('"');
        s
    } else {
        raw.to_string()
    }
}

enum CompiledMatcher {
    Literal {
        ac: aho_corasick::AhoCorasick,
        pat_map: Vec<usize>,
    },
    Regex {
        set: regex::bytes::RegexSet,
        regexes: Vec<(usize, Regex)>,
    },
}

/// Streams unallocated ranges from `free_map` (or the full raw `reader` when `free_map` is `None`)
/// in 4 MiB overlapping windows, searching for literal keywords (`aho-corasick`) or regular
/// expressions (`regex::bytes::RegexSet`).
///
/// Clamps `context_bytes` to `<= 256` and `max_hits` to `<= 5000`.
pub fn search_unallocated_keywords(
    reader: &dyn ReadAt,
    free_map: Option<&FreeExtentMap>,
    req: &KeywordSearchRequest,
    cancel: &CancellationToken,
) -> Result<KeywordSearchReport, RecoveryError> {
    let context_bytes = req.context_bytes.min(MAX_CONTEXT_BYTES);
    let max_hits = req.max_hits.min(MAX_SEARCH_HITS);

    let non_empty: Vec<(usize, &str)> = req
        .patterns
        .iter()
        .enumerate()
        .filter(|(_, p)| !p.is_empty())
        .map(|(i, p)| (i, p.as_str()))
        .collect();

    if non_empty.is_empty() || max_hits == 0 {
        return Ok(KeywordSearchReport {
            bytes_searched: 0,
            hits: Vec::new(),
            truncated: false,
            cancelled: cancel.is_cancelled(),
        });
    }

    let matcher = if req.is_regex {
        let pats: Vec<&str> = non_empty.iter().map(|&(_, s)| s).collect();
        let set = RegexSetBuilder::new(&pats)
            .case_insensitive(req.case_insensitive)
            .build()
            .map_err(|e| RecoveryError::InvalidFormat(format!("invalid search regex: {e}")))?;
        let mut regexes = Vec::with_capacity(non_empty.len());
        for &(orig_idx, pat) in &non_empty {
            let re = RegexBuilder::new(pat)
                .case_insensitive(req.case_insensitive)
                .build()
                .map_err(|e| RecoveryError::InvalidFormat(format!("invalid search regex: {e}")))?;
            regexes.push((orig_idx, re));
        }
        CompiledMatcher::Regex { set, regexes }
    } else {
        let pats: Vec<&str> = non_empty.iter().map(|&(_, s)| s).collect();
        let pat_map: Vec<usize> = non_empty.iter().map(|&(orig_idx, _)| orig_idx).collect();
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(req.case_insensitive)
            .match_kind(MatchKind::Standard)
            .build(&pats)
            .map_err(|e| RecoveryError::InvalidFormat(format!("invalid search pattern: {e}")))?;
        CompiledMatcher::Literal { ac, pat_map }
    };

    let (ranges, is_unallocated): (Vec<Extent>, bool) = if let Some(fm) = free_map {
        (fm.free_ranges.clone(), true)
    } else {
        let total = reader.len()?;
        if total == 0 {
            (Vec::new(), false)
        } else {
            (
                vec![Extent {
                    offset: 0,
                    length: total,
                }],
                false,
            )
        }
    };

    let mut hits: Vec<KeywordSearchHit> = Vec::new();
    let mut seen_hits: HashSet<(u64, usize)> = HashSet::new();
    let mut bytes_searched = 0u64;
    let mut truncated = false;
    let mut cancelled = false;
    let mut window_buf = vec![0u8; SEARCH_WINDOW_BYTES];

    for area in ranges {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
        if truncated {
            break;
        }
        if area.is_sparse() || area.length == 0 {
            continue;
        }

        let area_end = area.offset.saturating_add(area.length);
        let mut cursor = area.offset;

        while cursor < area_end {
            if cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            if hits.len() >= max_hits {
                truncated = true;
                break;
            }

            let step = usize::try_from((area_end - cursor).min(SEARCH_WINDOW_BYTES as u64))
                .unwrap_or(SEARCH_WINDOW_BYTES);
            let got = match reader.read_exact_or_eof(cursor, &mut window_buf[..step]) {
                Ok(n) => n,
                Err(_) => {
                    let mut resilient = ResilientReader::new(reader, 512)?;
                    let (n, _) = resilient.read_span(cursor, &mut window_buf[..step], area_end)?;
                    n
                }
            };
            if got == 0 {
                break;
            }

            let window = &window_buf[..got];
            match &matcher {
                CompiledMatcher::Literal { ac, pat_map } => {
                    for mat in ac.find_iter(window) {
                        if cancel.is_cancelled() {
                            cancelled = true;
                            break;
                        }
                        let pat_idx = pat_map[mat.pattern().as_usize()];
                        let abs_off = cursor.saturating_add(mat.start() as u64);
                        if !seen_hits.insert((abs_off, pat_idx)) {
                            continue;
                        }
                        if hits.len() >= max_hits {
                            truncated = true;
                            break;
                        }
                        let ctx_start = mat.start().saturating_sub(context_bytes);
                        let ctx_end = mat.end().saturating_add(context_bytes).min(window.len());
                        hits.push(KeywordSearchHit {
                            offset: abs_off,
                            pattern_index: pat_idx,
                            pattern: req.patterns[pat_idx].clone(),
                            matched_text: String::from_utf8_lossy(&window[mat.start()..mat.end()])
                                .into_owned(),
                            context_preview: String::from_utf8_lossy(&window[ctx_start..ctx_end])
                                .into_owned(),
                            is_unallocated,
                        });
                    }
                }
                CompiledMatcher::Regex { set, regexes } => {
                    let matched_set = set.matches(window);
                    for compiled_idx in matched_set.iter() {
                        if cancel.is_cancelled() {
                            cancelled = true;
                            break;
                        }
                        let (pat_idx, ref re) = regexes[compiled_idx];
                        for mat in re.find_iter(window) {
                            let abs_off = cursor.saturating_add(mat.start() as u64);
                            if !seen_hits.insert((abs_off, pat_idx)) {
                                continue;
                            }
                            if hits.len() >= max_hits {
                                truncated = true;
                                break;
                            }
                            let ctx_start = mat.start().saturating_sub(context_bytes);
                            let ctx_end = mat.end().saturating_add(context_bytes).min(window.len());
                            hits.push(KeywordSearchHit {
                                offset: abs_off,
                                pattern_index: pat_idx,
                                pattern: req.patterns[pat_idx].clone(),
                                matched_text: String::from_utf8_lossy(mat.as_bytes()).into_owned(),
                                context_preview: String::from_utf8_lossy(
                                    &window[ctx_start..ctx_end],
                                )
                                .into_owned(),
                                is_unallocated,
                            });
                        }
                        if truncated || cancelled {
                            break;
                        }
                    }
                }
            }

            let win_end = cursor.saturating_add(got as u64);
            if win_end >= area_end || truncated || cancelled {
                bytes_searched = bytes_searched.saturating_add(got as u64);
                break;
            }
            let advance = (got.saturating_sub(SEARCH_OVERLAP_BYTES)).max(1) as u64;
            bytes_searched = bytes_searched.saturating_add(advance);
            cursor = cursor.saturating_add(advance);
        }
    }

    hits.sort_by(|a, b| {
        a.offset
            .cmp(&b.offset)
            .then_with(|| a.pattern_index.cmp(&b.pattern_index))
    });

    Ok(KeywordSearchReport {
        bytes_searched,
        hits,
        truncated,
        cancelled,
    })
}
