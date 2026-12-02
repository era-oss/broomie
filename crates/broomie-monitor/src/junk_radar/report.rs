use broomie_storage::{DirGrowthRecord, ProcessWriteSummary, StorageDb};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::MonitorError;

/// Aggregated Junk Radar report combining top disk writers and cross-session directory growth.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JunkReport {
    /// UTC timestamp when the report was generated.
    pub generated_at: DateTime<Utc>,
    /// Start of the lookback window.
    pub since: DateTime<Utc>,
    /// Top disk-writing process/app groups in the window.
    pub top_writers: Vec<ProcessWriteSummary>,
    /// Directory growth records computed between baseline and latest snapshots.
    pub dir_growth: Vec<DirGrowthRecord>,
    /// Net sum of `delta_bytes` across all `dir_growth` entries.
    pub total_growth_bytes: i64,
}

/// Queries `storage` and builds a [`JunkReport`] covering `[since, now]`.
pub fn build_junk_report(
    storage: &StorageDb,
    since: DateTime<Utc>,
    top_n: usize,
) -> Result<JunkReport, MonitorError> {
    let top_writers = storage.query_top_writers_since(since, top_n)?;
    let dir_growth = storage.query_dir_growth(since)?;
    let total_growth_bytes = dir_growth
        .iter()
        .fold(0_i64, |acc, rec| acc.saturating_add(rec.delta_bytes));

    Ok(JunkReport {
        generated_at: Utc::now(),
        since,
        top_writers,
        dir_growth,
        total_growth_bytes,
    })
}

impl JunkReport {
    /// Formats the report as an aligned human-readable plain-text table.
    pub fn to_table(&self) -> String {
        let mut lines = vec![
            format!(
                "Junk Radar Report (since {} -> {})",
                self.since.to_rfc3339(),
                self.generated_at.to_rfc3339()
            ),
            format!(
                "Net Directory Growth: {}",
                format_signed_bytes(self.total_growth_bytes)
            ),
            String::new(),
            "== Top Disk Writers ==".to_string(),
        ];

        if self.top_writers.is_empty() {
            lines.push("(no process write samples recorded)".to_string());
        } else {
            lines.push(format!(
                "{:<16} {:<20} {:>14} {:>14} {:>8}",
                "APP GROUP", "PROCESS", "TOTAL WRITTEN", "PEAK RATE", "SAMPLES"
            ));
            for w in &self.top_writers {
                lines.push(format!(
                    "{:<16} {:<20} {:>14} {:>12}/s {:>8}",
                    truncate(&w.app_group, 16),
                    truncate(&w.process_name, 20),
                    format_bytes(w.total_written_bytes),
                    format_bytes(w.peak_rate_bytes_per_sec.max(0.0) as u64),
                    w.sample_count
                ));
            }
        }

        lines.push(String::new());
        lines.push("== Directory Growth ==".to_string());
        if self.dir_growth.is_empty() {
            lines.push("(no directory snapshots recorded)".to_string());
        } else {
            lines.push(format!(
                "{:<12} {:>12} {:>12} {:>14}  {}",
                "CATEGORY", "BASELINE", "CURRENT", "DELTA", "PATH"
            ));
            for d in &self.dir_growth {
                lines.push(format!(
                    "{:<12} {:>12} {:>12} {:>14}  {}",
                    truncate(&d.category, 12),
                    format_bytes(d.baseline_bytes),
                    format_bytes(d.current_bytes),
                    format_signed_bytes(d.delta_bytes),
                    d.dir_path
                ));
            }
        }

        lines.push(String::new());
        lines.join("\n")
    }

    /// Serializes the report as pretty-printed JSON.
    pub fn to_json(&self) -> Result<String, MonitorError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Formats the report as GitHub-flavored Markdown.
    pub fn to_markdown(&self) -> String {
        let mut lines = vec![
            "# Junk Radar Report".to_string(),
            String::new(),
            format!("- **Since:** `{}`", self.since.to_rfc3339()),
            format!("- **Generated:** `{}`", self.generated_at.to_rfc3339()),
            format!(
                "- **Net Directory Growth:** {}",
                format_signed_bytes(self.total_growth_bytes)
            ),
            String::new(),
            "## Top Disk Writers".to_string(),
            String::new(),
        ];

        if self.top_writers.is_empty() {
            lines.push("_No process write samples recorded._".to_string());
        } else {
            lines.push("| App Group | Process | Total Written | Peak Rate | Samples |".to_string());
            lines.push("| :--- | :--- | ---: | ---: | ---: |".to_string());
            for w in &self.top_writers {
                lines.push(format!(
                    "| {} | `{}` | {} | {}/s | {} |",
                    escape_md(&w.app_group),
                    escape_md(&w.process_name),
                    format_bytes(w.total_written_bytes),
                    format_bytes(w.peak_rate_bytes_per_sec.max(0.0) as u64),
                    w.sample_count
                ));
            }
        }

        lines.push(String::new());
        lines.push("## Directory Growth".to_string());
        lines.push(String::new());
        if self.dir_growth.is_empty() {
            lines.push("_No directory snapshots recorded._".to_string());
        } else {
            lines.push("| Category | Baseline | Current | Delta | Path |".to_string());
            lines.push("| :--- | ---: | ---: | ---: | :--- |".to_string());
            for d in &self.dir_growth {
                lines.push(format!(
                    "| {} | {} | {} | {} | `{}` |",
                    escape_md(&d.category),
                    format_bytes(d.baseline_bytes),
                    format_bytes(d.current_bytes),
                    format_signed_bytes(d.delta_bytes),
                    escape_md(&d.dir_path)
                ));
            }
        }

        lines.push(String::new());
        lines.join("\n")
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.1} {}", UNITS[idx])
}

fn format_signed_bytes(delta: i64) -> String {
    if delta < 0 {
        format!("-{}", format_bytes(delta.unsigned_abs()))
    } else if delta > 0 {
        format!("+{}", format_bytes(delta as u64))
    } else {
        "0 B".to_string()
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn escape_md(s: &str) -> String {
    s.replace('|', "\\|")
}
