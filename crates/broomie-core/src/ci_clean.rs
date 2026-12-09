//! Deterministic CI runner space-reclaim engine (`M4`, `broomie ci-clean`).
//!
//! Cleans safe CI-relevant caches item-by-item in deterministic order (safest risk tier first,
//! then largest byte count first) and stops immediately once free space on the target mount
//! reaches `target_free_gb` (early-stop watermark).

use std::cmp::Reverse;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_cleaners::{CleanItem, CleanerCategory, RiskLevel};
use broomie_monitor::ResourceMonitor;
use serde::{Deserialize, Serialize};

use crate::error::BroomieError;

const BYTES_PER_GIB: f64 = 1024.0 * 1024.0 * 1024.0;

const fn default_safe_risk() -> RiskLevel {
    RiskLevel::Safe
}

/// Request parameters for deterministic CI runner cache reclamation (`broomie ci-clean`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CiCleanRequest {
    /// Target free disk space on the mount in GiB; cleanup stops once free space reaches this watermark.
    pub target_free_gb: f64,
    /// When `true`, estimates reclaimed bytes without deleting files.
    #[serde(default)]
    pub dry_run: bool,
    /// When `true`, populates `github_step_summary` with a Markdown table for `$GITHUB_STEP_SUMMARY`.
    #[serde(default)]
    pub github_summary: bool,
    /// Optional category names (`DevGlobal`, `DevProject`, `System`, `AiAgent`, ...); empty = CI defaults.
    #[serde(default)]
    pub categories: Vec<String>,
    /// Maximum risk level allowed (`RiskLevel::Safe` by default).
    #[serde(default = "default_safe_risk")]
    pub max_risk: RiskLevel,
    /// Optional mount/path override for watermark free-space checks.
    #[serde(default)]
    pub target_mount: Option<PathBuf>,
}

impl Default for CiCleanRequest {
    fn default() -> Self {
        Self {
            target_free_gb: 10.0,
            dry_run: false,
            github_summary: false,
            categories: Vec::new(),
            max_risk: RiskLevel::Safe,
            target_mount: None,
        }
    }
}

/// Summary of a single item processed during a CI runner reclaim pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiCleanedItem {
    pub id: String,
    pub cleaner_id: String,
    pub label: String,
    pub path: PathBuf,
    pub category: CleanerCategory,
    pub risk: RiskLevel,
    pub reclaimed_bytes: u64,
    pub dry_run: bool,
}

/// Structured report produced by [`run_ci_clean_with`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiCleanReport {
    pub target_free_bytes: u64,
    pub initial_free_bytes: u64,
    pub final_free_bytes: u64,
    pub reclaimed_bytes: u64,
    pub target_met: bool,
    pub dry_run: bool,
    pub max_risk: RiskLevel,
    pub items_scanned: usize,
    pub items_cleaned: Vec<CiCleanedItem>,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub github_step_summary: Option<String>,
}

/// Parses category filter strings into [`CleanerCategory`] values; empty input yields CI defaults.
pub fn resolve_ci_categories(raw: &[String]) -> Result<Vec<CleanerCategory>, BroomieError> {
    if raw.is_empty() {
        return Ok(vec![
            CleanerCategory::DevGlobal,
            CleanerCategory::DevProject,
            CleanerCategory::System,
            CleanerCategory::AiAgent,
            CleanerCategory::App,
        ]);
    }
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let norm = entry.trim().to_ascii_lowercase().replace(['-', '_'], "");
        let cat = match norm.as_str() {
            "system" => CleanerCategory::System,
            "browser" => CleanerCategory::Browser,
            "app" => CleanerCategory::App,
            "devglobal" => CleanerCategory::DevGlobal,
            "devproject" => CleanerCategory::DevProject,
            "privacy" => CleanerCategory::Privacy,
            "aiagent" => CleanerCategory::AiAgent,
            "remnant" => CleanerCategory::Remnant,
            "duplicate" => CleanerCategory::Duplicate,
            "disk" => CleanerCategory::Disk,
            _ => {
                return Err(BroomieError::Other(format!(
                    "unknown ci-clean category '{entry}'"
                )));
            }
        };
        if !out.contains(&cat) {
            out.push(cat);
        }
    }
    Ok(out)
}

/// Queries live available bytes for `target_mount` (longest matching mount point).
#[must_use]
pub fn query_mount_free_bytes(target_mount: Option<&Path>) -> u64 {
    let Ok(snap) = ResourceMonitor::new().map(|mut m| m.sample()) else {
        return 0;
    };
    let probe = target_mount.unwrap_or_else(|| Path::new("/"));
    let canon_probe = std::fs::canonicalize(probe).unwrap_or_else(|_| probe.to_path_buf());
    let mut best: Option<(usize, u64)> = None;
    for disk in &snap.disks {
        let mp = &disk.mount_point;
        if canon_probe.starts_with(mp) || mp == probe {
            let depth = mp.as_os_str().len();
            if best.is_none_or(|(best_depth, _)| depth >= best_depth) {
                best = Some((depth, disk.available_bytes));
            }
        }
    }
    best.map(|(_, bytes)| bytes)
        .or_else(|| snap.disks.first().map(|d| d.available_bytes))
        .unwrap_or(0)
}

/// Executes the deterministic early-stop watermark reclaim loop over `candidates` using caller-supplied
/// free-space reader and single-item cleaner callbacks.
pub fn run_ci_clean_with<FReadFree, FCleanOne>(
    request: &CiCleanRequest,
    candidates: &[CleanItem],
    mut read_free_bytes: FReadFree,
    mut clean_one: FCleanOne,
) -> Result<CiCleanReport, BroomieError>
where
    FReadFree: FnMut() -> u64,
    FCleanOne: FnMut(&CleanItem, bool) -> Result<u64, BroomieError>,
{
    if !request.target_free_gb.is_finite() || request.target_free_gb < 0.0 {
        return Err(BroomieError::Other(format!(
            "invalid target_free_gb '{}': must be finite and >= 0",
            request.target_free_gb
        )));
    }
    let scaled = (request.target_free_gb * BYTES_PER_GIB).round();
    if !scaled.is_finite() || scaled > u64::MAX as f64 {
        return Err(BroomieError::Other(
            "target_free_gb overflows u64 byte limit".to_string(),
        ));
    }
    let target_free_bytes = scaled as u64;
    let allowed_categories: HashSet<CleanerCategory> = resolve_ci_categories(&request.categories)?
        .into_iter()
        .collect();

    let initial_free_bytes = read_free_bytes();
    let mut eligible: Vec<&CleanItem> = candidates
        .iter()
        .filter(|item| {
            allowed_categories.contains(&item.category)
                && item.risk <= request.max_risk
                && item.active_pids.is_empty()
                && item.requires_elevation.is_none()
                && item.size_bytes > 0
        })
        .collect();

    // Deterministic order: lowest risk first, largest reclaimable size first, then id + path.
    eligible.sort_by_key(|item| {
        (
            item.risk,
            Reverse(item.size_bytes),
            item.id.clone(),
            item.path.clone(),
        )
    });

    let items_scanned = eligible.len();
    let mut items_cleaned = Vec::new();
    let mut reclaimed_bytes = 0u64;
    let mut skipped_count = 0usize;
    let mut failed_count = 0usize;
    let mut current_free_bytes = initial_free_bytes;

    for item in eligible {
        if current_free_bytes >= target_free_bytes {
            break;
        }
        match clean_one(item, request.dry_run) {
            Ok(freed) => {
                if freed == 0 {
                    skipped_count += 1;
                    continue;
                }
                reclaimed_bytes = reclaimed_bytes.saturating_add(freed);
                items_cleaned.push(CiCleanedItem {
                    id: item.id.clone(),
                    cleaner_id: item.cleaner_id.clone(),
                    label: item.label.clone(),
                    path: item.path.clone(),
                    category: item.category,
                    risk: item.risk,
                    reclaimed_bytes: freed,
                    dry_run: request.dry_run,
                });
                if request.dry_run {
                    current_free_bytes = initial_free_bytes.saturating_add(reclaimed_bytes);
                } else {
                    let live = read_free_bytes();
                    current_free_bytes =
                        live.max(initial_free_bytes.saturating_add(reclaimed_bytes));
                }
            }
            Err(BroomieError::Cancelled) => return Err(BroomieError::Cancelled),
            Err(_) => {
                failed_count += 1;
            }
        }
    }

    let final_free_bytes = current_free_bytes;
    let target_met = final_free_bytes >= target_free_bytes;
    let mut report = CiCleanReport {
        target_free_bytes,
        initial_free_bytes,
        final_free_bytes,
        reclaimed_bytes,
        target_met,
        dry_run: request.dry_run,
        max_risk: request.max_risk,
        items_scanned,
        items_cleaned,
        skipped_count,
        failed_count,
        github_step_summary: None,
    };
    if request.github_summary {
        report.github_step_summary = Some(format_github_step_summary(&report));
    }
    Ok(report)
}

fn format_gib(bytes: u64) -> String {
    format!("{:.2} GiB", bytes as f64 / BYTES_PER_GIB)
}

/// Formats a [`CiCleanReport`] as a clean Markdown summary suitable for `$GITHUB_STEP_SUMMARY`.
#[must_use]
pub fn format_github_step_summary(report: &CiCleanReport) -> String {
    let status = if report.target_met {
        "Target Met"
    } else {
        "Partial (target not fully reached)"
    };
    let mode = if report.dry_run { "Dry-Run" } else { "Live" };
    let mut md = String::new();
    md.push_str("### Broomie CI Runner Reclaim Summary\n\n");
    md.push_str(&format!(
        "- **Mode:** {mode} (`max_risk = {:?}`)\n",
        report.max_risk
    ));
    md.push_str(&format!("- **Status:** {status}\n"));
    md.push_str(&format!(
        "- **Initial Free:** {} ({} bytes)\n",
        format_gib(report.initial_free_bytes),
        report.initial_free_bytes
    ));
    md.push_str(&format!(
        "- **Final Free:** {} ({} bytes)\n",
        format_gib(report.final_free_bytes),
        report.final_free_bytes
    ));
    md.push_str(&format!(
        "- **Target Free:** {} ({} bytes)\n",
        format_gib(report.target_free_bytes),
        report.target_free_bytes
    ));
    md.push_str(&format!(
        "- **Reclaimed:** {} ({} item(s), {} skipped, {} failed)\n\n",
        format_gib(report.reclaimed_bytes),
        report.items_cleaned.len(),
        report.skipped_count,
        report.failed_count
    ));

    if !report.items_cleaned.is_empty() {
        md.push_str("| Item | Category | Risk | Reclaimed | Path |\n");
        md.push_str("| --- | --- | --- | ---: | --- |\n");
        for item in &report.items_cleaned {
            let label = item.label.replace('|', "\\|");
            let path = item.path.display().to_string().replace('|', "\\|");
            md.push_str(&format!(
                "| {label} | {:?} | {:?} | {} | `{path}` |\n",
                item.category,
                item.risk,
                format_gib(item.reclaimed_bytes),
            ));
        }
    }
    md
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use broomie_cleaners::CleanMethod;
    use std::cell::Cell;

    fn make_item(id: &str, size_bytes: u64, risk: RiskLevel) -> CleanItem {
        CleanItem {
            id: id.to_string(),
            cleaner_id: "dev.toolchains".to_string(),
            label: id.to_string(),
            path: PathBuf::from(format!("/tmp/ci/{id}")),
            allowed_root: Some(PathBuf::from("/tmp/ci")),
            size_bytes,
            file_count: 1,
            category: CleanerCategory::DevGlobal,
            risk,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }
    }

    #[test]
    fn ci_clean_stops_immediately_at_watermark_and_formats_step_summary() {
        let gib = 1024_u64 * 1024 * 1024;
        let free = Cell::new(2 * gib);
        let items = vec![
            make_item("small", gib / 2, RiskLevel::Safe),
            make_item("large", 3 * gib, RiskLevel::Safe),
            make_item("medium", 2 * gib, RiskLevel::Safe),
            make_item("moderate_ignored", 5 * gib, RiskLevel::Moderate),
        ];
        let req = CiCleanRequest {
            target_free_gb: 6.0,
            dry_run: false,
            github_summary: true,
            categories: Vec::new(),
            max_risk: RiskLevel::Safe,
            target_mount: None,
        };
        let report = run_ci_clean_with(
            &req,
            &items,
            || free.get(),
            |item, _dry| {
                free.set(free.get() + item.size_bytes);
                Ok(item.size_bytes)
            },
        )
        .unwrap();

        assert!(report.target_met);
        // Should clean "large" (2 + 3 = 5 GiB) then "medium" (5 + 2 = 7 GiB >= 6 GiB) and STOP before "small"!
        assert_eq!(report.items_cleaned.len(), 2);
        assert_eq!(report.items_cleaned[0].id, "large");
        assert_eq!(report.items_cleaned[1].id, "medium");
        assert_eq!(report.reclaimed_bytes, 5 * gib);
        let md = report.github_step_summary.as_deref().unwrap();
        assert!(md.contains("Broomie CI Runner Reclaim Summary"));
        assert!(md.contains("Target Met"));
        assert!(md.contains("| large |"));
    }
}
