use broomie_cleaners::{CleanItem, ProjectActivityStatus, RiskLevel};
use broomie_monitor::SystemHealthScore;
use serde::{Deserialize, Serialize};

use crate::events::CleanSummary;
use crate::optimizer::OptimizationReport;

/// Aggregated read-only Smart Care assessment across safe junk, system optimizations,
/// coding-agent anomalies, and directory hygiene.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartCareReport {
    pub pre_health: Option<SystemHealthScore>,
    pub safe_clean_items: Vec<CleanItem>,
    pub safe_reclaimable_bytes: u64,
    pub skipped_non_safe_count: usize,
    pub optimizations: OptimizationReport,
    pub agent_anomalies: usize,
    pub hygiene_count: usize,
    pub duration_ms: u64,
}

/// Execution summary emitted by [`crate::CoreCommand::ApplySmartCareSafe`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartCareApplyResult {
    pub clean_summary: CleanSummary,
    pub skipped_non_safe_or_elevated: usize,
    pub post_health: Option<SystemHealthScore>,
    pub dry_run: bool,
}

/// Breakdown of non-safe items skipped by Smart Care 1-Click safety filtering, with counts and
/// sizes per reason bucket (an item matching multiple reasons is tallied in each applicable bucket).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartCareSkippedBreakdown {
    #[serde(default)]
    pub moderate_count: usize,
    #[serde(default)]
    pub moderate_bytes: u64,
    #[serde(default)]
    pub caution_count: usize,
    #[serde(default)]
    pub caution_bytes: u64,
    #[serde(default)]
    pub requires_elevation_count: usize,
    #[serde(default)]
    pub requires_elevation_bytes: u64,
    #[serde(default)]
    pub active_process_count: usize,
    #[serde(default)]
    pub active_process_bytes: u64,
}

/// Summarizes why non-safe items are excluded from Smart Care 1-Click safe cleaning.
#[must_use]
pub fn summarize_smart_care_skipped(items: &[CleanItem]) -> SmartCareSkippedBreakdown {
    let mut breakdown = SmartCareSkippedBreakdown::default();
    for item in items {
        let is_active = !item.active_pids.is_empty()
            || matches!(item.activity, Some(ProjectActivityStatus::Active { .. }));
        if item.risk == RiskLevel::Moderate {
            breakdown.moderate_count += 1;
            breakdown.moderate_bytes = breakdown.moderate_bytes.saturating_add(item.size_bytes);
        } else if item.risk == RiskLevel::Caution {
            breakdown.caution_count += 1;
            breakdown.caution_bytes = breakdown.caution_bytes.saturating_add(item.size_bytes);
        }
        if item.requires_elevation.is_some() {
            breakdown.requires_elevation_count += 1;
            breakdown.requires_elevation_bytes = breakdown
                .requires_elevation_bytes
                .saturating_add(item.size_bytes);
        }
        if is_active {
            breakdown.active_process_count += 1;
            breakdown.active_process_bytes = breakdown
                .active_process_bytes
                .saturating_add(item.size_bytes);
        }
    }
    breakdown
}

/// Filters `items` according to the strict Smart Care 1-Click safety contract.
///
/// Only accepts items that satisfy ALL of:
/// - `item.risk == RiskLevel::Safe`
/// - `item.requires_elevation.is_none()`
/// - `item.active_pids.is_empty()` and not [`ProjectActivityStatus::Active`]
///
/// Returns `(safe_items, skipped_count)`. `Moderate`, `Caution`, elevated, and active items are
/// NEVER accepted.
pub fn filter_smart_care_safe_items(items: &[CleanItem]) -> (Vec<CleanItem>, usize) {
    let mut safe_items = Vec::new();
    let mut skipped_count = 0usize;

    for item in items {
        let is_active = !item.active_pids.is_empty()
            || matches!(item.activity, Some(ProjectActivityStatus::Active { .. }));
        if item.risk == RiskLevel::Safe && item.requires_elevation.is_none() && !is_active {
            safe_items.push(item.clone());
        } else {
            skipped_count += 1;
        }
    }

    (safe_items, skipped_count)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use broomie_cleaners::{CleanMethod, CleanerCategory};
    use broomie_platform::{ElevationPlan, ElevationTool};

    use super::*;

    fn mk_item(
        id: &str,
        risk: RiskLevel,
        bytes: u64,
        elevated: bool,
        active_pids: Vec<u32>,
    ) -> CleanItem {
        CleanItem {
            id: id.to_string(),
            cleaner_id: "test".to_string(),
            label: id.to_string(),
            path: PathBuf::from(format!("/tmp/{id}")),
            allowed_root: None,
            size_bytes: bytes,
            file_count: 1,
            category: CleanerCategory::System,
            risk,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: elevated.then(|| ElevationPlan {
                tool: ElevationTool::Sudo,
                command: "sudo".to_string(),
                args: vec!["rm".to_string()],
                description: "test".to_string(),
                requires_tty: false,
                target_program: "rm".to_string(),
                target_args: Vec::new(),
                supports_password_stdin: false,
            }),
            active_pids,
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }
    }

    #[test]
    fn summarize_smart_care_skipped_counts_and_bytes_per_reason() {
        let items = [
            mk_item("safe", RiskLevel::Safe, 100, false, vec![]),
            mk_item("mod", RiskLevel::Moderate, 200, false, vec![]),
            mk_item("caution-elev", RiskLevel::Caution, 400, true, vec![]),
            mk_item("active", RiskLevel::Safe, 800, false, vec![42]),
        ];
        let b = summarize_smart_care_skipped(&items);
        assert_eq!(b.moderate_count, 1);
        assert_eq!(b.moderate_bytes, 200);
        assert_eq!(b.caution_count, 1);
        assert_eq!(b.caution_bytes, 400);
        assert_eq!(b.requires_elevation_count, 1);
        assert_eq!(b.requires_elevation_bytes, 400);
        assert_eq!(b.active_process_count, 1);
        assert_eq!(b.active_process_bytes, 800);
    }
}
