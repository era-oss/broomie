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
