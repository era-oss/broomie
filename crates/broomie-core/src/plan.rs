use broomie_cleaners::CleanItem;
use broomie_platform::sha256_hex;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::{DeletionMode, ScanProfile};
use crate::engine::scan_clean::compute_scan_totals;
use crate::error::BroomieError;

/// Current schema version for deterministic [`CleanupPlan`] artifacts.
pub const CLEANUP_PLAN_VERSION: u32 = 1;

/// Signed, deterministic cleanup plan emitted by [`crate::CoreCommand::GenerateCleanupPlan`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupPlan {
    pub version: u32,
    pub created_at: DateTime<Utc>,
    pub profile: ScanProfile,
    pub deletion_mode: DeletionMode,
    pub items: Vec<CleanItem>,
    pub total_bytes: u64,
    pub selected_bytes: u64,
    pub plan_sha256: String,
}

#[derive(Serialize)]
struct CanonicalUnsignedPlan<'a> {
    version: u32,
    profile: ScanProfile,
    deletion_mode: DeletionMode,
    items: &'a [CleanItem],
    total_bytes: u64,
    selected_bytes: u64,
}

fn sort_items_deterministically(items: &mut [CleanItem]) {
    items.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.cleaner_id.cmp(&b.cleaner_id))
            .then_with(|| a.label.cmp(&b.label))
            .then_with(|| a.size_bytes.cmp(&b.size_bytes))
            .then_with(|| a.file_count.cmp(&b.file_count))
    });
}

fn compute_plan_sha256(
    version: u32,
    profile: ScanProfile,
    deletion_mode: DeletionMode,
    items: &[CleanItem],
    total_bytes: u64,
    selected_bytes: u64,
) -> Result<String, BroomieError> {
    let payload = CanonicalUnsignedPlan {
        version,
        profile,
        deletion_mode,
        items,
        total_bytes,
        selected_bytes,
    };
    let canonical_json = serde_json::to_vec(&payload).map_err(|err| {
        BroomieError::Other(format!("failed to serialize canonical cleanup plan: {err}"))
    })?;
    Ok(sha256_hex(&canonical_json))
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Builds a deterministic, SHA-256-signed [`CleanupPlan`] from scanned `items`.
///
/// Items are sorted deterministically by path and identifier, and `plan_sha256` is computed over
/// canonical JSON of the unsigned plan fields so identical inputs always yield the same digest.
pub fn build_cleanup_plan(
    profile: ScanProfile,
    deletion_mode: DeletionMode,
    mut items: Vec<CleanItem>,
) -> Result<CleanupPlan, BroomieError> {
    sort_items_deterministically(&mut items);
    let (total_bytes, selected_bytes) = compute_scan_totals(&items);
    let plan_sha256 = compute_plan_sha256(
        CLEANUP_PLAN_VERSION,
        profile,
        deletion_mode,
        &items,
        total_bytes,
        selected_bytes,
    )?;

    Ok(CleanupPlan {
        version: CLEANUP_PLAN_VERSION,
        created_at: Utc::now(),
        profile,
        deletion_mode,
        items,
        total_bytes,
        selected_bytes,
        plan_sha256,
    })
}

/// Verifies both internal integrity (`plan.plan_sha256`) and an optional caller-supplied
/// `expected_sha256`, failing closed on any version mismatch, malformed hash, or tampering.
pub fn verify_cleanup_plan(
    plan: &CleanupPlan,
    expected_sha256: Option<&str>,
) -> Result<(), BroomieError> {
    if plan.version != CLEANUP_PLAN_VERSION {
        return Err(BroomieError::Other(format!(
            "unsupported cleanup plan version {}: expected {CLEANUP_PLAN_VERSION}",
            plan.version
        )));
    }
    if !is_valid_sha256_hex(&plan.plan_sha256) {
        return Err(BroomieError::Other(
            "cleanup plan integrity check failed: malformed or missing plan_sha256".to_string(),
        ));
    }

    let (expected_total, expected_selected) = compute_scan_totals(&plan.items);
    if plan.total_bytes != expected_total || plan.selected_bytes != expected_selected {
        return Err(BroomieError::Other(
            "cleanup plan integrity check failed: byte totals do not match plan items".to_string(),
        ));
    }

    let computed = compute_plan_sha256(
        plan.version,
        plan.profile,
        plan.deletion_mode,
        &plan.items,
        plan.total_bytes,
        plan.selected_bytes,
    )?;

    if plan.plan_sha256 != computed {
        return Err(BroomieError::Other(format!(
            "cleanup plan integrity check failed: plan_sha256 mismatch (stored {}, computed {computed})",
            plan.plan_sha256
        )));
    }

    if let Some(expected) = expected_sha256 {
        let trimmed = expected.trim();
        if !is_valid_sha256_hex(trimmed) {
            return Err(BroomieError::Other(
                "cleanup plan verification failed: expected_sha256 is not a valid 64-character hex digest"
                    .to_string(),
            ));
        }
        if !computed.eq_ignore_ascii_case(trimmed) {
            return Err(BroomieError::Other(format!(
                "cleanup plan SHA-256 mismatch: expected {trimmed}, computed {computed}"
            )));
        }
    }

    Ok(())
}
