use std::collections::HashSet;
use std::path::PathBuf;

use broomie_analyzer::{AppRemnant, AppSource, InstalledApp, find_app_remnants};
use broomie_monitor::{SentinelCandidate, SentinelTriggerKind, send_sentinel_notification};
use broomie_platform::StandardPaths;
use broomie_storage::{SentinelEventRecord, StorageDb};
use chrono::Utc;

use crate::error::BroomieError;

/// Handles an observed [`SentinelCandidate`] removal or trash event in strictly read-only mode.
///
/// Discovers leftover application remnants matching `candidate.app_name` (synthesizing a temporary
/// [`InstalledApp`] descriptor so discovery works even after the `.app` or `.desktop` launcher was
/// removed), optionally persists a [`SentinelEventRecord`] to `db`, and optionally sends a
/// non-destructive desktop notification prompting the user to review before cleaning.
///
/// **Safety invariant:** Never deletes, trashes, or modifies any user files.
pub fn handle_sentinel_candidate(
    paths: &StandardPaths,
    db: Option<&StorageDb>,
    candidate: &SentinelCandidate,
    send_notification: bool,
) -> Result<SentinelEventRecord, BroomieError> {
    let synthetic_app = synthesize_installed_app(candidate);
    let installed = [synthetic_app];

    let mut discovered: Vec<AppRemnant> = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    for remnant in find_app_remnants(paths, &installed, Some(candidate.app_name.as_str()))? {
        if seen_paths.insert(remnant.path.clone()) {
            discovered.push(remnant);
        }
    }

    if !installed[0]
        .identifier
        .eq_ignore_ascii_case(&candidate.app_name)
    {
        for remnant in find_app_remnants(paths, &installed, Some(installed[0].identifier.as_str()))?
        {
            if seen_paths.insert(remnant.path.clone()) {
                discovered.push(remnant);
            }
        }
    }

    discovered.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    let remnant_count = discovered.len() as u64;
    let remnant_bytes: u64 = discovered
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));

    let event_kind = trigger_kind_tag(candidate.trigger_kind).to_string();
    let remnant_entries: Vec<serde_json::Value> = discovered
        .iter()
        .map(|r| {
            serde_json::json!({
                "path": r.path.to_string_lossy(),
                "size_bytes": r.size_bytes,
                "kind": format!("{:?}", r.kind),
            })
        })
        .collect();
    let detail_json = serde_json::json!({
        "trigger_kind": event_kind,
        "remnants": remnant_entries,
    })
    .to_string();

    let mut record = SentinelEventRecord {
        id: None,
        captured_at: Utc::now(),
        app_name: candidate.app_name.clone(),
        trigger_path: candidate.trigger_path.to_string_lossy().into_owned(),
        event_kind,
        remnant_count,
        remnant_bytes,
        detail_json,
        acknowledged: false,
    };

    if let Some(storage) = db {
        let id = storage.record_sentinel_event(&record)?;
        record.id = Some(id);
    }

    if send_notification {
        let size_text = format_human_bytes(remnant_bytes);
        let noun = if remnant_count == 1 {
            "remnant"
        } else {
            "remnants"
        };
        let body = format!(
            "Detected removed app '{}' ({} {}, {}). Run 'broomie uninstall \"{}\" --remnants-only' to review.",
            candidate.app_name, remnant_count, noun, size_text, candidate.app_name
        );
        let _ = send_sentinel_notification("Broomie Sentinel", &body);
    }

    Ok(record)
}

fn synthesize_installed_app(candidate: &SentinelCandidate) -> InstalledApp {
    let identifier = candidate
        .trigger_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&candidate.app_name)
        .to_string();

    let source = match candidate
        .trigger_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("app") => AppSource::MacAppBundle,
        _ => AppSource::Other,
    };

    InstalledApp {
        name: candidate.app_name.clone(),
        identifier,
        version: None,
        install_path: Some(candidate.trigger_path.clone()),
        estimated_size_bytes: None,
        source,
    }
}

fn trigger_kind_tag(kind: SentinelTriggerKind) -> &'static str {
    match kind {
        SentinelTriggerKind::AppRemoved => "app_removed",
        SentinelTriggerKind::AppTrashed => "app_trashed",
        SentinelTriggerKind::DesktopEntryRemoved => "desktop_entry_removed",
    }
}

fn format_human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}
