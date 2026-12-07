use chrono::Utc;
use serde::{Deserialize, Serialize};

use broomie_platform::process::{
    ProcessInfo, ProcessInspector, ProcessSignaler, SignalKind, compute_protected_ancestors,
    ensure_not_critical_sleep_target,
};
use broomie_storage::{AppSleepStateRecord, StorageDb};

use crate::error::BroomieError;

/// Allowed skew (seconds) when comparing a persisted process start time with the live one.
const START_TIME_TOLERANCE_SECS: u64 = 1;

fn current_platform_tag() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

/// Persisted identity of a suspended process: the PID plus its start time, so a recycled PID
/// belonging to an unrelated process is never sent `SIGCONT` on wake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SuspendedPid {
    pid: u32,
    start_time_secs: u64,
}

/// Accepts both the current `[{pid, start_time_secs}]` encoding and the legacy bare `[pid]`
/// encoding (legacy entries carry an unknown start time of `0`).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StoredPid {
    Tracked(SuspendedPid),
    Legacy(u32),
}

fn parse_suspended_pids(raw: &str) -> Result<Vec<SuspendedPid>, BroomieError> {
    let entries: Vec<StoredPid> = serde_json::from_str(raw).map_err(|e| {
        BroomieError::Other(format!(
            "corrupt suspended PID list in app sleep state: {e}"
        ))
    })?;
    Ok(entries
        .into_iter()
        .map(|entry| match entry {
            StoredPid::Tracked(tracked) => tracked,
            StoredPid::Legacy(pid) => SuspendedPid {
                pid,
                start_time_secs: 0,
            },
        })
        .collect())
}

/// Returns `true` when `live` is (as far as can be verified) the same process that was
/// suspended: matching start time when both are known, and never a process that started after
/// the app was put to sleep.
fn is_same_process(target: &SuspendedPid, live: &ProcessInfo, slept_at_ms: i64) -> bool {
    if live.pid != target.pid {
        return false;
    }
    if target.start_time_secs != 0 && live.start_time_secs != 0 {
        return live.start_time_secs.abs_diff(target.start_time_secs) <= START_TIME_TOLERANCE_SECS;
    }
    if live.start_time_secs != 0 && slept_at_ms > 0 {
        let slept_at_secs = u64::try_from(slept_at_ms / 1000).unwrap_or(0);
        if live.start_time_secs > slept_at_secs.saturating_add(START_TIME_TOLERANCE_SECS) {
            // Started after the sleep: the original PID was recycled.
            return false;
        }
    }
    true
}

/// Puts an application's target processes to reversible sleep (`SignalKind::SigStop`) after
/// verifying critical-target & protected-ancestor guards, persisting state into `StorageDb`.
///
/// Every target PID must be present in the live process list (fail closed), each suspended
/// process is persisted with its start time, and already-stopped processes are resumed if
/// persistence fails. Background `unit_names` (OS services) are not supported yet and are
/// rejected explicitly instead of being silently recorded as asleep.
#[allow(clippy::too_many_arguments)]
pub fn sleep_app(
    storage: &StorageDb,
    inspector: &dyn ProcessInspector,
    signaler: &dyn ProcessSignaler,
    app_id: &str,
    display_name: &str,
    pids: &[u32],
    unit_names: &[String],
    dry_run: bool,
) -> Result<AppSleepStateRecord, BroomieError> {
    let app_id = app_id.trim();
    if app_id.is_empty() {
        return Err(BroomieError::Other(
            "sleep_app requires a non-empty app_id".to_string(),
        ));
    }
    if !unit_names.is_empty() {
        return Err(BroomieError::Other(format!(
            "sleeping background service units is not supported yet (requested: {}); pass PIDs instead",
            unit_names.join(", ")
        )));
    }
    if pids.is_empty() {
        return Err(BroomieError::Other(
            "sleep_app requires at least one PID".to_string(),
        ));
    }

    let procs = inspector
        .list_processes()
        .map_err(|e| BroomieError::Other(e.to_string()))?;
    let self_pid = std::process::id();
    let protected = compute_protected_ancestors(self_pid, &procs);

    let mut estimated_ram_bytes = 0u64;
    let mut targets: Vec<SuspendedPid> = Vec::with_capacity(pids.len());
    for &pid in pids {
        if pid <= 1 || pid == self_pid || protected.contains(&pid) {
            return Err(BroomieError::Other(format!(
                "refusing to sleep protected init, self, or ancestor PID {pid}"
            )));
        }
        let Some(info) = procs.iter().find(|p| p.pid == pid) else {
            return Err(BroomieError::Other(format!(
                "refusing to sleep PID {pid}: process not found (cannot verify it is not critical)"
            )));
        };
        ensure_not_critical_sleep_target(info).map_err(|e| BroomieError::Other(e.to_string()))?;
        if targets.iter().any(|t| t.pid == pid) {
            continue;
        }
        estimated_ram_bytes = estimated_ram_bytes.saturating_add(info.memory_bytes);
        targets.push(SuspendedPid {
            pid,
            start_time_secs: info.start_time_secs,
        });
    }

    let now_ms = Utc::now().timestamp_millis();
    let suspended_pids_json =
        serde_json::to_string(&targets).map_err(|e| BroomieError::Other(e.to_string()))?;
    let disabled_units_json = "[]".to_string();

    if dry_run {
        return Ok(AppSleepStateRecord {
            app_id: app_id.to_string(),
            display_name: display_name.to_string(),
            platform: current_platform_tag().to_string(),
            state: "dry_run_sleep".to_string(),
            suspended_pids_json,
            disabled_units_json,
            estimated_ram_bytes,
            slept_at_ms: now_ms,
            woken_at_ms: None,
        });
    }

    let mut stopped_pids = Vec::with_capacity(targets.len());
    for target in &targets {
        if let Err(err) = signaler.send_signal(target.pid, SignalKind::SigStop) {
            // Roll back any already-paused processes in the same app batch.
            for &prev_pid in &stopped_pids {
                drop(signaler.send_signal(prev_pid, SignalKind::SigCont));
            }
            return Err(BroomieError::Other(format!(
                "failed to pause PID {} for app '{app_id}': {err}",
                target.pid
            )));
        }
        stopped_pids.push(target.pid);
    }

    let record = AppSleepStateRecord {
        app_id: app_id.to_string(),
        display_name: display_name.to_string(),
        platform: current_platform_tag().to_string(),
        state: "sleeping".to_string(),
        suspended_pids_json,
        disabled_units_json,
        estimated_ram_bytes,
        slept_at_ms: now_ms,
        woken_at_ms: None,
    };
    if let Err(err) = storage.upsert_app_sleep_state(&record) {
        // Never leave processes frozen without a persisted record to wake them from.
        for &pid in &stopped_pids {
            drop(signaler.send_signal(pid, SignalKind::SigCont));
        }
        return Err(err.into());
    }
    Ok(record)
}

/// Wakes a previously slept application (`SignalKind::SigCont`) and updates `StorageDb`.
///
/// Only processes whose identity (PID + start time) still matches the suspended process are
/// resumed. Every PID is attempted even if an earlier one fails; when some live targets could
/// not be resumed the record stays `sleeping` with only those PIDs, and an error lists them.
pub fn wake_app(
    storage: &StorageDb,
    inspector: &dyn ProcessInspector,
    signaler: &dyn ProcessSignaler,
    app_id: &str,
    dry_run: bool,
) -> Result<AppSleepStateRecord, BroomieError> {
    let app_id = app_id.trim();
    if app_id.is_empty() {
        return Err(BroomieError::Other(
            "wake_app requires a non-empty app_id".to_string(),
        ));
    }
    let existing = storage
        .get_app_sleep_state(app_id)?
        .ok_or_else(|| BroomieError::Other(format!("no app sleep state found for '{app_id}'")))?;

    let targets = parse_suspended_pids(&existing.suspended_pids_json)?;
    let now_ms = Utc::now().timestamp_millis();

    if dry_run {
        let mut preview = existing;
        preview.state = "dry_run_wake".to_string();
        preview.woken_at_ms = Some(now_ms);
        return Ok(preview);
    }

    let live_procs = inspector
        .list_processes()
        .map_err(|e| BroomieError::Other(e.to_string()))?;
    let mut failed: Vec<SuspendedPid> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    for target in &targets {
        let Some(live) = live_procs.iter().find(|p| p.pid == target.pid) else {
            continue; // Process already exited; nothing to resume.
        };
        if !is_same_process(target, live, existing.slept_at_ms) {
            tracing::warn!(
                pid = target.pid,
                app_id,
                "skipping SIGCONT: PID was recycled by a different process"
            );
            continue;
        }
        if let Err(err) = signaler.send_signal(target.pid, SignalKind::SigCont) {
            warnings.push(format!("PID {}: {err}", target.pid));
            failed.push(*target);
        }
    }

    let mut updated = existing;
    if !failed.is_empty() {
        updated.suspended_pids_json =
            serde_json::to_string(&failed).map_err(|e| BroomieError::Other(e.to_string()))?;
        storage.upsert_app_sleep_state(&updated)?;
        return Err(BroomieError::Other(format!(
            "failed to wake {} process(es) for app '{app_id}': {}",
            failed.len(),
            warnings.join("; ")
        )));
    }

    updated.state = "woken".to_string();
    updated.woken_at_ms = Some(now_ms);
    storage.upsert_app_sleep_state(&updated)?;
    Ok(updated)
}

/// Lists all persisted application sleep records.
pub fn list_app_sleep_states(
    storage: &StorageDb,
) -> Result<Vec<AppSleepStateRecord>, BroomieError> {
    Ok(storage.list_app_sleep_states()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc_with(pid: u32, start: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: Some(1),
            pgid: Some(pid),
            name: "app".to_string(),
            cmd: vec!["app".to_string()],
            exe: None,
            cwd: None,
            status: broomie_platform::process::ProcessStatus::Running,
            cpu_percent: 0.0,
            memory_bytes: 0,
            written_bytes: 0,
            start_time_secs: start,
            run_time_secs: 0,
            listening_ports: Vec::new(),
        }
    }

    #[test]
    fn parses_legacy_and_tracked_pid_encodings() {
        assert_eq!(
            parse_suspended_pids("[10,11]").unwrap(),
            vec![
                SuspendedPid {
                    pid: 10,
                    start_time_secs: 0
                },
                SuspendedPid {
                    pid: 11,
                    start_time_secs: 0
                }
            ]
        );
        assert_eq!(
            parse_suspended_pids(r#"[{"pid":7,"start_time_secs":99}]"#).unwrap(),
            vec![SuspendedPid {
                pid: 7,
                start_time_secs: 99
            }]
        );
        assert!(parse_suspended_pids("not json").is_err());
    }

    #[test]
    fn recycled_pid_is_not_the_same_process() {
        let target = SuspendedPid {
            pid: 42,
            start_time_secs: 1_000,
        };
        assert!(is_same_process(&target, &proc_with(42, 1_000), 2_000_000));
        assert!(!is_same_process(&target, &proc_with(42, 5_000), 2_000_000));
        // Legacy entry: reject a process that started after the sleep timestamp.
        let legacy = SuspendedPid {
            pid: 42,
            start_time_secs: 0,
        };
        assert!(is_same_process(&legacy, &proc_with(42, 1_000), 2_000_000));
        assert!(!is_same_process(&legacy, &proc_with(42, 3_000), 2_000_000));
    }
}
