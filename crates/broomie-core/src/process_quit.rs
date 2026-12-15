use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use broomie_cleaners::fs_util::normalize_proc_token;
use broomie_cleaners::{CleanItem, CleanerCategory, ProjectActivityStatus, matching_process_pids};
use broomie_platform::{
    PlatformError, ProcessInfo, ProcessInspector, ProcessSignaler, SignalKind,
    compute_protected_ancestors, extract_macos_app_bundle_name, is_critical_session_process,
};
use serde::{Deserialize, Serialize};

/// Default grace period when waiting for processes to exit cleanly before reporting `still_running`.
pub const DEFAULT_QUIT_GRACE_TIMEOUT: Duration = Duration::from_secs(2);
const QUIT_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Classification of a running process that blocks cleanup of selected items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BlockingProcessKind {
    GuiApp,
    CliOrBackground,
    BuildProcess,
    ProtectedAncestor,
    SystemService,
}

/// Live OS process metadata captured at blocker inspection time for safe identity verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockingProcessInstance {
    pub pid: u32,
    pub name: String,
    pub start_time_secs: u64,
    #[serde(default)]
    pub bundle_name: Option<String>,
    #[serde(default)]
    pub exe_path: Option<PathBuf>,
}

/// Aggregated group of related blocking processes (for example, all helper processes of an app).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockingProcessGroup {
    pub group_key: String,
    pub display_name: String,
    pub kind: BlockingProcessKind,
    pub terminable: bool,
    #[serde(default)]
    pub non_terminable_reason: Option<String>,
    pub processes: Vec<BlockingProcessInstance>,
    pub affected_item_ids: Vec<String>,
    pub affected_item_labels: Vec<String>,
    pub total_affected_bytes: u64,
}

/// Result of inspecting live processes that would block cleaning `items`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActiveCleanBlockersReport {
    pub groups: Vec<BlockingProcessGroup>,
    pub affected_item_ids: Vec<String>,
    #[serde(default)]
    pub probe_error: Option<String>,
}

/// Process target passed from UI/CLI to [`quit_blocking_processes`], carrying `(pid, name, start_time_secs)`
/// identity so PID reuse can never signal an unrelated process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuitProcessTarget {
    pub pid: u32,
    pub name: String,
    pub start_time_secs: u64,
}

/// Outcome of requesting termination across a set of blocking processes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct QuitBlockingReport {
    pub terminated_pids: Vec<u32>,
    pub still_running: Vec<BlockingProcessInstance>,
    pub skipped_protected: Vec<u32>,
    pub failed: Vec<(u32, String)>,
}

/// Inspects live running processes against `items` (`guard_process_names`, scan-time `active_pids`,
/// and active `ProjectActivityStatus::Active`) and groups blockers for pre-clean confirmation.
pub fn inspect_active_clean_blockers(
    items: &[CleanItem],
    inspector: &dyn ProcessInspector,
) -> ActiveCleanBlockersReport {
    let procs = match inspector.list_processes_light() {
        Ok(p) => p,
        Err(err) => {
            let affected_item_ids: Vec<String> = items
                .iter()
                .filter(|item| item_might_have_process_blockers(item))
                .map(|item| item.id.clone())
                .collect();
            return ActiveCleanBlockersReport {
                groups: Vec::new(),
                affected_item_ids,
                probe_error: Some(err.to_string()),
            };
        }
    };

    let protected: HashSet<u32> = compute_protected_ancestors(inspector.current_pid(), &procs)
        .into_iter()
        .collect();
    let proc_by_pid: HashMap<u32, &ProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();

    struct GroupAcc<'a> {
        group_key: String,
        display_name: String,
        kind: BlockingProcessKind,
        terminable: bool,
        non_terminable_reason: Option<String>,
        processes_by_pid: BTreeMap<u32, BlockingProcessInstance>,
        affected_items_by_id: BTreeMap<String, (&'a str, u64)>,
    }

    let mut groups: BTreeMap<String, GroupAcc<'_>> = BTreeMap::new();
    let mut affected_item_ids_set: HashSet<String> = HashSet::new();

    for item in items {
        let mut matched_pids = Vec::new();
        if !item.guard_process_names.is_empty() {
            matched_pids.extend(matching_process_pids(&procs, &item.guard_process_names));
        }
        for &pid in &item.active_pids {
            if proc_by_pid.contains_key(&pid) && !matched_pids.contains(&pid) {
                matched_pids.push(pid);
            }
        }
        if let Some(ProjectActivityStatus::Active { pids }) = &item.activity {
            for &pid in pids {
                if proc_by_pid.contains_key(&pid) && !matched_pids.contains(&pid) {
                    matched_pids.push(pid);
                }
            }
        }
        if matched_pids.is_empty() {
            continue;
        }
        matched_pids.sort_unstable();
        matched_pids.dedup();
        affected_item_ids_set.insert(item.id.clone());

        for pid in matched_pids {
            let Some(&proc_info) = proc_by_pid.get(&pid) else {
                continue;
            };
            let bundle_name =
                extract_macos_app_bundle_name(proc_info.exe.as_deref(), &proc_info.cmd);
            let is_protected = protected.contains(&pid);
            let is_critical = is_critical_session_process(proc_info);

            let (kind, terminable, non_terminable_reason) = if is_protected {
                (
                    BlockingProcessKind::ProtectedAncestor,
                    false,
                    Some(
                        "Protected process: Broomie itself or a parent shell/terminal".to_string(),
                    ),
                )
            } else if is_critical {
                (
                    BlockingProcessKind::SystemService,
                    false,
                    Some(
                        "Critical OS or desktop session service cannot be quit automatically"
                            .to_string(),
                    ),
                )
            } else if is_project_build_blocker(item, bundle_name.as_deref()) {
                (BlockingProcessKind::BuildProcess, true, None)
            } else if bundle_name.is_some() || is_likely_gui_app(proc_info, item) {
                (BlockingProcessKind::GuiApp, true, None)
            } else {
                (BlockingProcessKind::CliOrBackground, true, None)
            };

            let group_key =
                compute_group_key(proc_info, item, kind, terminable, bundle_name.as_deref());
            let preferred_label =
                compute_group_display_name(proc_info, item, kind, bundle_name.as_deref());

            let acc = groups.entry(group_key.clone()).or_insert_with(|| GroupAcc {
                group_key: group_key.clone(),
                display_name: preferred_label.clone(),
                kind,
                terminable,
                non_terminable_reason: non_terminable_reason.clone(),
                processes_by_pid: BTreeMap::new(),
                affected_items_by_id: BTreeMap::new(),
            });

            acc.processes_by_pid
                .entry(pid)
                .or_insert_with(|| BlockingProcessInstance {
                    pid: proc_info.pid,
                    name: proc_info.name.clone(),
                    start_time_secs: proc_info.start_time_secs,
                    bundle_name,
                    exe_path: proc_info.exe.clone(),
                });
            acc.affected_items_by_id
                .entry(item.id.clone())
                .or_insert((item.label.as_str(), item.size_bytes));
        }
    }

    let mut result_groups: Vec<BlockingProcessGroup> = groups
        .into_values()
        .map(|acc| {
            let total_affected_bytes = acc
                .affected_items_by_id
                .values()
                .fold(0u64, |sum, (_, bytes)| sum.saturating_add(*bytes));
            let affected_item_ids: Vec<String> = acc.affected_items_by_id.keys().cloned().collect();
            let affected_item_labels: Vec<String> = acc
                .affected_items_by_id
                .values()
                .map(|(lbl, _)| (*lbl).to_string())
                .collect();
            let processes: Vec<BlockingProcessInstance> =
                acc.processes_by_pid.into_values().collect();
            BlockingProcessGroup {
                group_key: acc.group_key,
                display_name: acc.display_name,
                kind: acc.kind,
                terminable: acc.terminable,
                non_terminable_reason: acc.non_terminable_reason,
                processes,
                affected_item_ids,
                affected_item_labels,
                total_affected_bytes,
            }
        })
        .collect();

    // Sort terminable groups first, then larger affected bytes, then name for deterministic UI.
    result_groups.sort_by(|a, b| {
        b.terminable
            .cmp(&a.terminable)
            .then_with(|| b.total_affected_bytes.cmp(&a.total_affected_bytes))
            .then_with(|| a.display_name.cmp(&b.display_name))
            .then_with(|| a.group_key.cmp(&b.group_key))
    });

    let mut affected_item_ids: Vec<String> = affected_item_ids_set.into_iter().collect();
    affected_item_ids.sort();

    ActiveCleanBlockersReport {
        groups: result_groups,
        affected_item_ids,
        probe_error: None,
    }
}

/// Terminates the requested `targets` (gracefully when `force == false`, via `SIGKILL` when
/// `force == true`), enforcing ancestor protection, critical-session exclusion, and
/// `(pid, name, start_time_secs)` identity re-verification before sending any signal.
pub async fn quit_blocking_processes(
    targets: &[QuitProcessTarget],
    force: bool,
    grace_timeout: Duration,
    inspector: &dyn ProcessInspector,
    signaler: &dyn ProcessSignaler,
) -> QuitBlockingReport {
    let mut report = QuitBlockingReport::default();
    if targets.is_empty() {
        return report;
    }

    let procs = match inspector.list_processes_light() {
        Ok(p) => p,
        Err(err) => {
            let reason = err.to_string();
            for target in targets {
                report.failed.push((target.pid, reason.clone()));
            }
            return report;
        }
    };

    let protected: HashSet<u32> = compute_protected_ancestors(inspector.current_pid(), &procs)
        .into_iter()
        .collect();
    let proc_by_pid: HashMap<u32, &ProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();

    let mut seen_pids = HashSet::new();
    let mut bundle_quit_dispatched: HashMap<String, bool> = HashMap::new();
    let mut pending: Vec<(QuitProcessTarget, BlockingProcessInstance)> = Vec::new();

    for target in targets {
        if !seen_pids.insert(target.pid) {
            continue;
        }
        if target.pid <= 1 || protected.contains(&target.pid) {
            report.skipped_protected.push(target.pid);
            continue;
        }

        let Some(&live) = proc_by_pid.get(&target.pid) else {
            report.terminated_pids.push(target.pid);
            continue;
        };

        if is_critical_session_process(live) {
            report.skipped_protected.push(target.pid);
            continue;
        }

        if !matches_target_identity(target, live) {
            report.failed.push((
                target.pid,
                format!(
                    "PID {} identity changed (expected '{}', started {}; found '{}', started {})",
                    target.pid,
                    target.name,
                    target.start_time_secs,
                    live.name,
                    live.start_time_secs
                ),
            ));
            continue;
        }

        let bundle_name = extract_macos_app_bundle_name(live.exe.as_deref(), &live.cmd);
        let instance = BlockingProcessInstance {
            pid: live.pid,
            name: live.name.clone(),
            start_time_secs: live.start_time_secs,
            bundle_name: bundle_name.clone(),
            exe_path: live.exe.clone(),
        };

        if force {
            match signaler.send_signal(target.pid, SignalKind::SigKill) {
                Ok(()) => pending.push((target.clone(), instance)),
                Err(PlatformError::ProtectedProcess { .. }) => {
                    report.skipped_protected.push(target.pid);
                }
                Err(err) => {
                    report.failed.push((target.pid, err.to_string()));
                }
            }
            continue;
        }

        let bundle_key = bundle_name.as_deref().map(str::to_ascii_lowercase);
        let handled_by_app_quit = if let Some(cached) = bundle_key
            .as_ref()
            .and_then(|key| bundle_quit_dispatched.get(key).copied())
        {
            cached
        } else {
            match signaler.request_graceful_app_quit(live) {
                Ok(dispatched) => {
                    if let Some(key) = bundle_key {
                        bundle_quit_dispatched.insert(key, dispatched);
                    }
                    dispatched
                }
                Err(PlatformError::ProtectedProcess { .. }) => {
                    report.skipped_protected.push(target.pid);
                    continue;
                }
                Err(err) => {
                    report.failed.push((target.pid, err.to_string()));
                    continue;
                }
            }
        };

        if handled_by_app_quit {
            pending.push((target.clone(), instance));
            continue;
        }

        #[cfg(target_os = "windows")]
        {
            // Never escalate to TerminateProcess when force == false; surface as still_running
            // so the user can inspect or explicitly trigger Force Quit.
            report.still_running.push(instance);
        }
        #[cfg(not(target_os = "windows"))]
        {
            match signaler.send_signal(target.pid, SignalKind::SigTerm) {
                Ok(()) => pending.push((target.clone(), instance)),
                Err(PlatformError::ProtectedProcess { .. }) => {
                    report.skipped_protected.push(target.pid);
                }
                Err(err) => {
                    report.failed.push((target.pid, err.to_string()));
                }
            }
        }
    }

    if pending.is_empty() {
        return finalize_quit_report(report);
    }

    let deadline = Instant::now() + grace_timeout;
    loop {
        let mut next_pending = Vec::with_capacity(pending.len());
        match inspector.list_processes_light() {
            Ok(fresh) => {
                let fresh_by_pid: HashMap<u32, ProcessInfo> =
                    fresh.into_iter().map(|p| (p.pid, p)).collect();
                for (target, instance) in pending {
                    match fresh_by_pid.get(&target.pid) {
                        Some(live) if matches_target_identity(&target, live) => {
                            next_pending.push((target, instance));
                        }
                        _ => {
                            report.terminated_pids.push(target.pid);
                        }
                    }
                }
            }
            Err(_) => {
                for (target, instance) in pending {
                    if inspector.is_process_alive(target.pid) {
                        next_pending.push((target, instance));
                    } else {
                        report.terminated_pids.push(target.pid);
                    }
                }
            }
        }

        pending = next_pending;
        if pending.is_empty() {
            break;
        }

        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = QUIT_POLL_INTERVAL.min(deadline.saturating_duration_since(now));
        if step.is_zero() {
            break;
        }
        tokio::time::sleep(step).await;
    }

    for (_, instance) in pending {
        report.still_running.push(instance);
    }

    finalize_quit_report(report)
}

fn finalize_quit_report(mut report: QuitBlockingReport) -> QuitBlockingReport {
    report.terminated_pids.sort_unstable();
    report.terminated_pids.dedup();
    report.skipped_protected.sort_unstable();
    report.skipped_protected.dedup();
    report.still_running.sort_by_key(|p| p.pid);
    report.failed.sort_by_key(|(pid, _)| *pid);
    report
}

fn matches_target_identity(target: &QuitProcessTarget, live: &ProcessInfo) -> bool {
    if !target.name.is_empty() && !live.name.eq_ignore_ascii_case(&target.name) {
        return false;
    }
    if target.start_time_secs > 0
        && live.start_time_secs > 0
        && target.start_time_secs != live.start_time_secs
    {
        return false;
    }
    true
}

fn item_might_have_process_blockers(item: &CleanItem) -> bool {
    !item.active_pids.is_empty()
        || !item.guard_process_names.is_empty()
        || matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
}

fn is_project_build_blocker(item: &CleanItem, bundle_name: Option<&str>) -> bool {
    bundle_name.is_none()
        && (item.cleaner_id == "dev.projects"
            || item.cleaner_id == "dev.rust.sweep"
            || item.category == CleanerCategory::DevProject)
}

fn is_likely_gui_app(proc_info: &ProcessInfo, item: &CleanItem) -> bool {
    if item.category == CleanerCategory::Browser {
        return true;
    }
    if proc_info.exe.as_deref().is_some_and(|p| {
        let s = p.to_string_lossy();
        s.contains("/Applications/") || s.contains(".app/")
    }) {
        return true;
    }
    false
}

fn compute_group_key(
    proc_info: &ProcessInfo,
    item: &CleanItem,
    kind: BlockingProcessKind,
    terminable: bool,
    bundle_name: Option<&str>,
) -> String {
    if !terminable {
        return format!("protected:{}", normalize_proc_token(&proc_info.name));
    }
    if kind == BlockingProcessKind::BuildProcess {
        if let Some(label) = &item.guard_app_label {
            return format!("build:{}", label.to_ascii_lowercase());
        }
        return format!("build:{}", normalize_proc_token(&proc_info.name));
    }
    if let Some(bundle) = bundle_name {
        return format!("bundle:{}", bundle.to_ascii_lowercase());
    }
    let norm = normalize_proc_token(&proc_info.name);
    if !norm.is_empty() {
        return format!("proc:{norm}");
    }
    format!("pid:{}", proc_info.pid)
}

fn compute_group_display_name(
    proc_info: &ProcessInfo,
    item: &CleanItem,
    kind: BlockingProcessKind,
    bundle_name: Option<&str>,
) -> String {
    if let Some(bundle) = bundle_name {
        return bundle.to_string();
    }
    if kind == BlockingProcessKind::BuildProcess
        && let Some(label) = &item.guard_app_label
    {
        return label.clone();
    }
    if matches!(
        kind,
        BlockingProcessKind::ProtectedAncestor | BlockingProcessKind::SystemService
    ) {
        return proc_info.name.clone();
    }
    if let Some(label) = &item.guard_app_label {
        let trimmed = label
            .strip_suffix(" Orphan Workspace")
            .or_else(|| label.strip_suffix(" CLI Old Version"))
            .or_else(|| label.strip_suffix(" Sessions DB"))
            .or_else(|| label.strip_suffix(" Snapshot"))
            .or_else(|| label.strip_suffix(" DB"))
            .unwrap_or(label)
            .trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    proc_info.name.clone()
}

/// Returns `Some(reason)` if `pid` is protected against interactive termination from Monitor
/// (PID 0, 1, 2/kernel, self PID, parent daemon/terminal ancestors, compositors, or critical
/// Broomie/OS system processes).
#[must_use]
pub fn is_protected_system_pid(pid: u32, procs: &[ProcessInfo]) -> Option<String> {
    is_protected_system_pid_for_self(pid, std::process::id(), procs)
}

fn is_protected_system_pid_for_self(
    pid: u32,
    inspector_self_pid: u32,
    procs: &[ProcessInfo],
) -> Option<String> {
    if pid == 0 {
        return Some("PID 0 (kernel swapper/idle) is protected".to_string());
    }
    if pid == 1 {
        return Some("PID 1 (init/launchd/systemd) is protected".to_string());
    }
    if pid == 2 {
        return Some("PID 2 (kthreadd kernel thread root) is protected".to_string());
    }

    let self_pid = std::process::id();
    if pid == self_pid || pid == inspector_self_pid {
        return Some(format!("self PID {pid} is protected"));
    }

    #[cfg(unix)]
    {
        let parent_pid = std::os::unix::process::parent_id();
        if pid == parent_pid && parent_pid > 1 {
            return Some(format!("parent daemon/shell PID {pid} is protected"));
        }
    }

    let protected_self = compute_protected_ancestors(self_pid, procs);
    if protected_self.contains(&pid) {
        return Some(format!("ancestor process PID {pid} is protected"));
    }
    if inspector_self_pid != self_pid {
        let protected_inspector = compute_protected_ancestors(inspector_self_pid, procs);
        if protected_inspector.contains(&pid) {
            return Some(format!("ancestor process PID {pid} is protected"));
        }
    }

    if let Some(info) = procs.iter().find(|p| p.pid == pid) {
        if info.ppid == Some(2) || (info.name.starts_with('[') && info.name.ends_with(']')) {
            return Some(format!(
                "kernel thread '{}' (PID {pid}) is protected",
                info.name
            ));
        }
        if is_critical_session_process(info) || broomie_platform::is_critical_sleep_target(info) {
            return Some(format!(
                "critical system/compositor process '{}' (PID {pid}) is protected",
                info.name
            ));
        }
        let lower = info.name.to_ascii_lowercase();
        let exe_lower = info
            .exe
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if lower.starts_with("broomie") || exe_lower.starts_with("broomie") {
            return Some(format!(
                "Broomie daemon/helper process '{}' (PID {pid}) is protected",
                info.name
            ));
        }
    }

    None
}

/// Safely attempts to terminate a single process (`pid`) using `SIGTERM` (followed by
/// optional escalation or direct `SIGKILL` when `force == true`), strictly rejecting protected PIDs.
///
/// Returns `(succeeded, process_name, message)`.
pub async fn quit_single_process(
    inspector: &dyn ProcessInspector,
    signaler: &dyn ProcessSignaler,
    pid: u32,
    force: bool,
    grace_timeout: Duration,
) -> Result<(bool, String, String), crate::error::BroomieError> {
    let procs = inspector.list_processes_light()?;
    if let Some(reason) = is_protected_system_pid_for_self(pid, inspector.current_pid(), &procs) {
        let name = procs
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| format!("pid:{pid}"));
        return Ok((false, name, format!("Refused to quit PID {pid}: {reason}")));
    }

    let Some(live) = procs.iter().find(|p| p.pid == pid).cloned() else {
        return Ok((
            false,
            format!("pid:{pid}"),
            format!("Process PID {pid} is no longer running"),
        ));
    };

    let target = QuitProcessTarget {
        pid,
        name: live.name.clone(),
        start_time_secs: live.start_time_secs,
    };
    let report =
        quit_blocking_processes(&[target], force, grace_timeout, inspector, signaler).await;
    if report.terminated_pids.contains(&pid) {
        let mode_label = if force {
            "Force-killed"
        } else {
            "Gracefully terminated"
        };
        Ok((
            true,
            live.name.clone(),
            format!("{mode_label} PID {pid} ({})", live.name),
        ))
    } else if report.skipped_protected.contains(&pid) {
        Ok((
            false,
            live.name,
            format!("Refused to quit protected process PID {pid}"),
        ))
    } else if let Some((_, msg)) = report.failed.iter().find(|(p, _)| *p == pid) {
        Ok((false, live.name, msg.clone()))
    } else if report.still_running.iter().any(|b| b.pid == pid) {
        Ok((
            false,
            live.name,
            format!("Process PID {pid} did not terminate within grace window"),
        ))
    } else {
        Ok((
            false,
            live.name,
            format!("Process PID {pid} did not terminate"),
        ))
    }
}
