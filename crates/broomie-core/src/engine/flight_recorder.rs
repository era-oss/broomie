use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use broomie_monitor::{
    AgentSignatures, AgentTreeSnapshot, AgentUsageReport, ClassifierThresholds,
    FLIGHT_VAULT_MAX_BYTES, FLIGHT_VAULT_RETENTION_DAYS, FlightBlastRadiusInput,
    FlightTimelineEvent, HighAutonomyAgentMatch, build_flight_checkpoint_spec,
    build_flight_session_record, compute_flight_blast_radius, detect_high_autonomy_agents,
    sample_process_network_connections, scan_agent_tree, scan_agent_usage,
};
use broomie_platform::{
    ProcessInfo, ProcessInspector, ProcessStatus, StandardPaths, compute_protected_ancestors,
    is_critical_session_process, path_starts_with, path_strip_prefix,
};
use broomie_recovery::{
    ConflictPolicy, VaultConfig, VaultSnapshotItem, vault_protect_file_with_total,
    vault_restore_entry,
};
use broomie_storage::{AgentFlightSessionRecord, StorageDb};
use chrono::{DateTime, Utc};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::BroomieError;
use crate::events::{AgentFlightSessionSummary, CoreEvent, FlightRewindReport};

use super::RealCoreBackend;

pub(crate) fn flight_vault_root(paths: &StandardPaths) -> PathBuf {
    paths.data_dir.join("flight_vault")
}

pub(crate) fn build_flight_vault_config(paths: &StandardPaths, cwd: &Path) -> VaultConfig {
    let retention_days = u32::try_from(FLIGHT_VAULT_RETENTION_DAYS).unwrap_or(7);
    VaultConfig {
        enabled: true,
        watched_dirs: vec![cwd.to_path_buf()],
        max_total_bytes: FLIGHT_VAULT_MAX_BYTES,
        retention_days,
        vault_root: flight_vault_root(paths),
        allow_hardlink_mode: false,
    }
}

fn parse_checkpoint_items(checkpoint_json: &str) -> Vec<VaultSnapshotItem> {
    if checkpoint_json.trim().is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<VaultSnapshotItem>>(checkpoint_json).unwrap_or_default()
}

fn parse_autonomy_flags(flags_json: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(flags_json).unwrap_or_default()
}

pub(crate) fn flight_record_to_summary(
    rec: &AgentFlightSessionRecord,
) -> AgentFlightSessionSummary {
    let items = parse_checkpoint_items(&rec.checkpoint_json);
    let checkpoint_total_bytes: u64 = items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let flags = parse_autonomy_flags(&rec.autonomy_flags_json);
    AgentFlightSessionSummary {
        session_id: rec.session_id.clone(),
        pid: rec.pid,
        harness_id: rec.harness_id.clone(),
        autonomy_flags: flags,
        cwd: rec.cwd.as_ref().map(PathBuf::from),
        started_at: rec.started_at,
        ended_at: rec.ended_at,
        status: rec.status.clone(),
        checkpoint_file_count: items.len(),
        checkpoint_total_bytes,
        total_tokens: rec.total_tokens,
        estimated_usd: rec.estimated_usd,
        disk_written_bytes: rec.disk_written_bytes,
        outbound_sockets: rec.outbound_sockets,
        files_mutated: rec.files_mutated,
        summary: format!(
            "PID {} ({}) — {} checkpointed files ({:.1} KiB), status: {}",
            rec.pid,
            rec.harness_id,
            items.len(),
            checkpoint_total_bytes as f64 / 1024.0,
            rec.status
        ),
    }
}

fn collect_flight_vault_files_recursive(
    dir: &Path,
    depth: usize,
    out: &mut Vec<(PathBuf, u64, std::time::SystemTime)>,
) {
    if depth > 4 {
        return;
    }
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_flight_vault_files_recursive(&path, depth + 1, out);
        } else if meta.is_file() {
            let file_name = entry.file_name();
            if file_name.to_string_lossy().starts_with(".staging-") {
                continue;
            }
            let modified = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            out.push((path, meta.len(), modified));
        }
    }
}

struct FlightVaultState {
    existing_total_bytes: u64,
    eviction_candidates: Vec<VaultSnapshotItem>,
    item_to_session: HashMap<String, String>,
}

fn collect_flight_vault_state(storage: Option<&StorageDb>, vault_root: &Path) -> FlightVaultState {
    let mut disk_files = Vec::new();
    collect_flight_vault_files_recursive(vault_root, 0, &mut disk_files);
    let disk_bytes = disk_files
        .iter()
        .fold(0u64, |acc, (_, len, _)| acc.saturating_add(*len));

    let mut db_bytes = 0u64;
    let mut candidates = Vec::new();
    let mut item_to_session = HashMap::new();
    let mut referenced_paths = HashSet::new();

    if let Some(db) = storage
        && let Ok(sessions) = db.list_agent_flight_sessions(usize::MAX)
    {
        for rec in sessions {
            for item in parse_checkpoint_items(&rec.checkpoint_json) {
                db_bytes = db_bytes.saturating_add(item.size_bytes);
                referenced_paths.insert(item.vault_path.clone());
                item_to_session.insert(item.id.clone(), rec.session_id.clone());
                candidates.push(item);
            }
        }
    }

    for (idx, (path, size_bytes, modified)) in disk_files.into_iter().enumerate() {
        if referenced_paths.contains(&path) {
            continue;
        }
        let modified_dt: chrono::DateTime<Utc> = modified.into();
        let file_tag = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("orphan");
        candidates.push(VaultSnapshotItem {
            id: format!("orphan-{idx}-{file_tag}"),
            original_path: path.clone(),
            vault_path: path,
            size_bytes,
            content_hash: String::new(),
            created_at: modified_dt,
            expires_at: modified_dt,
            watched_root: vault_root.to_path_buf(),
            used_cow_clone: false,
            used_hardlink: false,
        });
    }

    FlightVaultState {
        existing_total_bytes: disk_bytes.max(db_bytes),
        eviction_candidates: candidates,
        item_to_session,
    }
}

#[cfg(test)]
fn compute_existing_flight_vault_bytes(storage: Option<&StorageDb>, vault_root: &Path) -> u64 {
    collect_flight_vault_state(storage, vault_root).existing_total_bytes
}

/// Removes unreferenced files inside `flight_vault` that are no longer tracked by any
/// retained `agent_flight_sessions` row in `storage`.
pub(crate) fn prune_orphaned_flight_vault_files(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
) -> Result<usize, BroomieError> {
    let Some(db) = storage else {
        return Ok(0);
    };
    let vault_root = flight_vault_root(paths);
    let mut disk_files = Vec::new();
    collect_flight_vault_files_recursive(&vault_root, 0, &mut disk_files);
    if disk_files.is_empty() {
        return Ok(0);
    }

    let sessions = db.list_agent_flight_sessions(usize::MAX)?;
    let mut referenced = HashSet::new();
    for rec in sessions {
        for item in parse_checkpoint_items(&rec.checkpoint_json) {
            referenced.insert(item.vault_path);
        }
    }

    let mut removed = 0usize;
    for (path, _, _) in disk_files {
        if !referenced.contains(&path)
            && path_starts_with(&path, &vault_root)
            && match fs::remove_file(&path) {
                Ok(()) => true,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                Err(err) => {
                    tracing::debug!(?path, %err, "failed removing orphaned flight_vault file");
                    false
                }
            }
        {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Validates that `entry.original_path` is strictly contained within `canonical_cwd` as a regular
/// non-symlink file path (never equal to `canonical_cwd`, never a directory, and never
/// traversing or targeting a symlink).
pub(crate) fn validate_flight_rewind_entry(
    entry: &VaultSnapshotItem,
    canonical_cwd: &Path,
) -> Result<(), String> {
    if entry
        .original_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "refusing rewind path containing '..': {}",
            entry.original_path.display()
        ));
    }

    let rel = path_strip_prefix(&entry.original_path, canonical_cwd).ok_or_else(|| {
        format!(
            "refusing rewind path outside session cwd ({}): {}",
            canonical_cwd.display(),
            entry.original_path.display()
        )
    })?;

    let rel_comps: Vec<Component<'_>> = rel.components().collect();
    if rel_comps.is_empty() || !rel_comps.iter().all(|c| matches!(c, Component::Normal(_))) {
        return Err(format!(
            "refusing non-file or cwd-self rewind target: {}",
            entry.original_path.display()
        ));
    }

    let mut cur = canonical_cwd.to_path_buf();
    let last_idx = rel_comps.len() - 1;
    for (idx, comp) in rel_comps.into_iter().enumerate() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing rewind across symlink component: {}",
                        cur.display()
                    ));
                }
                if idx < last_idx && !meta.is_dir() {
                    return Err(format!(
                        "refusing rewind through non-directory ancestor: {}",
                        cur.display()
                    ));
                }
                if idx == last_idx && !meta.is_file() {
                    return Err(format!(
                        "refusing rewind over non-regular-file or directory target: {}",
                        cur.display()
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                break;
            }
            Err(err) => {
                return Err(format!(
                    "failed inspecting rewind path {}: {err}",
                    cur.display()
                ));
            }
        }
    }

    if let Ok(canon_existing) = fs::canonicalize(&entry.original_path)
        && !path_starts_with(&canon_existing, canonical_cwd)
    {
        return Err(format!(
            "canonical rewind target escapes session cwd: {}",
            canon_existing.display()
        ));
    } else if let Some(parent) = entry.original_path.parent()
        && let Ok(canon_parent) = fs::canonicalize(parent)
        && !path_starts_with(&canon_parent, canonical_cwd)
    {
        return Err(format!(
            "canonical rewind parent escapes session cwd: {}",
            canon_parent.display()
        ));
    }

    Ok(())
}

/// Validates that `entry.vault_path` is an actual non-symlink regular file strictly inside
/// `canonical_flight_root`, returning the canonicalized backing path.
fn validate_flight_vault_backing_path(
    vault_path: &Path,
    canonical_flight_root: &Path,
) -> Result<PathBuf, String> {
    if vault_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "checkpoint backing path contains '..' outside flight_vault: {}",
            vault_path.display()
        ));
    }

    let meta = fs::symlink_metadata(vault_path).map_err(|err| {
        format!(
            "checkpoint backing path is inaccessible ({}): {err}",
            vault_path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing rewind from symlink or non-regular vault payload: {}",
            vault_path.display()
        ));
    }

    let canon_vault = fs::canonicalize(vault_path).map_err(|err| {
        format!(
            "failed canonicalizing checkpoint backing path {}: {err}",
            vault_path.display()
        )
    })?;
    if !path_starts_with(&canon_vault, canonical_flight_root)
        || canon_vault == canonical_flight_root
    {
        return Err(format!(
            "canonical checkpoint backing path escapes flight_vault ({}): {}",
            canonical_flight_root.display(),
            canon_vault.display()
        ));
    }

    Ok(canon_vault)
}

fn parse_session_expected_start_time(session_id: &str, pid: u32) -> Option<u64> {
    let mut parts = session_id.rsplitn(3, '-');
    let start_str = parts.next()?;
    let pid_str = parts.next()?;
    if pid_str.parse::<u32>().ok() != Some(pid) {
        return None;
    }
    start_str.parse::<u64>().ok().filter(|&ts| ts > 0)
}

fn is_additional_protected_process(proc_info: &ProcessInfo) -> bool {
    let lower = proc_info.name.to_ascii_lowercase();
    let base = lower.strip_suffix(".exe").unwrap_or(&lower);
    lower.contains("broomie")
        || matches!(
            base,
            "pipewire"
                | "wireplumber"
                | "pulseaudio"
                | "jackd"
                | "audiodg"
                | "coreaudiod"
                | "xorg"
                | "xwayland"
                | "weston"
        )
}

/// Parses the effective UID (second `Uid:` column) from a Linux `/proc/<pid>/status` body.
#[cfg(any(unix, test))]
pub(crate) fn parse_proc_status_euid(status: &str) -> Option<u32> {
    status.lines().find_map(|line| {
        line.strip_prefix("Uid:")
            .and_then(|rest| rest.split_whitespace().nth(1))
            .and_then(|tok| tok.parse::<u32>().ok())
    })
}

/// Returns `true` only when the owner of `pid` is positively verified to be the current user.
///
/// Fails closed (`false`) whenever the owner cannot be determined (unreadable `/proc`,
/// `hidepid=2`, missing `ps`, `OpenProcess` denial, or unsupported platforms).
pub(crate) fn process_uid_matches_current(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let current_euid = nix::unistd::geteuid().as_raw();
        match fs::read_to_string(format!("/proc/{pid}/status")) {
            Ok(status) => {
                return parse_proc_status_euid(&status) == Some(current_euid);
            }
            Err(_) if Path::new("/proc/self/status").exists() => {
                // procfs is mounted but the target is unreadable (gone or `hidepid`): fail closed.
                return false;
            }
            Err(_) => {}
        }
        // Non-procfs Unix (macOS uses native libproc; other Unix fails closed without spawning `ps`).
        #[cfg(target_os = "macos")]
        let native_owner_matches =
            broomie_platform::macos_pid_uid(pid).is_some_and(|uid| uid == current_euid);
        #[cfg(not(target_os = "macos"))]
        let native_owner_matches = false;

        native_owner_matches
    }
    #[cfg(windows)]
    {
        windows_owner::process_user_sid_matches_current(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

#[cfg(windows)]
mod windows_owner {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid handle returned by `OpenProcess` /
                // `OpenProcessToken` and is closed exactly once here.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// Reads the `TOKEN_USER` buffer of `process` (8-byte aligned backing storage).
    fn token_user_buffer(process: HANDLE) -> Option<Vec<u64>> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `process` is a valid process handle and `token` is a valid out-pointer.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) } == 0 {
            return None;
        }
        let token = OwnedHandle(token);
        let mut needed = 0u32;
        // SAFETY: Size query with a null buffer of length 0 is the documented probing pattern.
        unsafe {
            GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &raw mut needed);
        }
        if needed == 0 || needed > 64 * 1024 {
            return None;
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let len = u32::try_from(buf.len() * 8).ok()?;
        // SAFETY: `buf` provides `len` writable, suitably aligned bytes for `TOKEN_USER`.
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buf.as_mut_ptr().cast(),
                len,
                &raw mut needed,
            )
        };
        (ok != 0).then_some(buf)
    }

    pub(super) fn process_user_sid_matches_current(pid: u32) -> bool {
        // SAFETY: `OpenProcess` has no memory-safety preconditions; null is checked below.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let target = OwnedHandle(handle);
        let Some(target_buf) = token_user_buffer(target.0) else {
            return false;
        };
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle that needs no closing.
        let current = unsafe { GetCurrentProcess() };
        let Some(current_buf) = token_user_buffer(current) else {
            return false;
        };
        let target_user = target_buf.as_ptr().cast::<TOKEN_USER>();
        let current_user = current_buf.as_ptr().cast::<TOKEN_USER>();
        // SAFETY: Both buffers were filled by `GetTokenInformation(TokenUser)` and stay alive for
        // the duration of this call; their `User.Sid` pointers reference memory inside them.
        unsafe { EqualSid((*target_user).User.Sid, (*current_user).User.Sid) != 0 }
    }
}

const AGENT_GRACEFUL_EXIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const AGENT_FORCED_EXIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
const AGENT_EXIT_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// Collects `root_pid` plus its live descendants as `(pid, start_time_secs)` pairs.
fn collect_agent_subtree(root_pid: u32, procs: &[ProcessInfo]) -> Vec<(u32, u64)> {
    let mut by_pid: HashMap<u32, &ProcessInfo> = HashMap::with_capacity(procs.len());
    let mut children: HashMap<u32, Vec<&ProcessInfo>> = HashMap::new();
    for p in procs {
        by_pid.insert(p.pid, p);
        if let Some(ppid) = p.ppid {
            children.entry(ppid).or_default().push(p);
        }
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut queue = std::collections::VecDeque::from([root_pid]);
    while let Some(pid) = queue.pop_front() {
        if !seen.insert(pid) {
            continue;
        }
        let Some(info) = by_pid.get(&pid) else {
            continue;
        };
        out.push((pid, info.start_time_secs));
        if let Some(kids) = children.get(&pid) {
            for child in kids {
                if child.start_time_secs > 0
                    && info.start_time_secs > 0
                    && child.start_time_secs.saturating_add(1) < info.start_time_secs
                {
                    continue;
                }
                queue.push_back(child.pid);
            }
        }
    }
    out
}

/// Returns the members of `subtree` that are still alive (same PID and start time, not zombie).
fn surviving_agent_pids(
    inspector: &dyn ProcessInspector,
    subtree: &[(u32, u64)],
) -> Result<Vec<u32>, BroomieError> {
    let live = inspector.list_processes_light()?;
    let live_by_pid: HashMap<u32, &ProcessInfo> = live.iter().map(|p| (p.pid, p)).collect();
    Ok(subtree
        .iter()
        .filter(|(pid, start)| {
            live_by_pid.get(pid).is_some_and(|p| {
                (p.start_time_secs == *start || *start == 0 || p.start_time_secs == 0)
                    && p.status != broomie_platform::ProcessStatus::Zombie
            })
        })
        .map(|(pid, _)| *pid)
        .collect())
}

fn wait_for_agent_exit(
    inspector: &dyn ProcessInspector,
    subtree: &[(u32, u64)],
    timeout: std::time::Duration,
    cancel: &CancellationToken,
) -> Result<Vec<u32>, BroomieError> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = surviving_agent_pids(inspector, subtree)?;
        if remaining.is_empty() || std::time::Instant::now() >= deadline {
            return Ok(remaining);
        }
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        std::thread::sleep(AGENT_EXIT_POLL);
    }
}

/// Terminates the agent subtree rooted at `root_pid` and blocks until every member has exited
/// (escalating to `SIGKILL` after a grace period). Returns the number of signaled processes, or
/// an error description when the subtree is still alive so callers must not restore files.
fn terminate_agent_subtree_and_wait(
    inspector: &dyn ProcessInspector,
    signaler: &dyn broomie_platform::ProcessSignaler,
    root_pid: u32,
    procs: &[ProcessInfo],
    protected: &[u32],
    cancel: &CancellationToken,
) -> Result<usize, String> {
    let subtree: Vec<(u32, u64)> = collect_agent_subtree(root_pid, procs)
        .into_iter()
        .filter(|(pid, _)| *pid > 1 && !protected.contains(pid))
        .collect();
    let signaled = match signaler.terminate_tree(root_pid, false) {
        Ok(killed) => killed.len(),
        Err(err) => {
            tracing::debug!(root_pid, %err, "graceful agent subtree termination reported error");
            0
        }
    };
    let mut remaining =
        wait_for_agent_exit(inspector, &subtree, AGENT_GRACEFUL_EXIT_TIMEOUT, cancel)
            .map_err(|err| format!("failed waiting for agent PID {root_pid} to exit: {err}"))?;
    if !remaining.is_empty() {
        for pid in &remaining {
            drop(signaler.send_signal(*pid, broomie_platform::SignalKind::SigKill));
        }
        remaining = wait_for_agent_exit(inspector, &subtree, AGENT_FORCED_EXIT_TIMEOUT, cancel)
            .map_err(|err| format!("failed waiting for agent PID {root_pid} to exit: {err}"))?;
    }
    if remaining.is_empty() {
        Ok(signaled.max(usize::from(!subtree.is_empty())))
    } else {
        Err(format!(
            "agent subtree rooted at PID {root_pid} is still running (PIDs {remaining:?}); refusing to restore files while it can overwrite them"
        ))
    }
}

/// Removes vault payloads created by a capture that subsequently failed so they do not leak as
/// untracked blobs inside `flight_vault`.
pub(crate) fn discard_orphaned_flight_blobs(items: &[VaultSnapshotItem], vault_root: &Path) {
    let canonical_root = fs::canonicalize(vault_root).ok();
    for item in items {
        let Ok(meta) = fs::symlink_metadata(&item.vault_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let inside = match (&canonical_root, fs::canonicalize(&item.vault_path)) {
            (Some(root), Ok(canon)) => path_starts_with(&canon, root) && &canon != root,
            _ => false,
        };
        if inside && let Err(err) = fs::remove_file(&item.vault_path) {
            tracing::debug!(
                path = %item.vault_path.display(),
                %err,
                "failed removing orphaned flight vault blob"
            );
        }
    }
}

/// Restores `entry` atomically: the payload is materialized as a sibling temp file in the
/// destination directory and then renamed over `entry.original_path` in a single step, so the
/// live file is never displaced and a crash never leaves a half-written or missing target.
fn restore_flight_entry_atomic(
    entry: &VaultSnapshotItem,
    forbidden: &[PathBuf],
) -> Result<u64, String> {
    let original = &entry.original_path;
    let parent = original
        .parent()
        .ok_or_else(|| format!("{}: restore target has no parent", original.display()))?;
    let safe_id: String = entry
        .id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    let staging = parent.join(format!(".broomie-rewind-{safe_id}.tmp"));
    let outcome = vault_restore_entry(
        entry,
        Some(&staging),
        ConflictPolicy::Rename,
        false,
        forbidden,
    )
    .map_err(|err| format!("{}: {err}", original.display()))?;
    let staged = outcome.destination;
    if staged.parent() != Some(parent) {
        drop(fs::remove_file(&staged));
        return Err(format!(
            "{}: staged restore landed outside the destination directory",
            original.display()
        ));
    }
    match fs::symlink_metadata(original) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            drop(fs::remove_file(&staged));
            return Err(format!(
                "{}: live target changed to a symlink or non-regular file before swap",
                original.display()
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            drop(fs::remove_file(&staged));
            return Err(format!("{}: {err}", original.display()));
        }
    }
    if let Err(err) = fs::rename(&staged, original) {
        drop(fs::remove_file(&staged));
        return Err(format!(
            "{}: failed atomically replacing live file: {err}",
            original.display()
        ));
    }
    Ok(outcome.bytes_written)
}

const MAX_FLIGHT_TIMELINE_EVENTS: usize = 64;
const MAX_WORKSPACE_MUTATION_SCAN_ENTRIES: usize = 512;
const MAX_MUTATION_HASH_CACHE_ENTRIES: usize = 4096;
/// Minimum mtime age before a file's `(len, mtime)` may be cached or trusted to bypass BLAKE3
/// re-hashing, preventing racy-git false hits from same-length writes within a coarse mtime tick.
const MTIME_CACHE_SAFE_AGE: Duration = Duration::from_secs(2);
/// Slow-cadence interval for pruning orphaned `flight_vault` blobs on idle ticks (e.g. after a
/// daemon crash or retention pruning when no new agent sessions start or complete).
const ORPHAN_VAULT_PRUNE_INTERVAL: Duration = Duration::from_secs(15 * 60);
const MAX_ORPHAN_VAULT_PRUNE_TRACKED_ROOTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    size_bytes: u64,
    modified: SystemTime,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl FileStamp {
    fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        let modified = meta.modified().ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Some(Self {
                size_bytes: meta.len(),
                modified,
                dev: meta.dev(),
                ino: meta.ino(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                size_bytes: meta.len(),
                modified,
            })
        }
    }

    fn from_path_nofollow(path: &Path) -> Option<Self> {
        let meta = fs::symlink_metadata(path).ok()?;
        Self::from_metadata(&meta)
    }
}

#[derive(Debug, Clone)]
struct CachedFileHash {
    stamp: FileStamp,
    blake3_hex: String,
}

fn mutation_hash_cache() -> &'static Mutex<HashMap<PathBuf, CachedFileHash>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedFileHash>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn maybe_prune_orphaned_flight_vault_with<F>(
    last_prune: &Mutex<HashMap<PathBuf, Instant>>,
    vault_root: PathBuf,
    force: bool,
    prune_fn: F,
) -> bool
where
    F: FnOnce() -> Result<usize, BroomieError>,
{
    if !vault_root.is_dir() {
        return false;
    }
    let now = Instant::now();
    let due = {
        let Ok(guard) = last_prune.lock() else {
            return false;
        };
        force
            || guard.get(&vault_root).is_none_or(|prev| {
                now.saturating_duration_since(*prev) >= ORPHAN_VAULT_PRUNE_INTERVAL
            })
    };
    if !due {
        return false;
    }
    match prune_fn() {
        Ok(_) => {
            if let Ok(mut guard) = last_prune.lock() {
                if guard.len() >= MAX_ORPHAN_VAULT_PRUNE_TRACKED_ROOTS
                    && !guard.contains_key(&vault_root)
                {
                    guard.clear();
                }
                guard.insert(vault_root, Instant::now());
            }
            true
        }
        Err(err) => {
            tracing::debug!(%err, "failed pruning orphaned flight_vault files");
            false
        }
    }
}

fn maybe_prune_orphaned_flight_vault_periodic(paths: &StandardPaths, db: &StorageDb, force: bool) {
    static LAST_PRUNE: OnceLock<Mutex<HashMap<PathBuf, Instant>>> = OnceLock::new();
    let lock = LAST_PRUNE.get_or_init(|| Mutex::new(HashMap::new()));
    let vault_root = flight_vault_root(paths);
    let _ = maybe_prune_orphaned_flight_vault_with(lock, vault_root, force, || {
        prune_orphaned_flight_vault_files(paths, Some(db))
    });
}

fn is_mtime_cacheable(modified: SystemTime, now: SystemTime) -> bool {
    now.duration_since(modified)
        .is_ok_and(|age| age >= MTIME_CACHE_SAFE_AGE)
}

fn insert_mutation_hash_cache_at(path: &Path, stamp: FileStamp, blake3_hex: &str, now: SystemTime) {
    // Racy-git guard: never cache a hash whose mtime was within `MTIME_CACHE_SAFE_AGE` at hash
    // time, because a same-length write inside the same coarse mtime tick would otherwise hit
    // this stale entry on future polls once `now - mtime >= MTIME_CACHE_SAFE_AGE`.
    if !is_mtime_cacheable(stamp.modified, now) {
        return;
    }
    if let Ok(mut cache) = mutation_hash_cache().lock() {
        if cache.len() >= MAX_MUTATION_HASH_CACHE_ENTRIES && !cache.contains_key(path) {
            cache.clear();
        }
        cache.insert(
            path.to_path_buf(),
            CachedFileHash {
                stamp,
                blake3_hex: blake3_hex.to_string(),
            },
        );
    }
}

fn seed_mutation_hash_cache_if_unchanged(
    path: &Path,
    pre_stamp: Option<FileStamp>,
    size_bytes: u64,
    blake3_hex: &str,
    now: SystemTime,
) {
    let Some(pre) = pre_stamp else {
        return;
    };
    if pre.size_bytes != size_bytes {
        return;
    }
    let Some(post) = FileStamp::from_path_nofollow(path) else {
        return;
    };
    if pre != post {
        return;
    }
    insert_mutation_hash_cache_at(path, pre, blake3_hex, now);
}

fn cached_blake3_matches(
    path: &Path,
    stamp: Option<FileStamp>,
    expected_hash: &str,
    now: SystemTime,
) -> Option<bool> {
    let stamp = stamp?;
    if !is_mtime_cacheable(stamp.modified, now) {
        return None;
    }
    let cache = mutation_hash_cache().lock().ok()?;
    let entry = cache.get(path)?;
    if entry.stamp == stamp {
        Some(entry.blake3_hex == expected_hash)
    } else {
        None
    }
}

struct FlightLiveContext<'a> {
    procs_by_pid: &'a HashMap<u32, &'a ProcessInfo>,
    socket_counts: &'a HashMap<u32, u64>,
    usage_report: Option<&'a AgentUsageReport>,
}

fn collect_socket_counts_by_pid(inspector: &dyn ProcessInspector) -> HashMap<u32, u64> {
    let mut map = HashMap::new();
    for s in sample_process_network_connections(inspector, 256) {
        let outbound = s.tcp_established.max(s.remote_endpoints.len()) as u64;
        if outbound > 0 {
            *map.entry(s.pid).or_insert(0) += outbound;
        }
    }
    map
}

fn open_regular_file_nofollow(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    opts.open(path)
}

/// Opens `path` without following symlinks on Unix, hashes its contents with BLAKE3, and returns
/// `(hex_digest, stable_stamp)`. `stable_stamp` is `Some` only when `file.metadata()` captured
/// before and after hashing are identical regular-file stamps whose size matches `bytes_read`.
fn blake3_file_hex_and_stamp(path: &Path) -> Option<(String, Option<FileStamp>)> {
    let mut file = open_regular_file_nofollow(path).ok()?;
    let pre_meta = file.metadata().ok()?;
    if !pre_meta.is_file() {
        return None;
    }
    let pre_stamp = FileStamp::from_metadata(&pre_meta);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 32 * 1024];
    let mut bytes_read = 0u64;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    let post_stamp = file
        .metadata()
        .ok()
        .and_then(|m| FileStamp::from_metadata(&m));
    let stable_stamp = match (pre_stamp, post_stamp) {
        (Some(pre), Some(post)) if pre == post && pre.size_bytes == bytes_read => Some(pre),
        _ => None,
    };
    Some((hasher.finalize().to_hex().to_string(), stable_stamp))
}

#[cfg(test)]
fn blake3_file_hex_opt(path: &Path) -> Option<String> {
    blake3_file_hex_and_stamp(path).map(|(hash, _)| hash)
}

fn count_workspace_mutations(
    cwd: Option<&Path>,
    checkpoint_items: &[VaultSnapshotItem],
    started_at: DateTime<Utc>,
) -> u64 {
    let mut mutated = 0u64;
    let now_sys = SystemTime::now();
    let mut checked: HashSet<&Path> = HashSet::with_capacity(checkpoint_items.len());
    for item in checkpoint_items {
        checked.insert(item.original_path.as_path());
        let Ok(meta) = fs::symlink_metadata(&item.original_path) else {
            mutated = mutated.saturating_add(1);
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != item.size_bytes {
            mutated = mutated.saturating_add(1);
            continue;
        }
        let lstat_stamp = FileStamp::from_metadata(&meta);
        if let Some(matches_hash) = cached_blake3_matches(
            &item.original_path,
            lstat_stamp,
            &item.content_hash,
            now_sys,
        ) {
            if !matches_hash {
                mutated = mutated.saturating_add(1);
            }
            continue;
        }
        match blake3_file_hex_and_stamp(&item.original_path) {
            Some((hash, stable_stamp)) => {
                if let Some(stable) = stable_stamp
                    && lstat_stamp == Some(stable)
                    && FileStamp::from_path_nofollow(&item.original_path) == Some(stable)
                {
                    insert_mutation_hash_cache_at(&item.original_path, stable, &hash, now_sys);
                }
                if hash != item.content_hash {
                    mutated = mutated.saturating_add(1);
                }
            }
            None => {
                mutated = mutated.saturating_add(1);
            }
        }
    }

    let Some(root) = cwd else {
        return mutated;
    };
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if visited >= MAX_WORKSPACE_MUTATION_SCAN_ENTRIES {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if visited >= MAX_WORKSPACE_MUTATION_SCAN_ENTRIES {
                break;
            }
            visited += 1;
            let path = entry.path();
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if matches!(
                name_s.as_ref(),
                ".git" | "node_modules" | "target" | "flight_vault"
            ) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if depth < 3 {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if meta.is_file()
                && !checked.contains(path.as_path())
                && let Ok(mtime) = meta.modified()
                && DateTime::<Utc>::from(mtime) > started_at
            {
                mutated = mutated.saturating_add(1);
            }
        }
    }

    mutated
}

fn lookup_session_usage(
    usage_report: Option<&AgentUsageReport>,
    harness_id: &str,
    cwd: Option<&Path>,
) -> (u64, f64) {
    let Some(report) = usage_report else {
        return (0, 0.0);
    };
    if let Some(cwd_path) = cwd {
        let cwd_str = cwd_path.to_string_lossy();
        if let Some(proj) = report.by_project.iter().find(|p| {
            p.harness_id.eq_ignore_ascii_case(harness_id)
                && (p.project_path == cwd_str.as_ref() || Path::new(&p.project_path) == cwd_path)
        }) {
            return (proj.totals.total_tokens, proj.totals.estimated_usd);
        }
    }
    if let Some(harness) = report
        .by_harness
        .iter()
        .find(|h| h.harness_id.eq_ignore_ascii_case(harness_id))
    {
        return (harness.totals.total_tokens, harness.totals.estimated_usd);
    }
    (0, 0.0)
}

fn push_timeline_bounded(timeline: &mut Vec<FlightTimelineEvent>, event: FlightTimelineEvent) {
    timeline.push(event);
    if timeline.len() > MAX_FLIGHT_TIMELINE_EVENTS {
        let excess = timeline.len() - MAX_FLIGHT_TIMELINE_EVENTS;
        timeline.drain(0..excess);
    }
}

/// Captures an isolated `flight_vault` CoW checkpoint for `matched` and persists the session
/// row into `agent_flight_sessions`.
pub(crate) fn capture_flight_checkpoint_for_match(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
    matched: &HighAutonomyAgentMatch,
    session_id_override: Option<String>,
) -> Result<AgentFlightSessionSummary, BroomieError> {
    capture_flight_checkpoint_with_context(paths, storage, matched, session_id_override, None)
}

/// Captures a pre-session `flight_vault` CoW checkpoint for `cwd` before launching a wrapped
/// command (`broomie sandbox-run --flight` or `broomie secret-run --flight`), persisting the
/// session record into `telemetry.db` when writable.
pub fn capture_pre_session_flight_checkpoint(
    paths: &StandardPaths,
    cwd: &Path,
    harness_id: &str,
    command_args: &[String],
) -> Result<AgentFlightSessionSummary, BroomieError> {
    let pid = std::process::id();
    let now_secs = u64::try_from(Utc::now().timestamp().max(0)).unwrap_or(0);
    let process_name = command_args
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(harness_id)
        .to_string();

    let mut autonomy_flags = vec!["--flight".to_string()];
    for arg in command_args.iter().skip(1) {
        if broomie_monitor::HIGH_AUTONOMY_FLAGS.contains(&arg.as_str())
            && !autonomy_flags.iter().any(|f| f == arg)
        {
            autonomy_flags.push(arg.clone());
        }
    }

    let sanitized_harness: String = harness_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let session_id = format!("flight-{sanitized_harness}-{pid}-{now_secs}");
    let matched = HighAutonomyAgentMatch {
        pid,
        start_time_secs: now_secs,
        harness_id: harness_id.to_string(),
        process_name,
        cwd: Some(cwd.to_path_buf()),
        autonomy_flags,
        subtree_pids: vec![pid],
    };

    let storage = StorageDb::open(&paths.broomie_telemetry_db()).ok();
    capture_flight_checkpoint_for_match(paths, storage.as_ref(), &matched, Some(session_id))
}

/// Converts a declared MCP server capability profile into a platform [`broomie_platform::SandboxCapabilityInput`]
/// so `broomie sandbox-run` / `broomie secret-run --sandbox` can honor MCP path scopes without
/// coupling `broomie-platform` to `broomie-monitor`.
#[must_use]
pub fn sandbox_capability_from_mcp_profile(
    profile: &broomie_monitor::McpDeclaredCapabilityProfile,
) -> broomie_platform::SandboxCapabilityInput {
    let is_read_only = profile.is_read_only
        || profile
            .capabilities
            .contains(&broomie_monitor::McpCapabilityTag::ReadOnly);
    let allow_network = profile.allow_public_network
        || profile
            .capabilities
            .contains(&broomie_monitor::McpCapabilityTag::NetworkOutbound);
    broomie_platform::SandboxCapabilityInput {
        profile_name: profile.server_name.clone(),
        allowed_paths: profile.allowed_paths.clone(),
        is_read_only,
        allow_network,
    }
}

fn capture_flight_checkpoint_with_context(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
    matched: &HighAutonomyAgentMatch,
    session_id_override: Option<String>,
    live_ctx: Option<&FlightLiveContext<'_>>,
) -> Result<AgentFlightSessionSummary, BroomieError> {
    let session_id = session_id_override.unwrap_or_else(|| {
        format!(
            "flight-{}-{}-{}",
            matched.harness_id, matched.pid, matched.start_time_secs
        )
    });
    let spec = build_flight_checkpoint_spec(matched, session_id)?;
    let vault_cfg = build_flight_vault_config(paths, &spec.cwd);
    capture_flight_checkpoint_with_vault_cfg(paths, storage, matched, &spec, &vault_cfg, live_ctx)
}

fn capture_flight_checkpoint_with_vault_cfg(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
    matched: &HighAutonomyAgentMatch,
    spec: &broomie_monitor::FlightCheckpointSpec,
    vault_cfg: &VaultConfig,
    live_ctx: Option<&FlightLiveContext<'_>>,
) -> Result<AgentFlightSessionSummary, BroomieError> {
    let mut protected_items = Vec::with_capacity(spec.candidates.files.len());
    let result = capture_flight_checkpoint_inner(
        paths,
        storage,
        matched,
        spec,
        vault_cfg,
        &mut protected_items,
        live_ctx,
    );
    if result.is_err() {
        discard_orphaned_flight_blobs(&protected_items, &vault_cfg.vault_root);
    }
    result
}

fn capture_flight_checkpoint_inner(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
    matched: &HighAutonomyAgentMatch,
    spec: &broomie_monitor::FlightCheckpointSpec,
    vault_cfg: &VaultConfig,
    protected_items: &mut Vec<VaultSnapshotItem>,
    live_ctx: Option<&FlightLiveContext<'_>>,
) -> Result<AgentFlightSessionSummary, BroomieError> {
    let FlightVaultState {
        existing_total_bytes: mut existing_total,
        mut eviction_candidates,
        item_to_session,
    } = collect_flight_vault_state(storage, &vault_cfg.vault_root);
    let mut evicted_item_ids = HashSet::new();

    for candidate in &spec.candidates.files {
        let pre_stamp = FileStamp::from_path_nofollow(&candidate.path);
        let outcome = vault_protect_file_with_total(
            &candidate.path,
            &spec.cwd,
            vault_cfg,
            existing_total,
            &eviction_candidates,
        )?;
        existing_total = existing_total
            .saturating_sub(outcome.outcome.evicted_bytes)
            .saturating_add(outcome.outcome.entry.size_bytes);
        if !outcome.evicted_ids.is_empty() {
            for id in &outcome.evicted_ids {
                evicted_item_ids.insert(id.clone());
            }
            eviction_candidates.retain(|item| !evicted_item_ids.contains(&item.id));
        }
        seed_mutation_hash_cache_if_unchanged(
            &outcome.outcome.entry.original_path,
            pre_stamp,
            outcome.outcome.entry.size_bytes,
            &outcome.outcome.entry.content_hash,
            SystemTime::now(),
        );
        protected_items.push(outcome.outcome.entry);
    }

    if !evicted_item_ids.is_empty()
        && let Some(db) = storage
    {
        let affected_sessions: HashSet<&str> = evicted_item_ids
            .iter()
            .filter_map(|id| item_to_session.get(id).map(String::as_str))
            .collect();
        for sid in affected_sessions {
            if let Ok(Some(mut sess)) = db.get_agent_flight_session(sid) {
                let mut items = parse_checkpoint_items(&sess.checkpoint_json);
                items.retain(|it| !evicted_item_ids.contains(&it.id));
                if let Ok(updated_json) = serde_json::to_string(&items) {
                    sess.checkpoint_json = updated_json;
                    if let Err(err) = db.upsert_agent_flight_session(&sess) {
                        tracing::debug!(session_id = %sid, %err, "failed pruning evicted vault entries from session");
                    }
                }
            }
        }
    }

    let checkpoint_json = serde_json::to_string(&*protected_items).map_err(|err| {
        BroomieError::Other(format!(
            "failed to serialize flight checkpoint items: {err}"
        ))
    })?;
    let total_protected_bytes: u64 = protected_items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let now = Utc::now();

    let (disk_written_bytes, outbound_sockets, total_tokens, estimated_usd) = if let Some(ctx) =
        live_ctx
    {
        let subtree_written = matched
            .subtree_pids
            .iter()
            .filter_map(|pid| ctx.procs_by_pid.get(pid))
            .fold(0u64, |acc, p| acc.saturating_add(p.written_bytes));
        let sockets = matched.subtree_pids.iter().fold(0u64, |acc, pid| {
            acc.saturating_add(ctx.socket_counts.get(pid).copied().unwrap_or(0))
        });
        let (tok, usd) =
            lookup_session_usage(ctx.usage_report, &matched.harness_id, Some(&spec.cwd));
        (
            subtree_written.max(total_protected_bytes),
            sockets,
            tok,
            usd,
        )
    } else {
        let usage = scan_agent_usage(paths, storage, false).ok();
        let (tok, usd) = lookup_session_usage(usage.as_ref(), &matched.harness_id, Some(&spec.cwd));
        (total_protected_bytes, 0, tok, usd)
    };

    let initial_timeline = vec![FlightTimelineEvent {
        timestamp: now,
        kind: "checkpoint_captured".to_string(),
        detail: format!(
            "Protected {} file(s) ({} bytes); initial I/O {} B, {} outbound socket(s)",
            protected_items.len(),
            total_protected_bytes,
            disk_written_bytes,
            outbound_sockets
        ),
        tokens: Some(total_tokens),
        bytes_delta: Some(disk_written_bytes),
    }];

    let blast = compute_flight_blast_radius(&FlightBlastRadiusInput {
        session_id: spec.session_id.clone(),
        pid: matched.pid,
        harness_id: matched.harness_id.clone(),
        autonomy_flags: matched.autonomy_flags.clone(),
        cwd: Some(spec.cwd.clone()),
        total_tokens,
        estimated_usd,
        disk_written_bytes,
        outbound_sockets,
        files_mutated: 0,
        existing_timeline: initial_timeline,
        now,
    });
    let record = build_flight_session_record(
        &blast,
        spec.created_at,
        None,
        "checkpointed",
        checkpoint_json,
    )?;
    if let Some(db) = storage {
        db.upsert_agent_flight_session(&record)?;
    }
    Ok(flight_record_to_summary(&record))
}

fn find_agent_match_for_pid(
    snapshot: &AgentTreeSnapshot,
    procs: &[ProcessInfo],
    target_pid: u32,
) -> Result<HighAutonomyAgentMatch, BroomieError> {
    let high_autonomy = detect_high_autonomy_agents(snapshot, procs);
    if let Some(found) = high_autonomy.into_iter().find(|m| m.pid == target_pid) {
        return Ok(found);
    }

    fn find_node(
        nodes: &[broomie_monitor::AgentNode],
        pid: u32,
    ) -> Option<&broomie_monitor::AgentNode> {
        for n in nodes {
            if n.pid == pid {
                return Some(n);
            }
            if let Some(found) = find_node(&n.children, pid) {
                return Some(found);
            }
        }
        None
    }

    fn collect_pids(node: &broomie_monitor::AgentNode, out: &mut Vec<u32>) {
        out.push(node.pid);
        for child in &node.children {
            collect_pids(child, out);
        }
    }

    if let Some(node) = find_node(&snapshot.roots, target_pid) {
        let proc_info = procs.iter().find(|p| p.pid == target_pid);
        let cwd = node
            .cwd
            .clone()
            .or_else(|| proc_info.and_then(|p| p.cwd.clone()));
        let mut subtree_pids = Vec::new();
        collect_pids(node, &mut subtree_pids);
        return Ok(HighAutonomyAgentMatch {
            pid: node.pid,
            start_time_secs: node
                .start_time_secs
                .max(proc_info.map_or(0, |p| p.start_time_secs)),
            harness_id: node.harness_id.clone(),
            process_name: node.name.clone(),
            cwd,
            autonomy_flags: vec!["manual_checkpoint".to_string()],
            subtree_pids,
        });
    }

    if let Some(proc_info) = procs.iter().find(|p| p.pid == target_pid) {
        return Ok(HighAutonomyAgentMatch {
            pid: proc_info.pid,
            start_time_secs: proc_info.start_time_secs,
            harness_id: proc_info.name.clone(),
            process_name: proc_info.name.clone(),
            cwd: proc_info.cwd.clone(),
            autonomy_flags: vec!["manual_checkpoint".to_string()],
            subtree_pids: vec![proc_info.pid],
        });
    }

    Err(BroomieError::Other(format!(
        "no running agent or process found with PID {target_pid}"
    )))
}

/// Runs one automatic high-autonomy agent detection & checkpointing pass for the daemon loop,
/// refreshing live blast-radius metrics on active sessions and transitioning exited sessions
/// to `"completed"`.
pub(crate) fn run_flight_recorder_auto_pass(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
    inspector: &dyn ProcessInspector,
    runaway_cpu_percent: f32,
    runaway_rss_mb: u64,
) -> Result<usize, BroomieError> {
    let Some(db) = storage else {
        return Ok(0);
    };
    let procs = inspector.list_processes()?;
    let existing = db.list_agent_flight_sessions(usize::MAX)?;
    let sigs = AgentSignatures::load(paths)?;
    let thresholds = ClassifierThresholds {
        runaway_cpu_percent,
        runaway_rss_bytes: runaway_rss_mb.saturating_mul(1024 * 1024),
        min_runaway_age_secs: 60,
    };
    let tree = scan_agent_tree(inspector, &sigs, &thresholds)?;
    let matches = detect_high_autonomy_agents(&tree, &procs);

    let mut known_ids: HashSet<String> = HashSet::with_capacity(existing.len());
    let mut active_existing: Vec<AgentFlightSessionRecord> = Vec::new();
    for rec in existing {
        known_ids.insert(rec.session_id.clone());
        if !matches!(rec.status.as_str(), "completed" | "rewound" | "closed") {
            active_existing.push(rec);
        }
    }

    let mut new_matches: Vec<(HighAutonomyAgentMatch, String)> = Vec::new();
    for matched in matches {
        if matched.cwd.is_none() {
            continue;
        }
        let session_id = format!(
            "flight-{}-{}-{}",
            matched.harness_id, matched.pid, matched.start_time_secs
        );
        if !known_ids.contains(&session_id) {
            new_matches.push((matched, session_id));
        }
    }

    // Fast path: when no active sessions need live metrics and no new high-autonomy agents
    // appeared, skip socket enumeration and agent usage log scanning; orphan vault cleanup
    // still runs on a slow startup / 15-minute cadence.
    if active_existing.is_empty() && new_matches.is_empty() {
        maybe_prune_orphaned_flight_vault_periodic(paths, db, false);
        return Ok(0);
    }

    let procs_by_pid: HashMap<u32, &ProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();
    let socket_counts = collect_socket_counts_by_pid(inspector);
    let usage_report = scan_agent_usage(paths, Some(db), false).ok();
    let live_ctx = FlightLiveContext {
        procs_by_pid: &procs_by_pid,
        socket_counts: &socket_counts,
        usage_report: usage_report.as_ref(),
    };
    let now = Utc::now();

    let mut completed_any = false;
    for rec in active_existing {
        let expected_start = parse_session_expected_start_time(&rec.session_id, rec.pid);
        let is_alive = procs_by_pid.get(&rec.pid).is_some_and(|p| {
            p.status != ProcessStatus::Zombie
                && expected_start.is_none_or(|exp| {
                    exp == 0 || p.start_time_secs == 0 || p.start_time_secs == exp
                })
        });

        let checkpoint_items = parse_checkpoint_items(&rec.checkpoint_json);
        let autonomy_flags = parse_autonomy_flags(&rec.autonomy_flags_json);
        let cwd_path = rec.cwd.as_deref().map(PathBuf::from);
        let mut timeline: Vec<FlightTimelineEvent> =
            serde_json::from_str(&rec.timeline_json).unwrap_or_default();

        let files_mutated =
            count_workspace_mutations(cwd_path.as_deref(), &checkpoint_items, rec.started_at);
        let (rep_tokens, rep_usd) =
            lookup_session_usage(usage_report.as_ref(), &rec.harness_id, cwd_path.as_deref());
        let total_tokens = rep_tokens.max(rec.total_tokens);
        let estimated_usd = rep_usd.max(rec.estimated_usd);

        if is_alive {
            let subtree: Vec<u32> = collect_agent_subtree(rec.pid, &procs)
                .into_iter()
                .map(|(pid, _)| pid)
                .collect();
            let subtree_written = subtree
                .iter()
                .filter_map(|pid| procs_by_pid.get(pid))
                .fold(0u64, |acc, p| acc.saturating_add(p.written_bytes));
            let disk_written_bytes = subtree_written.max(rec.disk_written_bytes);
            let outbound_sockets = subtree.iter().fold(0u64, |acc, pid| {
                acc.saturating_add(socket_counts.get(pid).copied().unwrap_or(0))
            });

            let changed = disk_written_bytes != rec.disk_written_bytes
                || outbound_sockets != rec.outbound_sockets
                || files_mutated != rec.files_mutated
                || total_tokens != rec.total_tokens;
            if changed {
                push_timeline_bounded(
                    &mut timeline,
                    FlightTimelineEvent {
                        timestamp: now,
                        kind: "blast_radius_sample".to_string(),
                        detail: format!(
                            "Live sample: {} B written, {} outbound socket(s), {} file(s) mutated, {} tok",
                            disk_written_bytes, outbound_sockets, files_mutated, total_tokens
                        ),
                        tokens: Some(total_tokens),
                        bytes_delta: Some(
                            disk_written_bytes.saturating_sub(rec.disk_written_bytes),
                        ),
                    },
                );
                let blast = compute_flight_blast_radius(&FlightBlastRadiusInput {
                    session_id: rec.session_id.clone(),
                    pid: rec.pid,
                    harness_id: rec.harness_id.clone(),
                    autonomy_flags,
                    cwd: cwd_path,
                    total_tokens,
                    estimated_usd,
                    disk_written_bytes,
                    outbound_sockets,
                    files_mutated,
                    existing_timeline: timeline,
                    now,
                });
                let updated = build_flight_session_record(
                    &blast,
                    rec.started_at,
                    None,
                    rec.status,
                    rec.checkpoint_json,
                )?;
                db.upsert_agent_flight_session(&updated)?;
            }
        } else {
            completed_any = true;
            let files_mutated = files_mutated.max(rec.files_mutated);
            push_timeline_bounded(
                &mut timeline,
                FlightTimelineEvent {
                    timestamp: now,
                    kind: "session_completed".to_string(),
                    detail: format!(
                        "Agent PID {} exited; final metrics: {} B written, {} file(s) mutated, {} tok",
                        rec.pid, rec.disk_written_bytes, files_mutated, total_tokens
                    ),
                    tokens: Some(total_tokens),
                    bytes_delta: Some(0),
                },
            );
            let blast = compute_flight_blast_radius(&FlightBlastRadiusInput {
                session_id: rec.session_id.clone(),
                pid: rec.pid,
                harness_id: rec.harness_id.clone(),
                autonomy_flags,
                cwd: cwd_path,
                total_tokens,
                estimated_usd,
                disk_written_bytes: rec.disk_written_bytes,
                outbound_sockets: rec.outbound_sockets,
                files_mutated,
                existing_timeline: timeline,
                now,
            });
            let completed = build_flight_session_record(
                &blast,
                rec.started_at,
                Some(now),
                "completed",
                rec.checkpoint_json,
            )?;
            db.upsert_agent_flight_session(&completed)?;
        }
    }

    let mut created = 0usize;

    for (matched, session_id) in new_matches {
        match capture_flight_checkpoint_with_context(
            paths,
            Some(db),
            &matched,
            Some(session_id),
            Some(&live_ctx),
        ) {
            Ok(_) => created += 1,
            Err(err) => {
                tracing::debug!(
                    pid = matched.pid,
                    harness = %matched.harness_id,
                    %err,
                    "auto flight checkpoint skipped"
                );
            }
        }
    }

    maybe_prune_orphaned_flight_vault_periodic(paths, db, created > 0 || completed_any);

    Ok(created)
}

impl RealCoreBackend {
    pub(super) async fn cmd_list_agent_flight_sessions(
        &self,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let newer_schema_blocked = self.storage_newer_schema_blocked.clone();
        let bounded = limit.clamp(1, 500);
        let summaries = tokio::task::spawn_blocking(
            move || -> Result<Vec<AgentFlightSessionSummary>, BroomieError> {
                let storage =
                    super::open_storage_or_read_only(storage, &db_path, &newer_schema_blocked)?;
                let Some(db) = storage else {
                    return Ok(Vec::new());
                };
                let rows = db.list_agent_flight_sessions(bounded)?;
                Ok(rows.iter().map(flight_record_to_summary).collect())
            },
        )
        .await
        .map_err(|e| {
            BroomieError::Other(format!("list agent flight sessions join error: {e}"))
        })??;

        Self::emit(&events, CoreEvent::AgentFlightSessionsReady(summaries)).await;
        Ok(())
    }

    pub(super) async fn cmd_capture_agent_flight_checkpoint(
        &self,
        pid: u32,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let storage = self.storage_arc();
        let inspector = self.inspector.clone();

        let summary = tokio::task::spawn_blocking(
            move || -> Result<AgentFlightSessionSummary, BroomieError> {
                let procs = inspector.list_processes()?;
                let sigs = AgentSignatures::load(&paths)?;
                let thresholds = ClassifierThresholds {
                    runaway_cpu_percent: cfg.runaway_cpu_percent,
                    runaway_rss_bytes: cfg.runaway_rss_mb.saturating_mul(1024 * 1024),
                    min_runaway_age_secs: 60,
                };
                let tree = scan_agent_tree(inspector.as_ref(), &sigs, &thresholds)?;
                let matched = find_agent_match_for_pid(&tree, &procs, pid)?;
                capture_flight_checkpoint_for_match(&paths, storage.as_deref(), &matched, None)
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("capture flight checkpoint join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::AgentFlightSessionUpdated(Box::new(summary)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_rewind_agent_flight_session(
        &self,
        session_id: String,
        terminate_agent: bool,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let paths = self.paths.clone();
        let read_only = self.read_only;
        let storage = self.storage_arc();
        let db_path = self.paths.broomie_telemetry_db();
        let newer_schema_blocked = self.storage_newer_schema_blocked.clone();
        let inspector = self.inspector.clone();
        let signaler = self.signaler.clone();
        let forbidden = self.guard.recovery_forbidden_prefixes();
        let cancel_bg = cancel.clone();

        let report =
            tokio::task::spawn_blocking(move || -> Result<FlightRewindReport, BroomieError> {
                // Read-only backends carry no writable handle; dry-run previews open the
                // telemetry DB read-only instead of failing outright.
                let storage = if storage.is_none() && read_only {
                    super::open_storage_or_read_only(None, &db_path, &newer_schema_blocked)?
                } else {
                    storage
                };
                let db = storage.as_deref().ok_or_else(|| {
                    BroomieError::Other(
                        "telemetry storage unavailable for flight rewind".to_string(),
                    )
                })?;
                let rec = db.get_agent_flight_session(&session_id)?.ok_or_else(|| {
                    BroomieError::Other(format!("flight session '{session_id}' not found"))
                })?;
                let raw_cwd = rec.cwd.as_deref().ok_or_else(|| {
                    BroomieError::Other(format!(
                        "flight session '{session_id}' has no recorded cwd"
                    ))
                })?;
                let cwd_path = Path::new(raw_cwd);
                let cwd_meta = fs::symlink_metadata(cwd_path).map_err(|err| {
                    BroomieError::Other(format!(
                        "flight session cwd '{}' is inaccessible: {err}",
                        cwd_path.display()
                    ))
                })?;
                if cwd_meta.file_type().is_symlink() || !cwd_meta.is_dir() {
                    return Err(BroomieError::Other(format!(
                        "refusing rewind into non-directory or symlink cwd '{}'",
                        cwd_path.display()
                    )));
                }
                let canonical_cwd = fs::canonicalize(cwd_path)?;
                let entries = parse_checkpoint_items(&rec.checkpoint_json);
                let flight_root = flight_vault_root(&paths);
                let canonical_flight_root = if entries.is_empty() {
                    fs::canonicalize(&flight_root).unwrap_or_else(|_| flight_root.clone())
                } else {
                    let vault_meta = fs::symlink_metadata(&flight_root).map_err(|err| {
                        BroomieError::Other(format!(
                            "flight_vault root '{}' is inaccessible: {err}",
                            flight_root.display()
                        ))
                    })?;
                    if vault_meta.file_type().is_symlink() || !vault_meta.is_dir() {
                        return Err(BroomieError::Other(format!(
                            "refusing rewind from symlink or non-directory flight_vault '{}'",
                            flight_root.display()
                        )));
                    }
                    fs::canonicalize(&flight_root)?
                };

                let mut report = FlightRewindReport {
                    session_id: session_id.clone(),
                    dry_run,
                    ..Default::default()
                };

                // Terminate (and wait for) the runaway agent BEFORE restoring any file so the live
                // agent cannot immediately overwrite or corrupt the restored checkpoint.
                let mut restore_blocked: Option<String> = None;
                if terminate_agent && rec.pid > 1 {
                    let procs = inspector.list_processes_light().map_err(|err| {
                        BroomieError::Other(format!(
                            "failed enumerating processes before flight rewind: {err}"
                        ))
                    })?;
                    let self_pid = inspector.current_pid();
                    let protected_ancestors = compute_protected_ancestors(self_pid, &procs);
                    if let Some(live_proc) = procs.iter().find(|p| p.pid == rec.pid) {
                        let expected_start =
                            parse_session_expected_start_time(&rec.session_id, rec.pid);
                        let rec_epoch =
                            u64::try_from(rec.started_at.timestamp().max(0)).unwrap_or(0);
                        let pid_reused = match expected_start {
                            Some(expected) => live_proc.start_time_secs != expected,
                            None => live_proc.start_time_secs > rec_epoch.saturating_add(5),
                        };

                        if rec.pid == self_pid || protected_ancestors.contains(&rec.pid) {
                            report.notes.push(format!(
                                "Refused to terminate self or protected ancestor PID {}",
                                rec.pid
                            ));
                        } else if is_critical_session_process(live_proc)
                            || is_additional_protected_process(live_proc)
                        {
                            report.notes.push(format!(
                                "Refused to terminate critical session process '{}' (PID {})",
                                live_proc.name, rec.pid
                            ));
                        } else if pid_reused {
                            report.notes.push(format!(
                                "Refused to terminate PID {} due to PID-reuse start_time mismatch (live={}, recorded={:?})",
                                rec.pid, live_proc.start_time_secs, expected_start
                            ));
                        } else if !process_uid_matches_current(rec.pid) {
                            let reason = format!(
                                "Refused to terminate PID {} because its owner could not be verified as the current user; files were not restored while the agent is still running",
                                rec.pid
                            );
                            report.notes.push(reason.clone());
                            restore_blocked = Some(reason);
                        } else if dry_run {
                            report.notes.push(format!(
                                "Dry-run: would terminate agent subtree rooted at PID {} before restoring files",
                                rec.pid
                            ));
                        } else {
                            let mut protected: Vec<u32> = protected_ancestors.clone();
                            protected.push(self_pid);
                            protected.extend(
                                procs
                                    .iter()
                                    .filter(|p| {
                                        is_critical_session_process(p)
                                            || is_additional_protected_process(p)
                                    })
                                    .map(|p| p.pid),
                            );
                            match terminate_agent_subtree_and_wait(
                                inspector.as_ref(),
                                signaler.as_ref(),
                                rec.pid,
                                &procs,
                                &protected,
                                &cancel_bg,
                            ) {
                                Ok(count) => {
                                    report.terminated_agent = true;
                                    report.notes.push(format!(
                                        "Terminated {count} process(es) in agent subtree PID {} before restoring files",
                                        rec.pid
                                    ));
                                }
                                Err(reason) => {
                                    report.notes.push(reason.clone());
                                    restore_blocked = Some(reason);
                                }
                            }
                        }
                    }
                }

                if let Some(reason) = restore_blocked {
                    report.skipped_count += entries.len();
                    report.blocked_paths.push(reason);
                    return Ok(report);
                }

                for entry in &entries {
                    if cancel_bg.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }
                    if let Err(reason) = validate_flight_rewind_entry(entry, &canonical_cwd) {
                        report.skipped_count += 1;
                        report.blocked_paths.push(reason);
                        continue;
                    }
                    let canon_vault_path = match validate_flight_vault_backing_path(
                        &entry.vault_path,
                        &canonical_flight_root,
                    ) {
                        Ok(p) => p,
                        Err(reason) => {
                            report.skipped_count += 1;
                            report.blocked_paths.push(reason);
                            continue;
                        }
                    };
                    let mut verified_entry = entry.clone();
                    verified_entry.vault_path = canon_vault_path;

                    let outcome = if dry_run {
                        vault_restore_entry(
                            &verified_entry,
                            None,
                            ConflictPolicy::Rename,
                            true,
                            &forbidden,
                        )
                        .map(|_| ())
                        .map_err(|err| {
                            format!("{}: {err}", verified_entry.original_path.display())
                        })
                    } else {
                        restore_flight_entry_atomic(&verified_entry, &forbidden).map(|_| ())
                    };
                    match outcome {
                        Ok(()) => {
                            report.restored_count += 1;
                            report
                                .restored_paths
                                .push(verified_entry.original_path.clone());
                        }
                        Err(reason) => {
                            report.skipped_count += 1;
                            report.blocked_paths.push(reason);
                        }
                    }
                }

                if !dry_run {
                    db.update_agent_flight_status(&session_id, "rewound", Some(Utc::now()))?;
                }

                Ok(report)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("flight rewind join error: {e}")))??;

        Self::emit(&events, CoreEvent::AgentFlightRewound(Box::new(report))).await;
        Ok(())
    }

    pub(crate) fn run_flight_recorder_tick(&self) -> Result<usize, BroomieError> {
        if self.read_only {
            return Ok(0);
        }
        let cfg = self.read_config();
        if !cfg.agent_flight_recorder_enabled {
            return Ok(0);
        }
        run_flight_recorder_auto_pass(
            &self.paths,
            self.storage(),
            self.inspector.as_ref(),
            cfg.runaway_cpu_percent,
            cfg.runaway_rss_mb,
        )
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    #[test]
    fn process_uid_check_verifies_euid_and_fails_closed_on_missing_or_root_pid() {
        let parsed = parse_proc_status_euid("Name:\tagent\nUid:\t1000\t2000\t2000\t2000\n");
        assert_eq!(parsed, Some(2000));
        assert_eq!(
            parse_proc_status_euid("Name:\tagent\nGid:\t0\t0\t0\t0\n"),
            None
        );
        assert!(process_uid_matches_current(std::process::id()));
        assert!(!process_uid_matches_current(0));
        assert!(!process_uid_matches_current(u32::MAX));
    }

    #[test]
    fn discard_orphaned_flight_blobs_cleans_only_regular_files_inside_vault() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let vault_root = tmp.path().join("flight_vault");
        let outside_dir = tmp.path().join("outside");
        fs::create_dir_all(&vault_root).expect("mkdir vault");
        fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let orphan = vault_root.join("orphan.blob");
        let outside = outside_dir.join("keep.txt");
        fs::write(&orphan, b"orphan").expect("write orphan");
        fs::write(&outside, b"keep").expect("write outside");

        #[cfg(unix)]
        let link_in_vault = {
            let p = vault_root.join("link.blob");
            std::os::unix::fs::symlink(&outside, &p).expect("symlink");
            p
        };

        let now = Utc::now();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut items = vec![
            VaultSnapshotItem {
                id: "1".to_string(),
                original_path: outside_dir.join("a"),
                vault_path: orphan.clone(),
                size_bytes: 6,
                content_hash: "0".repeat(64),
                created_at: now,
                expires_at: now + ChronoDuration::days(1),
                watched_root: outside_dir.clone(),
                used_cow_clone: false,
                used_hardlink: false,
            },
            VaultSnapshotItem {
                id: "2".to_string(),
                original_path: outside_dir.join("b"),
                vault_path: outside.clone(),
                size_bytes: 4,
                content_hash: "0".repeat(64),
                created_at: now,
                expires_at: now + ChronoDuration::days(1),
                watched_root: outside_dir.clone(),
                used_cow_clone: false,
                used_hardlink: false,
            },
        ];
        #[cfg(unix)]
        items.push(VaultSnapshotItem {
            id: "3".to_string(),
            original_path: outside_dir.join("c"),
            vault_path: link_in_vault.clone(),
            size_bytes: 4,
            content_hash: "0".repeat(64),
            created_at: now,
            expires_at: now + ChronoDuration::days(1),
            watched_root: outside_dir,
            used_cow_clone: false,
            used_hardlink: false,
        });

        discard_orphaned_flight_blobs(&items, &vault_root);
        assert!(
            !orphan.exists(),
            "orphan inside flight_vault must be removed"
        );
        assert!(outside.exists(), "outside file must never be removed");
        #[cfg(unix)]
        assert!(
            fs::symlink_metadata(&link_in_vault).is_ok(),
            "symlink inside vault must not be unlinked as regular payload"
        );
    }

    #[test]
    fn core14_auto_pass_updates_live_blast_radius_and_marks_exited_sessions_completed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        let workdir = tmp.path().join("repo");
        fs::create_dir_all(&home).expect("mkdir home");
        fs::create_dir_all(&workdir).expect("mkdir repo");
        let tracked_file = workdir.join("main.rs");
        fs::write(&tracked_file, b"fn main() {}").expect("write main.rs");

        let paths = StandardPaths::for_home(home);
        fs::create_dir_all(&paths.data_dir).expect("mkdir data_dir");
        let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");

        let agent_proc = ProcessInfo {
            pid: 5150,
            ppid: Some(1),
            pgid: Some(5150),
            name: "codex".to_string(),
            cmd: vec!["codex".to_string(), "--full-auto".to_string()],
            exe: None,
            cwd: Some(workdir.clone()),
            status: ProcessStatus::Running,
            cpu_percent: 12.0,
            memory_bytes: 128 * 1024 * 1024,
            written_bytes: 4096,
            start_time_secs: 1_700_000_000,
            run_time_secs: 30,
            listening_ports: Vec::new(),
        };
        let mock = broomie_platform::MockProcessBackend::new(vec![agent_proc.clone()], 999_999);

        // Pass 1: discovers active high-autonomy agent and captures checkpoint with live I/O.
        let created =
            run_flight_recorder_auto_pass(&paths, Some(&db), &mock, 80.0, 2048).expect("pass 1");
        assert_eq!(created, 1);
        let sessions = db.list_agent_flight_sessions(10).expect("list sessions");
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].status, "checkpointed");
        assert_eq!(sessions[0].disk_written_bytes, 4096);
        assert!(sessions[0].ended_at.is_none());

        // Mutate tracked file and increase process I/O on Pass 2.
        fs::write(&tracked_file, b"fn main() { println!(\"mutated\"); }").expect("mutate file");
        let mut updated_proc = agent_proc;
        updated_proc.written_bytes = 65_536;
        mock.set_processes(vec![updated_proc]);

        let created2 =
            run_flight_recorder_auto_pass(&paths, Some(&db), &mock, 80.0, 2048).expect("pass 2");
        assert_eq!(created2, 0);
        let sessions2 = db.list_agent_flight_sessions(10).expect("list sessions 2");
        assert_eq!(sessions2[0].status, "checkpointed");
        assert_eq!(sessions2[0].disk_written_bytes, 65_536);
        assert!(
            sessions2[0].files_mutated >= 1,
            "expected mutated file count >= 1, got {}",
            sessions2[0].files_mutated
        );
        let timeline: Vec<FlightTimelineEvent> =
            serde_json::from_str(&sessions2[0].timeline_json).expect("timeline json");
        assert!(timeline.len() >= 2);

        // Pass 3: agent process exits -> session transitions to completed with ended_at set.
        mock.set_processes(Vec::new());
        let created3 =
            run_flight_recorder_auto_pass(&paths, Some(&db), &mock, 80.0, 2048).expect("pass 3");
        assert_eq!(created3, 0);
        let sessions3 = db.list_agent_flight_sessions(10).expect("list sessions 3");
        assert_eq!(sessions3[0].status, "completed");
        assert!(sessions3[0].ended_at.is_some());
    }

    #[test]
    fn flight_vault_rotates_on_max_bytes_and_prunes_orphan_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let workspace = paths.home.join("repo");
        fs::create_dir_all(&workspace).expect("mkdir repo");
        let f1 = workspace.join("a.rs");
        let f2 = workspace.join("b.rs");
        let payload_a = vec![b'a'; 1500];
        let payload_b = vec![b'b'; 1500];
        fs::write(&f1, &payload_a).expect("write a.rs");
        fs::write(&f2, &payload_b).expect("write b.rs");

        let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");

        let make_match = |pid: u32, start: u64| HighAutonomyAgentMatch {
            harness_id: "codex-cli".to_string(),
            process_name: "codex".to_string(),
            pid,
            cwd: Some(workspace.clone()),
            start_time_secs: start,
            autonomy_flags: vec!["--dangerously-bypass-approvals-and-sandbox".to_string()],
            subtree_pids: vec![pid],
        };

        let m1 = make_match(10_001, 1_700_000_001);
        let spec1 = build_flight_checkpoint_spec(&m1, "flight-rot-1".to_string()).expect("spec1");
        let mut vault_cfg = build_flight_vault_config(&paths, &workspace);
        vault_cfg.max_total_bytes = 3500;

        capture_flight_checkpoint_with_vault_cfg(&paths, Some(&db), &m1, &spec1, &vault_cfg, None)
            .expect("first checkpoint fits in 3500B vault");

        // Second checkpoint (another 3000B) MUST trigger eviction rotation of older blobs under 3500B cap.
        let m2 = make_match(10_002, 1_700_000_002);
        let spec2 = build_flight_checkpoint_spec(&m2, "flight-rot-2".to_string()).expect("spec2");
        capture_flight_checkpoint_with_vault_cfg(&paths, Some(&db), &m2, &spec2, &vault_cfg, None)
            .expect("second checkpoint rotates old blobs");

        let total_after = compute_existing_flight_vault_bytes(Some(&db), &vault_cfg.vault_root);
        assert!(
            total_after <= vault_cfg.max_total_bytes,
            "vault bytes {total_after} must stay <= max_total_bytes {}",
            vault_cfg.max_total_bytes
        );

        // Orphan vault file outside DB session tracking is cleaned by prune_orphaned_flight_vault_files.
        let orphan_blob = vault_cfg.vault_root.join("vault-0-orphan_deleted.txt");
        fs::write(&orphan_blob, b"stale-orphan").expect("write orphan blob");
        let pruned = prune_orphaned_flight_vault_files(&paths, Some(&db)).expect("prune orphans");
        assert!(pruned >= 1);
        assert!(!orphan_blob.exists());
    }

    #[test]
    fn core3_mutation_hash_cache_catches_same_length_fresh_write_and_uses_aged_cache() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let file_path = tmp.path().join("tracked.rs");
        fs::write(&file_path, b"aaaaaaaaaaaa").expect("write initial");
        let initial_hash = blake3_file_hex_opt(&file_path).expect("hash initial");
        let now = Utc::now();
        let item = VaultSnapshotItem {
            id: "item-1".to_string(),
            original_path: file_path.clone(),
            vault_path: tmp.path().join("vault-item-1"),
            size_bytes: 12,
            content_hash: initial_hash.clone(),
            created_at: now,
            expires_at: now + ChronoDuration::days(1),
            watched_root: tmp.path().to_path_buf(),
            used_cow_clone: false,
            used_hardlink: false,
        };

        let stamp = FileStamp::from_path_nofollow(&file_path).expect("stamp");
        let mtime = stamp.modified;
        let future_now = mtime + MTIME_CACHE_SAFE_AGE + Duration::from_secs(1);

        // Seeding a freshly written file (age < MTIME_CACHE_SAFE_AGE) MUST NOT insert into the
        // cache, so a later poll at `future_now` cannot hit a stale racy-git entry.
        seed_mutation_hash_cache_if_unchanged(
            &file_path,
            Some(stamp),
            12,
            &initial_hash,
            SystemTime::now(),
        );
        assert_eq!(
            cached_blake3_matches(&file_path, Some(stamp), &initial_hash, future_now),
            None,
            "freshly-seeded entry must not be cached before mtime ages past MTIME_CACHE_SAFE_AGE"
        );
        assert_eq!(
            count_workspace_mutations(None, std::slice::from_ref(&item), now),
            0
        );

        // Same-length overwrite within the fresh mtime guard window MUST still be detected.
        fs::write(&file_path, b"bbbbbbbbbbbb").expect("overwrite same len");
        assert_eq!(
            count_workspace_mutations(None, std::slice::from_ref(&item), now),
            1
        );
        let mutated_stamp = FileStamp::from_path_nofollow(&file_path).expect("mutated stamp");
        let mutated_hash = blake3_file_hex_opt(&file_path).expect("mutated hash");
        let aged_hash_time = mutated_stamp.modified + MTIME_CACHE_SAFE_AGE + Duration::from_secs(1);

        // Seeding with a mismatched pre-stamp (simulated concurrent change during vault protect)
        // MUST NOT populate the cache even when aged.
        let mut stale_pre_stamp = mutated_stamp;
        stale_pre_stamp.modified = mutated_stamp
            .modified
            .checked_sub(Duration::from_secs(5))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        seed_mutation_hash_cache_if_unchanged(
            &file_path,
            Some(stale_pre_stamp),
            12,
            &initial_hash,
            aged_hash_time,
        );
        assert_eq!(
            cached_blake3_matches(
                &file_path,
                Some(stale_pre_stamp),
                &initial_hash,
                aged_hash_time + Duration::from_secs(10)
            ),
            None,
            "TOCTOU pre/post stamp mismatch must refuse seeding cache"
        );

        // Once the file's mtime is already aged past MTIME_CACHE_SAFE_AGE at hash time, inserting
        // into the cache succeeds and serves subsequent zero-hash lookups.
        insert_mutation_hash_cache_at(&file_path, mutated_stamp, &mutated_hash, aged_hash_time);
        assert_eq!(
            cached_blake3_matches(
                &file_path,
                Some(mutated_stamp),
                &initial_hash,
                aged_hash_time + Duration::from_secs(10)
            ),
            Some(false)
        );
        assert_eq!(
            cached_blake3_matches(
                &file_path,
                Some(mutated_stamp),
                &mutated_hash,
                aged_hash_time + Duration::from_secs(10)
            ),
            Some(true)
        );

        // On Unix, changing inode or ctime must miss the cache even when (size, mtime) match.
        #[cfg(unix)]
        {
            let mut different_ino = mutated_stamp;
            different_ino.ino = mutated_stamp.ino.wrapping_add(1);
            assert_eq!(
                cached_blake3_matches(
                    &file_path,
                    Some(different_ino),
                    &mutated_hash,
                    aged_hash_time + Duration::from_secs(10)
                ),
                None,
                "different inode must invalidate cached hash"
            );

            let mut different_ctime = mutated_stamp;
            different_ctime.ctime = mutated_stamp.ctime.wrapping_add(1);
            assert_eq!(
                cached_blake3_matches(
                    &file_path,
                    Some(different_ctime),
                    &mutated_hash,
                    aged_hash_time + Duration::from_secs(10)
                ),
                None,
                "different ctime must invalidate cached hash"
            );

            let symlink_path = tmp.path().join("symlink_target.rs");
            std::os::unix::fs::symlink(&file_path, &symlink_path).expect("symlink");
            assert_eq!(
                blake3_file_hex_and_stamp(&symlink_path),
                None,
                "O_NOFOLLOW must reject symlinks when hashing tracked files"
            );
        }
    }

    #[test]
    fn core3_periodic_orphan_prune_keys_by_vault_root_and_stamps_only_on_success() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root_a = tmp.path().join("home_a/flight_vault");
        let root_b = tmp.path().join("home_b/flight_vault");
        let map: Mutex<HashMap<PathBuf, Instant>> = Mutex::new(HashMap::new());

        // 1. Missing vault_root directory returns false without stamping LAST_PRUNE.
        let mut calls = 0usize;
        assert!(!maybe_prune_orphaned_flight_vault_with(
            &map,
            root_a.clone(),
            false,
            || {
                calls += 1;
                Ok(0)
            }
        ));
        assert_eq!(calls, 0);
        assert!(map.lock().expect("lock").is_empty());

        // 2. Once root_a exists, a transient Err must NOT stamp LAST_PRUNE so next tick retries.
        fs::create_dir_all(&root_a).expect("mkdir root_a");
        assert!(!maybe_prune_orphaned_flight_vault_with(
            &map,
            root_a.clone(),
            false,
            || {
                calls += 1;
                Err(BroomieError::Other("transient busy".to_string()))
            }
        ));
        assert_eq!(calls, 1);
        assert!(!map.lock().expect("lock").contains_key(&root_a));

        // 3. Subsequent Ok(_) succeeds and stamps ONLY root_a; immediate retry is throttled.
        assert!(maybe_prune_orphaned_flight_vault_with(
            &map,
            root_a.clone(),
            false,
            || {
                calls += 1;
                Ok(2)
            }
        ));
        assert_eq!(calls, 2);
        assert!(!maybe_prune_orphaned_flight_vault_with(
            &map,
            root_a.clone(),
            false,
            || {
                calls += 1;
                Ok(0)
            }
        ));
        assert_eq!(calls, 2);

        // 4. Independent vault_root (root_b) is NOT suppressed by root_a's timestamp.
        fs::create_dir_all(&root_b).expect("mkdir root_b");
        assert!(maybe_prune_orphaned_flight_vault_with(
            &map,
            root_b.clone(),
            false,
            || {
                calls += 1;
                Ok(1)
            }
        ));
        assert_eq!(calls, 3);
    }
}
