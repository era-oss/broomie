//! Cross-platform user-space file lock and open-handle inspection ("File Locksmith").
//!
//! Provides pure cross-OS parsers ([`parse_proc_locks_and_fds`], [`parse_lsof_lock_output`]) and
//! [`inspect_file_locks_userspace`] for Linux (`/proc`), macOS (bounded `lsof`), and Windows
//! (dynamic `rstrtmgr.dll` Restart Manager + directory process fallback).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::PlatformError;
use crate::process::{ProcessInfo, ProcessInspector};

/// Maximum number of directory children sampled per directory target on Windows Restart Manager.
#[cfg(target_os = "windows")]
const MAX_WINDOWS_DIR_PROBE_FILES: usize = 256;

/// Single process holding an open file descriptor, memory mapping, or advisory/mandatory lock on a
/// queried path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLockHolder {
    /// Process ID holding the handle/descriptor/lock.
    pub pid: u32,
    /// Short process name.
    pub process_name: String,
    /// Executable path of the holding process, if visible.
    pub exe: Option<PathBuf>,
    /// File or directory path matched by the query.
    pub matched_path: PathBuf,
    /// Descriptor/handle/source label (e.g., `"fd:3"`, `"mmap"`, `"flock"`, `"rm"`).
    pub fd_or_handle: String,
    /// Access or lock mode (`"read"`, `"write"`, `"read-write"`, `"advisory-lock"`, `"mmap"`, `"unknown"`).
    pub access_mode: String,
    /// Whether the holder appears to belong to an elevated/other-user process.
    pub is_elevated_target: bool,
}

/// Result of inspecting file locks and open handles for one or more target paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLockReport {
    /// Target paths requested for inspection.
    pub target_paths: Vec<PathBuf>,
    /// Matching lock/handle holders discovered.
    pub holders: Vec<FileLockHolder>,
    /// `true` when privileged `broomie-helper` results were merged into this report.
    pub used_helper: bool,
    /// Non-fatal warning when some processes could not be inspected in user-space due to permissions.
    pub partial_permission_warning: Option<String>,
    /// Informational notes about platform scope or fallbacks.
    pub notes: Vec<String>,
}

/// Pure input representation of a process's `/proc/<pid>/fd/*` and `/proc/<pid>/maps` state for
/// deterministic cross-OS testing of Linux lock parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcFdInput {
    /// Process ID.
    pub pid: u32,
    /// Process comm/name.
    pub process_name: String,
    /// Process executable path, if known.
    pub exe: Option<PathBuf>,
    /// Open descriptors: `(fd_name, link_target, optional_access_mode)`.
    pub fds: Vec<(String, PathBuf, Option<String>)>,
    /// Optional raw contents of `/proc/<pid>/maps`.
    pub maps_content: Option<String>,
}

/// Parsed advisory/mandatory lock entry from Linux `/proc/locks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcLockEntry {
    /// Lock holder PID.
    pub pid: u32,
    /// Target inode number.
    pub inode: u64,
    /// Lock mode (`"read"`, `"write"`, or `"advisory-lock"`).
    pub mode: String,
    /// Lock kind (`"posix"`, `"flock"`, `"ofd"`, `"lease"`, or `"lock"`).
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FullProcLockEntry {
    pid: u32,
    dev: Option<DevPair>,
    inode: u64,
    mode: String,
    kind: String,
}

type DevPair = (u32, u32);
type PidDevInode = (u32, Option<DevPair>, u64);
type LockMap<'a> = HashMap<PidDevInode, Vec<&'a FullProcLockEntry>>;

struct ParsedMapsEntry<'a> {
    perms: &'a str,
    dev: Option<DevPair>,
    inode: u64,
    path: PathBuf,
}

fn parse_hex_major_minor(raw: &str) -> Option<(u32, u32)> {
    let (maj, min) = raw.split_once(':')?;
    let major = u32::from_str_radix(maj.trim(), 16).ok()?;
    let minor = u32::from_str_radix(min.trim(), 16).ok()?;
    Some((major, minor))
}

fn parse_proc_locks_full(content: &str) -> Vec<FullProcLockEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let mut cols = line.split_whitespace();
        let Some(_seq) = cols.next() else {
            continue;
        };
        let second = match cols.next() {
            Some(tok) => tok,
            None => continue,
        };
        let kind_raw = if second == "->" {
            match cols.next() {
                Some(tok) => tok,
                None => continue,
            }
        } else {
            second
        };
        let Some(_lock_type) = cols.next() else {
            continue;
        };
        let Some(access_raw) = cols.next() else {
            continue;
        };
        let Some(pid_raw) = cols.next() else {
            continue;
        };
        let Ok(pid) = pid_raw.parse::<u32>() else {
            continue;
        };
        let Some(dev_inode_raw) = cols.next() else {
            continue;
        };
        let mut dev_parts = dev_inode_raw.split(':');
        let (Some(maj), Some(min), Some(inode_str)) =
            (dev_parts.next(), dev_parts.next(), dev_parts.next())
        else {
            continue;
        };
        if dev_parts.next().is_some() {
            continue;
        }
        let dev = u32::from_str_radix(maj, 16)
            .ok()
            .zip(u32::from_str_radix(min, 16).ok());
        let Ok(inode) = inode_str.parse::<u64>() else {
            continue;
        };
        if pid == 0 || inode == 0 {
            continue;
        }
        let mode = if access_raw.eq_ignore_ascii_case("READ") {
            "read".to_string()
        } else if access_raw.eq_ignore_ascii_case("WRITE") {
            "write".to_string()
        } else {
            "advisory-lock".to_string()
        };
        let kind = if kind_raw.eq_ignore_ascii_case("POSIX") {
            "posix".to_string()
        } else if kind_raw.eq_ignore_ascii_case("FLOCK") {
            "flock".to_string()
        } else if kind_raw.eq_ignore_ascii_case("OFDLCK") {
            "ofd".to_string()
        } else if kind_raw.eq_ignore_ascii_case("LEASE") {
            "lease".to_string()
        } else {
            "lock".to_string()
        };
        entries.push(FullProcLockEntry {
            pid,
            dev,
            inode,
            mode,
            kind,
        });
    }
    entries
}

/// Parses Linux `/proc/locks` text into [`ProcLockEntry`] records.
///
/// Handles both active lock lines (`1: POSIX  ADVISORY  WRITE 1234 08:01:567890 0 EOF`)
/// and blocked waiter lines (`1: -> POSIX  ADVISORY  WRITE 1235 08:01:567890 0 EOF`).
pub fn parse_proc_locks(content: &str) -> Vec<ProcLockEntry> {
    parse_proc_locks_full(content)
        .into_iter()
        .map(|e| ProcLockEntry {
            pid: e.pid,
            inode: e.inode,
            mode: e.mode,
            kind: e.kind,
        })
        .collect()
}

/// Strips the Linux `" (deleted)"` suffix appended to unlinked open fd / mmap targets.
pub fn strip_linux_deleted_suffix(path: &Path) -> (PathBuf, bool) {
    let raw = path.to_string_lossy();
    if let Some(stripped) = raw.strip_suffix(" (deleted)") {
        (PathBuf::from(stripped), true)
    } else {
        (path.to_path_buf(), false)
    }
}

/// Returns `true` when `candidate` is equal to `target` or resides underneath directory `target`
/// using normalized, case-insensitive / verbatim `\\?\`-aware component prefix matching.
pub fn path_matches_target(candidate: &Path, targets: &[PathBuf]) -> bool {
    let precomputed: Vec<(&Path, PathBuf)> = targets
        .iter()
        .map(|t| (t.as_path(), strip_linux_deleted_suffix(t).0))
        .collect();
    let (clean, _) = strip_linux_deleted_suffix(candidate);
    candidate_matches_precomputed(candidate, &clean, &precomputed)
}

fn candidate_matches_precomputed(
    candidate: &Path,
    clean_candidate: &Path,
    precomputed_targets: &[(&Path, PathBuf)],
) -> bool {
    precomputed_targets.iter().any(|(raw_t, clean_t)| {
        clean_candidate == clean_t.as_path()
            || crate::sandbox::path_starts_with(clean_candidate, clean_t)
            || candidate == *raw_t
            || crate::sandbox::path_starts_with(candidate, raw_t)
    })
}

/// Parses Linux `/proc/locks` content alongside `/proc/<pid>/fd/*` + `/proc/<pid>/maps` inputs
/// into deduplicated [`FileLockHolder`] entries matching `target_paths`.
pub fn parse_proc_locks_and_fds(
    proc_locks_content: &str,
    proc_entries: &[ProcFdInput],
    target_paths: &[PathBuf],
) -> Vec<FileLockHolder> {
    if target_paths.is_empty() {
        return Vec::new();
    }

    let precomputed_targets: Vec<(&Path, PathBuf)> = target_paths
        .iter()
        .map(|t| (t.as_path(), strip_linux_deleted_suffix(t).0))
        .collect();

    let lock_entries = parse_proc_locks_full(proc_locks_content);
    let mut locks_by_pid_dev_inode: LockMap<'_> = HashMap::new();
    for entry in &lock_entries {
        locks_by_pid_dev_inode
            .entry((entry.pid, entry.dev, entry.inode))
            .or_default()
            .push(entry);
    }

    let mut holders = Vec::new();
    let mut seen: HashSet<(u32, PathBuf, String)> = HashSet::new();

    for proc_input in proc_entries {
        let mut matched_inodes_for_pid: HashMap<(Option<DevPair>, u64), PathBuf> = HashMap::new();

        for (fd_name, link_target, opt_mode) in &proc_input.fds {
            let (clean_path, is_deleted) = strip_linux_deleted_suffix(link_target);
            if !candidate_matches_precomputed(link_target, &clean_path, &precomputed_targets) {
                continue;
            }
            let fd_label = format!("fd:{fd_name}");
            let access_mode = opt_mode.clone().unwrap_or_else(|| {
                if is_deleted {
                    "open-deleted".to_string()
                } else {
                    "unknown".to_string()
                }
            });
            if seen.insert((proc_input.pid, clean_path.clone(), fd_label.clone())) {
                holders.push(FileLockHolder {
                    pid: proc_input.pid,
                    process_name: proc_input.process_name.clone(),
                    exe: proc_input.exe.clone(),
                    matched_path: clean_path,
                    fd_or_handle: fd_label,
                    access_mode,
                    is_elevated_target: false,
                });
            }
        }

        if let Some(maps) = &proc_input.maps_content {
            for line in maps.lines() {
                let Some(ParsedMapsEntry {
                    perms,
                    dev,
                    inode,
                    path: mapped_path,
                }) = parse_proc_maps_line_with_dev(line)
                else {
                    continue;
                };
                let (clean_path, _) = strip_linux_deleted_suffix(&mapped_path);
                if !candidate_matches_precomputed(&mapped_path, &clean_path, &precomputed_targets) {
                    continue;
                }
                if inode > 0 {
                    matched_inodes_for_pid
                        .entry((dev, inode))
                        .or_insert_with(|| clean_path.clone());
                }
                let access_mode = if perms.contains('w') {
                    "read-write".to_string()
                } else if perms.contains('r') {
                    "read".to_string()
                } else {
                    "mmap".to_string()
                };
                if seen.insert((proc_input.pid, clean_path.clone(), "mmap".to_string())) {
                    holders.push(FileLockHolder {
                        pid: proc_input.pid,
                        process_name: proc_input.process_name.clone(),
                        exe: proc_input.exe.clone(),
                        matched_path: clean_path,
                        fd_or_handle: "mmap".to_string(),
                        access_mode,
                        is_elevated_target: false,
                    });
                }
            }
        }

        for (&(lock_dev, lock_inode), matched_path) in &matched_inodes_for_pid {
            if let Some(entries) =
                locks_by_pid_dev_inode.get(&(proc_input.pid, lock_dev, lock_inode))
            {
                for lock_entry in entries {
                    let handle = format!("lock:{}", lock_entry.kind);
                    if seen.insert((proc_input.pid, matched_path.clone(), handle.clone())) {
                        holders.push(FileLockHolder {
                            pid: proc_input.pid,
                            process_name: proc_input.process_name.clone(),
                            exe: proc_input.exe.clone(),
                            matched_path: matched_path.clone(),
                            fd_or_handle: handle,
                            access_mode: format!("advisory-{}", lock_entry.mode),
                            is_elevated_target: false,
                        });
                    }
                }
            }
        }
    }

    holders.sort_by(|a, b| {
        a.pid
            .cmp(&b.pid)
            .then_with(|| a.matched_path.cmp(&b.matched_path))
            .then_with(|| a.fd_or_handle.cmp(&b.fd_or_handle))
    });
    holders
}

fn parse_proc_maps_line_with_dev(line: &str) -> Option<ParsedMapsEntry<'_>> {
    // Format: addr perms offset dev inode [pathname...]
    let mut parts = line.splitn(6, char::is_whitespace);
    let _addr = parts.next()?;
    let perms = parts.next()?;
    let _offset = parts.next()?;
    let dev_str = parts.next()?;
    let dev = parse_hex_major_minor(dev_str);
    let inode_str = parts.next()?;
    let inode = inode_str.parse::<u64>().ok()?;
    let rest = parts.next()?.trim();
    if rest.is_empty() || rest.starts_with('[') {
        return None;
    }
    Some(ParsedMapsEntry {
        perms,
        dev,
        inode,
        path: PathBuf::from(rest),
    })
}

/// Parses `lsof -F pcnfL -- <paths>` (or `lsof -F pcfanl -- <paths>`) machine-readable output
/// into [`FileLockHolder`] records.
pub fn parse_lsof_lock_output(output: &str) -> Vec<FileLockHolder> {
    let mut holders = Vec::new();
    let mut seen: HashSet<(u32, PathBuf, String)> = HashSet::new();

    let mut cur_pid: Option<u32> = None;
    let mut cur_comm = String::new();
    let mut cur_fd: Option<String> = None;
    let mut cur_access: Option<String> = None;
    let mut cur_lock: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            continue;
        }
        let mut chars = line.chars();
        let Some(tag) = chars.next() else {
            continue;
        };
        let value = chars.as_str();

        match tag {
            'p' => {
                cur_pid = value.trim().parse::<u32>().ok();
                cur_comm.clear();
                cur_fd = None;
                cur_access = None;
                cur_lock = None;
            }
            'c' => {
                cur_comm = value.trim().to_string();
            }
            'f' => {
                cur_fd = Some(value.trim().to_string());
                cur_access = None;
                cur_lock = None;
            }
            'a' => {
                cur_access = Some(match value.trim() {
                    "r" => "read".to_string(),
                    "w" => "write".to_string(),
                    "u" => "read-write".to_string(),
                    other => other.to_string(),
                });
            }
            'l' => {
                let trimmed = value.trim();
                if !trimmed.is_empty() && trimmed != " " {
                    cur_lock = Some(match trimmed {
                        "r" | "R" => "advisory-read".to_string(),
                        "w" | "W" => "advisory-write".to_string(),
                        "u" | "U" => "advisory-read-write".to_string(),
                        _ => "advisory-lock".to_string(),
                    });
                }
            }
            'n' => {
                let Some(pid) = cur_pid else {
                    continue;
                };
                let trimmed_path = value.trim();
                if trimmed_path.is_empty() {
                    continue;
                }
                let matched_path = PathBuf::from(trimmed_path);
                let fd_or_handle = match cur_fd.as_deref() {
                    Some(fd) if !fd.is_empty() => format!("fd:{fd}"),
                    _ => "lsof".to_string(),
                };
                let access_mode = cur_lock
                    .clone()
                    .or_else(|| cur_access.clone())
                    .unwrap_or_else(|| "open".to_string());
                let process_name = if cur_comm.is_empty() {
                    format!("pid-{pid}")
                } else {
                    cur_comm.clone()
                };

                if seen.insert((pid, matched_path.clone(), fd_or_handle.clone())) {
                    holders.push(FileLockHolder {
                        pid,
                        process_name,
                        exe: None,
                        matched_path,
                        fd_or_handle,
                        access_mode,
                        is_elevated_target: false,
                    });
                }
            }
            _ => {}
        }
    }

    holders.sort_by(|a, b| {
        a.pid
            .cmp(&b.pid)
            .then_with(|| a.matched_path.cmp(&b.matched_path))
            .then_with(|| a.fd_or_handle.cmp(&b.fd_or_handle))
    });
    holders
}

/// Inspects open handles and locks on `target_paths` without requiring root/helper privileges.
///
/// - **Linux:** scans `/proc/<pid>/fd/*` (+ `fdinfo/*`), `/proc/<pid>/maps`, and `/proc/locks`,
///   emitting `partial_permission_warning` when elevated/other-user `/proc/<pid>/fd` entries cannot
///   be read.
/// - **macOS:** executes bounded `lsof -F pcnfL -- <paths>` (with access/lock flags) via
///   [`crate::cmd::run_command_bounded_os`].
/// - **Windows:** dynamically loads `rstrtmgr.dll` (Restart Manager) for file targets and falls
///   back to bounded directory file sampling + process `cwd`/`exe` matching for directories.
pub fn inspect_file_locks_userspace(
    target_paths: &[PathBuf],
    inspector: &dyn ProcessInspector,
) -> Result<FileLockReport, PlatformError> {
    if target_paths.is_empty() {
        return Ok(FileLockReport {
            target_paths: Vec::new(),
            holders: Vec::new(),
            used_helper: false,
            partial_permission_warning: None,
            notes: Vec::new(),
        });
    }

    let expanded_targets = expand_canonical_targets(target_paths);

    #[cfg(target_os = "linux")]
    {
        inspect_linux_userspace(target_paths, &expanded_targets, inspector)
    }

    #[cfg(target_os = "macos")]
    {
        inspect_macos_userspace(target_paths, &expanded_targets, inspector)
    }

    #[cfg(target_os = "windows")]
    {
        inspect_windows_userspace(target_paths, &expanded_targets, inspector)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (expanded_targets, inspector);
        Ok(FileLockReport {
            target_paths: target_paths.to_vec(),
            holders: Vec::new(),
            used_helper: false,
            partial_permission_warning: None,
            notes: vec!["file lock inspection is not supported on this OS".to_string()],
        })
    }
}

fn expand_canonical_targets(target_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(target_paths.len() * 2);
    for p in target_paths {
        if !out.contains(p) {
            out.push(p.clone());
        }
        if let Ok(canon) = std::fs::canonicalize(p)
            && !out.contains(&canon)
        {
            out.push(canon);
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn is_linux_pseudo_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return true;
    }
    let bytes = path.as_os_str().as_encoded_bytes();
    bytes.starts_with(b"[")
        || bytes.starts_with(b"socket:[")
        || bytes.starts_with(b"pipe:[")
        || bytes.starts_with(b"anon_inode:")
}

#[cfg(any(target_os = "linux", test))]
fn memoized_canonicalize(
    path: &Path,
    cache: &mut HashMap<PathBuf, Option<PathBuf>>,
) -> Option<PathBuf> {
    if let Some(cached) = cache.get(path) {
        return cached.clone();
    }
    let resolved = std::fs::canonicalize(path).ok();
    cache.insert(path.to_path_buf(), resolved.clone());
    resolved
}

#[cfg(target_os = "linux")]
fn inspect_linux_userspace(
    requested_targets: &[PathBuf],
    expanded_targets: &[PathBuf],
    inspector: &dyn ProcessInspector,
) -> Result<FileLockReport, PlatformError> {
    use std::os::unix::fs::MetadataExt;

    let procs = inspector.list_processes_light()?;
    let proc_by_pid: HashMap<u32, ProcessInfo> = procs.into_iter().map(|p| (p.pid, p)).collect();
    let self_uid = nix::unistd::geteuid().as_raw();

    let mut target_inodes: HashSet<(u32, u32, u64)> = HashSet::new();
    let mut has_dir_target = false;
    let mut all_targets_have_inodes = true;
    for target in expanded_targets {
        if let Ok(meta) = std::fs::metadata(target) {
            if meta.is_dir() {
                has_dir_target = true;
            }
            let dev = meta.dev();
            target_inodes.insert((libc::major(dev) as u32, libc::minor(dev) as u32, meta.ino()));
        } else {
            all_targets_have_inodes = false;
        }
    }
    let may_need_canonical_match = has_dir_target || !all_targets_have_inodes;
    let mut canon_cache: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();

    let proc_locks_raw = std::fs::read_to_string("/proc/locks").unwrap_or_default();
    let lock_entries = parse_proc_locks_full(&proc_locks_raw);
    let mut locks_by_pid_dev_inode: LockMap<'_> = HashMap::new();
    for entry in &lock_entries {
        locks_by_pid_dev_inode
            .entry((entry.pid, entry.dev, entry.inode))
            .or_default()
            .push(entry);
    }

    let mut skipped_permission = 0usize;
    let mut holders = Vec::new();
    let mut seen: HashSet<(u32, PathBuf, String)> = HashSet::new();
    let mut maps_line_buf = String::with_capacity(256);

    let entries = match std::fs::read_dir("/proc") {
        Ok(e) => e,
        Err(err) => {
            return Err(PlatformError::Io(err));
        }
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let pid_str = fname.to_string_lossy();
        if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        let proc_dir = entry.path();
        let proc_uid = std::fs::metadata(&proc_dir).map(|m| m.uid()).ok();
        let is_elevated_target = proc_uid.is_some_and(|uid| uid != self_uid);

        let info = proc_by_pid.get(&pid);
        let mut lazy_process_name: Option<String> = info.map(|p| p.name.clone());
        let get_process_name = |cache: &mut Option<String>| -> String {
            cache
                .get_or_insert_with(|| {
                    std::fs::read_to_string(proc_dir.join("comm"))
                        .ok()
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|| format!("pid-{pid}"))
                })
                .clone()
        };
        let exe = info.and_then(|p| p.exe.clone());

        let mut matched_inodes_for_pid: HashMap<(Option<DevPair>, u64), PathBuf> = HashMap::new();

        let fd_dir = proc_dir.join("fd");
        match std::fs::read_dir(&fd_dir) {
            Ok(fds) => {
                for fd_entry in fds.flatten() {
                    let fd_path = fd_entry.path();
                    let Ok(link_target) = std::fs::read_link(&fd_path) else {
                        continue;
                    };
                    // Skip virtual descriptors like `socket:[...]` / `pipe:[...]` / `anon_inode:...` before touching CWD/FS (PLAT-17).
                    if is_linux_pseudo_path(&link_target) {
                        continue;
                    }
                    let (clean_link, is_deleted) = strip_linux_deleted_suffix(&link_target);
                    let matches_raw = path_matches_target(&clean_link, expanded_targets);

                    let mut fd_meta: Option<std::fs::Metadata> = None;
                    let mut fd_dev_ino: Option<(Option<DevPair>, u64)> = None;
                    let mut matches_inode = false;
                    let mut canon_link: Option<PathBuf> = None;
                    let mut canon_checked = false;

                    if !matches_raw {
                        let is_memfd = clean_link
                            .as_os_str()
                            .as_encoded_bytes()
                            .starts_with(b"/memfd:");
                        if !target_inodes.is_empty() && !is_memfd {
                            // Stat `/proc/<pid>/fd/<n>` directly so open unlinked ("(deleted)") files
                            // resolve to their real live `(dev, inode)` (PLAT-17).
                            fd_meta = std::fs::metadata(&fd_path).ok();
                            fd_dev_ino = fd_meta.as_ref().map(|m| {
                                let d = m.dev();
                                (
                                    Some((libc::major(d) as u32, libc::minor(d) as u32)),
                                    m.ino(),
                                )
                            });
                            matches_inode = fd_dev_ino.is_some_and(|(dev_opt, ino)| {
                                dev_opt.is_some_and(|(maj, min)| {
                                    target_inodes.contains(&(maj, min, ino))
                                })
                            });
                        }
                        if !matches_inode {
                            if is_deleted || !may_need_canonical_match {
                                continue;
                            }
                            canon_checked = true;
                            canon_link = memoized_canonicalize(&clean_link, &mut canon_cache);
                            if !canon_link
                                .as_deref()
                                .is_some_and(|c| path_matches_target(c, expanded_targets))
                            {
                                continue;
                            }
                        }
                    }

                    if fd_meta.is_none() {
                        fd_meta = std::fs::metadata(&fd_path).ok();
                        fd_dev_ino = fd_meta.as_ref().map(|m| {
                            let d = m.dev();
                            (
                                Some((libc::major(d) as u32, libc::minor(d) as u32)),
                                m.ino(),
                            )
                        });
                    }
                    if !is_deleted && !canon_checked {
                        canon_link = memoized_canonicalize(&clean_link, &mut canon_cache);
                    }

                    let matched_path = canon_link.unwrap_or(clean_link);
                    if let Some((dev_opt, ino)) = fd_dev_ino
                        && ino > 0
                    {
                        matched_inodes_for_pid
                            .entry((dev_opt, ino))
                            .or_insert_with(|| matched_path.clone());
                    }
                    let fd_name = fd_entry.file_name().to_string_lossy().into_owned();
                    let fd_label = format!("fd:{fd_name}");

                    let advisory_mode = fd_dev_ino
                        .and_then(|(dev_opt, ino)| locks_by_pid_dev_inode.get(&(pid, dev_opt, ino)))
                        .and_then(|list| list.first())
                        .map(|lock| format!("advisory-{}", lock.mode));

                    let access_mode = advisory_mode.unwrap_or_else(|| {
                        let mode = read_linux_fdinfo_mode(&proc_dir, &fd_name);
                        if mode == "unknown" && is_deleted {
                            "open-deleted".to_string()
                        } else {
                            mode
                        }
                    });

                    if seen.insert((pid, matched_path.clone(), fd_label.clone())) {
                        holders.push(FileLockHolder {
                            pid,
                            process_name: get_process_name(&mut lazy_process_name),
                            exe: exe.clone(),
                            matched_path,
                            fd_or_handle: fd_label,
                            access_mode,
                            is_elevated_target,
                        });
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                skipped_permission += 1;
            }
            Err(_) => {}
        }

        if let Ok(maps_file) = std::fs::File::open(proc_dir.join("maps")) {
            use std::io::BufRead as _;
            let mut maps_reader = std::io::BufReader::new(maps_file);
            loop {
                maps_line_buf.clear();
                match maps_reader.read_line(&mut maps_line_buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let line = maps_line_buf.trim_end_matches(['\r', '\n']);
                let Some(ParsedMapsEntry {
                    perms,
                    dev: dev_opt,
                    inode,
                    path: mapped_path,
                }) = parse_proc_maps_line_with_dev(line)
                else {
                    continue;
                };
                if is_linux_pseudo_path(&mapped_path) {
                    continue;
                }
                let (clean_path, is_deleted) = strip_linux_deleted_suffix(&mapped_path);
                let matches_inode = inode > 0
                    && dev_opt.is_some_and(|(maj, min)| target_inodes.contains(&(maj, min, inode)));
                let matches_raw = path_matches_target(&clean_path, expanded_targets);
                let mut canon_path: Option<PathBuf> = None;
                let mut canon_checked = false;

                if !matches_inode && !matches_raw {
                    if is_deleted || !may_need_canonical_match {
                        continue;
                    }
                    canon_checked = true;
                    canon_path = memoized_canonicalize(&clean_path, &mut canon_cache);
                    if !canon_path
                        .as_deref()
                        .is_some_and(|c| path_matches_target(c, expanded_targets))
                    {
                        continue;
                    }
                }
                if !is_deleted && !canon_checked {
                    canon_path = memoized_canonicalize(&clean_path, &mut canon_cache);
                }

                let matched_path = canon_path.unwrap_or(clean_path);
                if inode > 0 {
                    matched_inodes_for_pid
                        .entry((dev_opt, inode))
                        .or_insert_with(|| matched_path.clone());
                }
                let access_mode = if perms.contains('w') {
                    "read-write".to_string()
                } else if perms.contains('r') {
                    "read".to_string()
                } else {
                    "mmap".to_string()
                };
                if seen.insert((pid, matched_path.clone(), "mmap".to_string())) {
                    holders.push(FileLockHolder {
                        pid,
                        process_name: get_process_name(&mut lazy_process_name),
                        exe: exe.clone(),
                        matched_path,
                        fd_or_handle: "mmap".to_string(),
                        access_mode,
                        is_elevated_target,
                    });
                }
            }
        }

        for (&(lock_dev, lock_inode), matched_path) in &matched_inodes_for_pid {
            if let Some(entries) = locks_by_pid_dev_inode.get(&(pid, lock_dev, lock_inode)) {
                for lock_entry in entries {
                    let handle = format!("lock:{}", lock_entry.kind);
                    if seen.insert((pid, matched_path.clone(), handle.clone())) {
                        holders.push(FileLockHolder {
                            pid,
                            process_name: get_process_name(&mut lazy_process_name),
                            exe: exe.clone(),
                            matched_path: matched_path.clone(),
                            fd_or_handle: handle,
                            access_mode: format!("advisory-{}", lock_entry.mode),
                            is_elevated_target,
                        });
                    }
                }
            }
        }
    }

    holders.sort_by(|a, b| {
        a.pid
            .cmp(&b.pid)
            .then_with(|| a.matched_path.cmp(&b.matched_path))
            .then_with(|| a.fd_or_handle.cmp(&b.fd_or_handle))
    });

    let partial_permission_warning = (skipped_permission > 0).then(|| {
        format!(
            "Skipped {skipped_permission} elevated or other-user process(es) due to /proc permission restrictions; enable broomie-helper for system-wide lock inspection."
        )
    });

    Ok(FileLockReport {
        target_paths: requested_targets.to_vec(),
        holders,
        used_helper: false,
        partial_permission_warning,
        notes: Vec::new(),
    })
}

#[cfg(target_os = "linux")]
fn read_linux_fdinfo_mode(proc_dir: &Path, fd_name: &str) -> String {
    let fdinfo_path = proc_dir.join("fdinfo").join(fd_name);
    let Ok(text) = std::fs::read_to_string(fdinfo_path) else {
        return "unknown".to_string();
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("flags:") {
            let trimmed = rest.trim().trim_start_matches('0');
            let val =
                u32::from_str_radix(if trimmed.is_empty() { "0" } else { trimmed }, 8).unwrap_or(0);
            return match val & 0b11 {
                0 => "read".to_string(),
                1 => "write".to_string(),
                2 => "read-write".to_string(),
                _ => "unknown".to_string(),
            };
        }
    }
    "unknown".to_string()
}

#[cfg(any(target_os = "macos", test))]
fn build_macos_lsof_args(targets: &[PathBuf]) -> Vec<std::ffi::OsString> {
    use std::ffi::OsString;

    let mut args = vec![
        OsString::from("-F"),
        OsString::from("pcfaln"),
        OsString::from("-n"),
        OsString::from("-P"),
    ];
    let mut file_targets: Vec<&PathBuf> = Vec::new();
    let mut seen_dirs: HashSet<&Path> = HashSet::new();
    let mut seen_files: HashSet<&Path> = HashSet::new();

    for target in targets {
        if target.is_dir() {
            if seen_dirs.insert(target.as_path()) {
                args.push(OsString::from("+D"));
                let raw = target.to_string_lossy();
                if raw.starts_with('-') || raw.starts_with('+') {
                    args.push(Path::new(".").join(target).into_os_string());
                } else {
                    args.push(target.as_os_str().to_os_string());
                }
            }
        } else if seen_files.insert(target.as_path()) {
            file_targets.push(target);
        }
    }

    if !file_targets.is_empty() {
        args.push(OsString::from("--"));
        for file in file_targets {
            let raw = file.to_string_lossy();
            if raw.starts_with('-') || raw.starts_with('+') {
                args.push(Path::new(".").join(file).into_os_string());
            } else {
                args.push(file.as_os_str().to_os_string());
            }
        }
    }
    args
}

#[cfg(any(target_os = "macos", test))]
type LsofLockInspectResult = (Vec<FileLockHolder>, Vec<String>, Option<String>);

#[cfg(any(target_os = "macos", test))]
fn interpret_macos_lsof_result(
    res: Result<crate::cmd::BoundedCommandOutput, crate::cmd::BoundedCommandError>,
) -> Result<LsofLockInspectResult, PlatformError> {
    match res {
        Ok(out) => {
            let stdout_str = String::from_utf8_lossy(&out.stdout);
            let stderr_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let holders = parse_lsof_lock_output(&stdout_str);
            let mut notes = Vec::new();
            let mut partial_warning = None;

            if out.status.success() {
                if !stderr_msg.is_empty() {
                    notes.push(format!("lsof reported warnings: {stderr_msg}"));
                }
                return Ok((holders, notes, partial_warning));
            }

            // `lsof` exits 1 with empty stderr when no matching open files exist.
            if out.status.code() == Some(1) && stderr_msg.is_empty() && holders.is_empty() {
                return Ok((holders, notes, partial_warning));
            }

            if holders.is_empty() {
                let detail = if stderr_msg.is_empty() {
                    format!("lsof lock inspection exited with status {}", out.status)
                } else {
                    format!(
                        "lsof lock inspection exited with status {}: {stderr_msg}",
                        out.status
                    )
                };
                return Err(PlatformError::System(detail));
            }

            let warn = if stderr_msg.is_empty() {
                format!("lsof exited {} with partial results", out.status)
            } else {
                format!("lsof exited {}: {stderr_msg}", out.status)
            };
            notes.push(warn.clone());
            partial_warning = Some(warn);
            Ok((holders, notes, partial_warning))
        }
        Err(crate::cmd::BoundedCommandError::TimedOut) => Err(PlatformError::System(
            "lsof lock inspection timed out after 3s".to_string(),
        )),
        Err(crate::cmd::BoundedCommandError::Cancelled) => Err(PlatformError::System(
            "lsof lock inspection cancelled".to_string(),
        )),
        Err(crate::cmd::BoundedCommandError::Spawn(err))
        | Err(crate::cmd::BoundedCommandError::Wait(err)) => Err(PlatformError::Io(err)),
    }
}

#[cfg(target_os = "macos")]
fn inspect_macos_userspace(
    requested_targets: &[PathBuf],
    expanded_targets: &[PathBuf],
    inspector: &dyn ProcessInspector,
) -> Result<FileLockReport, PlatformError> {
    use std::ffi::OsStr;
    use std::time::Duration;

    if expanded_targets.is_empty() {
        return Ok(FileLockReport {
            target_paths: requested_targets.to_vec(),
            holders: Vec::new(),
            used_helper: false,
            partial_permission_warning: None,
            notes: Vec::new(),
        });
    }

    let procs = inspector.list_processes_light()?;
    let proc_by_pid: HashMap<u32, ProcessInfo> = procs.into_iter().map(|p| (p.pid, p)).collect();

    let owned_args = build_macos_lsof_args(expanded_targets);
    let args: Vec<&OsStr> = owned_args
        .iter()
        .map(std::ffi::OsString::as_os_str)
        .collect();

    let res =
        crate::cmd::run_command_bounded_os("lsof", &args, &[], Duration::from_secs(3), 512 * 1024);
    let (mut holders, notes, lsof_warning) = interpret_macos_lsof_result(res)?;

    for h in &mut holders {
        if let Some(proc_info) = proc_by_pid.get(&h.pid) {
            h.process_name = proc_info.name.clone();
            h.exe = proc_info.exe.clone();
        }
    }

    let partial_permission_warning = Some(match lsof_warning {
        Some(w) => format!(
            "{w}; user-space lsof inspection only reports processes owned by the current user — enable broomie-helper for system-wide locks."
        ),
        None => "User-space lsof inspection only reports processes owned by the current user; enable broomie-helper for system-wide locks.".to_string(),
    });

    Ok(FileLockReport {
        target_paths: requested_targets.to_vec(),
        holders,
        used_helper: false,
        partial_permission_warning,
        notes,
    })
}

#[cfg(target_os = "windows")]
fn inspect_windows_userspace(
    requested_targets: &[PathBuf],
    expanded_targets: &[PathBuf],
    inspector: &dyn ProcessInspector,
) -> Result<FileLockReport, PlatformError> {
    let procs = inspector.list_processes_light()?;
    let proc_by_pid: HashMap<u32, ProcessInfo> = procs.iter().map(|p| (p.pid, p.clone())).collect();

    let mut file_targets = Vec::new();
    let mut dir_targets = Vec::new();
    let mut notes = Vec::new();

    let mut holders = Vec::new();
    let mut seen: HashSet<(u32, PathBuf, String)> = HashSet::new();

    for target in expanded_targets {
        if target.is_dir() {
            dir_targets.push(target.clone());
            let mut dir_files = Vec::new();
            collect_bounded_dir_files(target, &mut dir_files, MAX_WINDOWS_DIR_PROBE_FILES);
            if !dir_files.is_empty() {
                match query_windows_restart_manager(&dir_files, target, &proc_by_pid) {
                    Ok(rm_holders) => {
                        for h in rm_holders {
                            if seen.insert((h.pid, h.matched_path.clone(), h.fd_or_handle.clone()))
                            {
                                holders.push(h);
                            }
                        }
                    }
                    Err(note) => notes.push(note),
                }
            }
        } else {
            file_targets.push(target.clone());
        }
    }

    for file_target in &file_targets {
        match query_windows_restart_manager(
            std::slice::from_ref(file_target),
            file_target,
            &proc_by_pid,
        ) {
            Ok(rm_holders) => {
                for h in rm_holders {
                    if seen.insert((h.pid, h.matched_path.clone(), h.fd_or_handle.clone())) {
                        holders.push(h);
                    }
                }
            }
            Err(note) => notes.push(note),
        }
    }

    // For directory/volume targets, also catch processes whose working directory or executable
    // resides directly inside the target folder.
    if !dir_targets.is_empty() {
        for p in &procs {
            if let Some(cwd) = &p.cwd
                && path_matches_target(cwd, &dir_targets)
                && seen.insert((p.pid, cwd.clone(), "cwd".to_string()))
            {
                holders.push(FileLockHolder {
                    pid: p.pid,
                    process_name: p.name.clone(),
                    exe: p.exe.clone(),
                    matched_path: cwd.clone(),
                    fd_or_handle: "cwd".to_string(),
                    access_mode: "directory-in-use".to_string(),
                    is_elevated_target: false,
                });
            }
            if let Some(exe) = &p.exe
                && path_matches_target(exe, &dir_targets)
                && seen.insert((p.pid, exe.clone(), "exe".to_string()))
            {
                holders.push(FileLockHolder {
                    pid: p.pid,
                    process_name: p.name.clone(),
                    exe: p.exe.clone(),
                    matched_path: exe.clone(),
                    fd_or_handle: "exe".to_string(),
                    access_mode: "executable".to_string(),
                    is_elevated_target: false,
                });
            }
        }
        notes.push(
            "Windows directory targets use Restart Manager on bounded directory files plus process cwd/exe matching."
                .to_string(),
        );
    }

    holders.sort_by(|a, b| {
        a.pid
            .cmp(&b.pid)
            .then_with(|| a.matched_path.cmp(&b.matched_path))
            .then_with(|| a.fd_or_handle.cmp(&b.fd_or_handle))
    });

    Ok(FileLockReport {
        target_paths: requested_targets.to_vec(),
        holders,
        used_helper: false,
        partial_permission_warning: None,
        notes,
    })
}

#[cfg(target_os = "windows")]
fn collect_bounded_dir_files(dir: &Path, out: &mut Vec<PathBuf>, max_files: usize) {
    if out.len() >= max_files {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        if out.len() >= max_files {
            return;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_file() {
            if !out.contains(&path) {
                out.push(path);
            }
        } else if ft.is_dir() && !ft.is_symlink() {
            subdirs.push(path);
        }
    }
    for sub in subdirs {
        if out.len() >= max_files {
            break;
        }
        let Ok(sub_entries) = std::fs::read_dir(sub) else {
            continue;
        };
        for entry in sub_entries.flatten() {
            if out.len() >= max_files {
                break;
            }
            let path = entry.path();
            if entry.file_type().is_ok_and(|ft| ft.is_file()) && !out.contains(&path) {
                out.push(path);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn query_windows_restart_manager(
    file_targets: &[PathBuf],
    reported_target: &Path,
    proc_by_pid: &HashMap<u32, ProcessInfo>,
) -> Result<Vec<FileLockHolder>, String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, FILETIME, FreeLibrary};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };

    const ERROR_SUCCESS: u32 = 0;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmUniqueProcess {
        dw_process_id: u32,
        process_start_time: FILETIME,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmProcessInfo {
        process: RmUniqueProcess,
        str_app_name: [u16; 256],
        str_service_short_name: [u16; 64],
        application_type: u32,
        app_status: u32,
        ts_session_id: u32,
        b_restartable: i32,
    }

    type FnRmStartSession = unsafe extern "system" fn(*mut u32, u32, *mut u16) -> u32;
    type FnRmRegisterResources = unsafe extern "system" fn(
        u32,
        u32,
        *const *const u16,
        u32,
        *const c_void,
        u32,
        *const *const u16,
    ) -> u32;
    type FnRmGetList =
        unsafe extern "system" fn(u32, *mut u32, *mut u32, *mut RmProcessInfo, *mut u32) -> u32;
    type FnRmEndSession = unsafe extern "system" fn(u32) -> u32;

    let dll_name: Vec<u16> = "rstrtmgr.dll\0".encode_utf16().collect();
    // SAFETY: `dll_name` is a NUL-terminated UTF-16 DLL name; System32-only prevents DLL planting (PLAT-10).
    let rstrtmgr = unsafe {
        LoadLibraryExW(
            dll_name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if rstrtmgr.is_null() {
        return Err("rstrtmgr.dll unavailable on this Windows host".to_string());
    }

    // SAFETY: `rstrtmgr` is a valid module handle and symbol names are NUL-terminated ASCII.
    let p_start = unsafe { GetProcAddress(rstrtmgr, c"RmStartSession".as_ptr().cast()) };
    // SAFETY: Same valid module handle and static NUL-terminated symbol name.
    let p_register = unsafe { GetProcAddress(rstrtmgr, c"RmRegisterResources".as_ptr().cast()) };
    // SAFETY: Same valid module handle and static NUL-terminated symbol name.
    let p_get_list = unsafe { GetProcAddress(rstrtmgr, c"RmGetList".as_ptr().cast()) };
    // SAFETY: Same valid module handle and static NUL-terminated symbol name.
    let p_end = unsafe { GetProcAddress(rstrtmgr, c"RmEndSession".as_ptr().cast()) };

    let (Some(start_raw), Some(register_raw), Some(get_list_raw), Some(end_raw)) =
        (p_start, p_register, p_get_list, p_end)
    else {
        // SAFETY: `rstrtmgr` was opened with `LoadLibraryW` and must be freed on exit.
        unsafe { FreeLibrary(rstrtmgr) };
        return Err("Restart Manager entrypoints missing in rstrtmgr.dll".to_string());
    };

    // SAFETY: Function pointer signatures match Windows SDK `RestartManager.h`.
    let rm_start: FnRmStartSession = unsafe { std::mem::transmute(start_raw) };
    // SAFETY: Function pointer signature matches `RmRegisterResources`.
    let rm_register: FnRmRegisterResources = unsafe { std::mem::transmute(register_raw) };
    // SAFETY: Function pointer signature matches `RmGetList`.
    let rm_get_list: FnRmGetList = unsafe { std::mem::transmute(get_list_raw) };
    // SAFETY: Function pointer signature matches `RmEndSession`.
    let rm_end: FnRmEndSession = unsafe { std::mem::transmute(end_raw) };

    let mut session_handle: u32 = 0;
    let mut session_key = [0u16; 33];
    // SAFETY: `session_handle` and `session_key` (33 UTF-16 code units = CCH_RM_SESSION_KEY + 1) are valid writable buffers.
    let start_rc = unsafe { rm_start(&mut session_handle, 0, session_key.as_mut_ptr()) };
    if start_rc != ERROR_SUCCESS {
        // SAFETY: `rstrtmgr` must be freed when session startup fails.
        unsafe { FreeLibrary(rstrtmgr) };
        return Err(format!("RmStartSession failed with Win32 code {start_rc}"));
    }

    let wide_paths: Vec<Vec<u16>> = file_targets
        .iter()
        .take(MAX_WINDOWS_DIR_PROBE_FILES)
        .map(|p| {
            let mut w: Vec<u16> = p.as_os_str().encode_wide().collect();
            w.push(0);
            w
        })
        .collect();
    let ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();

    // SAFETY: `session_handle` is active and `ptrs` points to `ptrs.len()` NUL-terminated UTF-16 strings that outlive this call.
    let reg_rc = unsafe {
        rm_register(
            session_handle,
            ptrs.len() as u32,
            ptrs.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };
    if reg_rc != ERROR_SUCCESS {
        // SAFETY: `session_handle` was created by `RmStartSession` and `rstrtmgr` by `LoadLibraryW`.
        unsafe {
            rm_end(session_handle);
            FreeLibrary(rstrtmgr);
        }
        return Err(format!(
            "RmRegisterResources failed with Win32 code {reg_rc}"
        ));
    }

    let mut needed: u32 = 0;
    let mut count: u32 = 0;
    let mut reboot_reasons: u32 = 0;
    // SAFETY: First `RmGetList` call with null buffer and `count = 0` queries `needed`.
    let mut list_rc = unsafe {
        rm_get_list(
            session_handle,
            &mut needed,
            &mut count,
            std::ptr::null_mut(),
            &mut reboot_reasons,
        )
    };

    let mut infos: Vec<RmProcessInfo> = Vec::new();
    for _ in 0..3 {
        if list_rc != ERROR_MORE_DATA || needed == 0 {
            break;
        }
        let alloc = needed as usize;
        // SAFETY: `RmProcessInfo` is a plain C-repr struct of integer/array fields where all-zero is valid.
        infos.resize(alloc, unsafe { std::mem::zeroed() });
        count = needed;
        // SAFETY: `infos` has capacity for `count` `RmProcessInfo` structs and `needed`/`reboot_reasons` are valid out pointers.
        list_rc = unsafe {
            rm_get_list(
                session_handle,
                &mut needed,
                &mut count,
                infos.as_mut_ptr(),
                &mut reboot_reasons,
            )
        };
    }

    // SAFETY: `session_handle` and `rstrtmgr` must always be released.
    unsafe {
        rm_end(session_handle);
        FreeLibrary(rstrtmgr);
    }

    if list_rc != ERROR_SUCCESS {
        return Err(format!("RmGetList failed with Win32 code {list_rc}"));
    }

    let matched_target = reported_target.to_path_buf();
    let mut out = Vec::new();
    for info in infos.into_iter().take(count as usize) {
        let pid = info.process.dw_process_id;
        if pid == 0 {
            continue;
        }
        let app_len = info
            .str_app_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(info.str_app_name.len());
        let rm_name = String::from_utf16_lossy(&info.str_app_name[..app_len])
            .trim()
            .to_string();
        let proc_info = proc_by_pid.get(&pid);
        let process_name = proc_info
            .map(|p| p.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| {
                if rm_name.is_empty() {
                    format!("pid-{pid}")
                } else {
                    rm_name
                }
            });
        out.push(FileLockHolder {
            pid,
            process_name,
            exe: proc_info.and_then(|p| p.exe.clone()),
            matched_path: matched_target.clone(),
            fd_or_handle: "rm".to_string(),
            access_mode: "in-use".to_string(),
            is_elevated_target: false,
        });
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::process::mock::MockProcessBackend;
    #[cfg(target_os = "linux")]
    use crate::process::{ProcessInfo, ProcessStatus};

    #[cfg(target_os = "linux")]
    fn make_proc(pid: u32, name: &str, exe: Option<&str>) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: Some(1),
            pgid: Some(pid),
            name: name.to_string(),
            cmd: vec![name.to_string()],
            exe: exe.map(PathBuf::from),
            cwd: None,
            status: ProcessStatus::Sleeping,
            cpu_percent: 0.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 100,
            run_time_secs: 10,
            listening_ports: Vec::new(),
        }
    }

    #[test]
    fn parse_proc_locks_and_fds_matches_exact_prefix_deleted_maps_and_advisory_locks() {
        let proc_locks = "\
1: POSIX  ADVISORY  WRITE 1234 08:01:567890 0 EOF
2: -> FLOCK ADVISORY READ 5678 08:01:111222 0 EOF
";
        let entries = vec![
            ProcFdInput {
                pid: 1234,
                process_name: "sqlite3".to_string(),
                exe: Some(PathBuf::from("/usr/bin/sqlite3")),
                fds: vec![
                    (
                        "4".to_string(),
                        PathBuf::from("/var/tmp/app/data.db"),
                        Some("read-write".to_string()),
                    ),
                    (
                        "5".to_string(),
                        PathBuf::from("/var/tmp/unrelated/other.log"),
                        Some("write".to_string()),
                    ),
                ],
                maps_content: Some(
                    "7f001000-7f002000 rw-p 00000000 08:01 567890 /var/tmp/app/data.db\n"
                        .to_string(),
                ),
            },
            ProcFdInput {
                pid: 5678,
                process_name: "worker".to_string(),
                exe: None,
                fds: vec![(
                    "7".to_string(),
                    PathBuf::from("/var/tmp/app/sub/cache.bin (deleted)"),
                    None,
                )],
                maps_content: None,
            },
            ProcFdInput {
                pid: 9000,
                process_name: "decoy".to_string(),
                exe: None,
                fds: vec![(
                    "3".to_string(),
                    PathBuf::from("/var/tmp/app-other/file.txt"),
                    Some("read".to_string()),
                )],
                maps_content: None,
            },
        ];

        let holders =
            parse_proc_locks_and_fds(proc_locks, &entries, &[PathBuf::from("/var/tmp/app")]);

        assert!(holders.iter().any(|h| h.pid == 1234
            && h.fd_or_handle == "fd:4"
            && h.access_mode == "read-write"
            && h.matched_path == Path::new("/var/tmp/app/data.db")));
        assert!(
            holders.iter().any(|h| h.pid == 1234
                && h.fd_or_handle == "mmap"
                && h.access_mode == "read-write")
        );
        assert!(holders.iter().any(|h| h.pid == 1234
            && h.fd_or_handle == "lock:posix"
            && h.access_mode == "advisory-write"));
        assert!(holders.iter().any(|h| h.pid == 5678
            && h.fd_or_handle == "fd:7"
            && h.access_mode == "open-deleted"
            && h.matched_path == Path::new("/var/tmp/app/sub/cache.bin")));
        assert!(
            !holders.iter().any(|h| h.pid == 9000),
            "prefix matching must be component-aware (/var/tmp/app must not match /var/tmp/app-other)"
        );

        // Cross-device inode collision must NOT attach locks from `08:02:567890` to `08:01:567890` (PLAT-17).
        let collision_locks = "1: POSIX  ADVISORY  WRITE 1234 08:02:567890 0 EOF\n";
        let collision_holders =
            parse_proc_locks_and_fds(collision_locks, &entries, &[PathBuf::from("/var/tmp/app")]);
        assert!(
            !collision_holders
                .iter()
                .any(|h| h.pid == 1234 && h.fd_or_handle.starts_with("lock:")),
            "cross-filesystem major:minor mismatch must not attribute advisory lock"
        );
    }

    #[test]
    fn macos_lsof_args_place_plus_d_before_dirs_and_double_dash_before_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("locked_dir");
        let file = tmp.path().join("locked_file.db");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(&file, b"x").expect("write");

        let only_dir = build_macos_lsof_args(std::slice::from_ref(&dir));
        let only_dir_str: Vec<String> = only_dir
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            only_dir_str,
            vec![
                "-F",
                "pcfaln",
                "-n",
                "-P",
                "+D",
                dir.to_string_lossy().as_ref()
            ]
        );

        let mixed = build_macos_lsof_args(&[dir.clone(), file.clone()]);
        let mixed_str: Vec<String> = mixed
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            mixed_str,
            vec![
                "-F",
                "pcfaln",
                "-n",
                "-P",
                "+D",
                dir.to_string_lossy().as_ref(),
                "--",
                file.to_string_lossy().as_ref(),
            ]
        );
    }

    #[test]
    fn parse_lsof_lock_output_parses_fds_access_and_locks() {
        let lsof = "\
p410
cnode
f3
au
lW
n/Users/alice/workspace/dev.sqlite
f4
ar
n/Users/alice/workspace/readme.md
p520
cCode Helper
f12
n/Users/alice/workspace/bundle.js
";
        let holders = parse_lsof_lock_output(lsof);
        assert_eq!(holders.len(), 3);
        assert_eq!(holders[0].pid, 410);
        assert_eq!(holders[0].process_name, "node");
        assert_eq!(holders[0].fd_or_handle, "fd:3");
        assert_eq!(holders[0].access_mode, "advisory-write");
        assert_eq!(holders[1].fd_or_handle, "fd:4");
        assert_eq!(holders[1].access_mode, "read");
        assert_eq!(holders[2].pid, 520);
        assert_eq!(holders[2].process_name, "Code Helper");
        assert_eq!(holders[2].access_mode, "open");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn userspace_linux_detects_own_open_file_descriptor() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let locked_file = tmp.path().join("held.txt");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&locked_file)
            .expect("open held file");

        let self_pid = std::process::id();
        let mock = MockProcessBackend::new(vec![make_proc(self_pid, "test-runner", None)], 999_999);
        let report = inspect_file_locks_userspace(std::slice::from_ref(&locked_file), &mock)
            .expect("report");

        drop(file);

        assert!(!report.used_helper);
        assert!(
            report
                .holders
                .iter()
                .any(|h| h.pid == self_pid && h.matched_path.ends_with("held.txt")),
            "expected self PID {self_pid} to be reported holding held.txt, got {:?}",
            report.holders
        );
    }

    #[test]
    fn macos_lsof_error_interpreter_surfaces_timeouts_and_failures() {
        let timeout_err =
            interpret_macos_lsof_result(Err(crate::cmd::BoundedCommandError::TimedOut))
                .expect_err("timed-out lsof must not silently return empty holders");
        assert!(timeout_err.to_string().contains("timed out"));

        let spawn_err = interpret_macos_lsof_result(Err(crate::cmd::BoundedCommandError::Spawn(
            std::io::Error::new(std::io::ErrorKind::NotFound, "lsof missing"),
        )))
        .expect_err("spawn error must propagate");
        assert!(spawn_err.to_string().contains("lsof missing"));

        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            let no_matches = interpret_macos_lsof_result(Ok(crate::cmd::BoundedCommandOutput {
                status: std::process::ExitStatus::from_raw(1 << 8),
                stdout: Vec::new(),
                stderr: Vec::new(),
            }))
            .expect("exit 1 with empty stderr means no matches");
            assert!(no_matches.0.is_empty());

            let fatal_exit = interpret_macos_lsof_result(Ok(crate::cmd::BoundedCommandOutput {
                status: std::process::ExitStatus::from_raw(2 << 8),
                stdout: Vec::new(),
                stderr: b"lsof: illegal option".to_vec(),
            }))
            .expect_err("non-1 failure with empty stdout must error");
            assert!(fatal_exit.to_string().contains("illegal option"));
        }
    }

    #[test]
    fn linux_pseudo_path_and_memoized_canonicalize_cache_hits() {
        assert!(is_linux_pseudo_path(Path::new("socket:[12345]")));
        assert!(is_linux_pseudo_path(Path::new("pipe:[67890]")));
        assert!(is_linux_pseudo_path(Path::new("anon_inode:[eventfd]")));
        assert!(is_linux_pseudo_path(Path::new("[vdso]")));
        assert!(is_linux_pseudo_path(Path::new("[heap]")));
        assert!(is_linux_pseudo_path(Path::new("relative/path.txt")));

        let tmp = tempfile::tempdir().expect("tempdir");
        let real_file = tmp.path().join("real.txt");
        std::fs::write(&real_file, b"ok").expect("write real file");
        let missing_file = tmp.path().join("does-not-exist.txt");

        #[cfg(unix)]
        {
            assert!(!is_linux_pseudo_path(&real_file));
        }

        let mut cache: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
        let first = memoized_canonicalize(&real_file, &mut cache);
        assert!(first.is_some());
        assert_eq!(cache.len(), 1);

        // Remove the backing file; a cached lookup must still return the memoized result.
        std::fs::remove_file(&real_file).expect("remove file");
        assert_eq!(memoized_canonicalize(&real_file, &mut cache), first);

        // Negative lookups are memoized as `None`.
        assert_eq!(memoized_canonicalize(&missing_file, &mut cache), None);
        std::fs::write(&missing_file, b"created later").expect("create file");
        assert_eq!(memoized_canonicalize(&missing_file, &mut cache), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn userspace_linux_detects_symlinked_dir_and_deleted_open_fd() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real_dir = tmp.path().join("real_dir");
        let link_dir = tmp.path().join("link_dir");
        std::fs::create_dir_all(&real_dir).expect("mkdir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink dir");

        let real_file = real_dir.join("held.db");
        std::fs::write(&real_file, b"db").expect("write db");
        let opened_via_symlink = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(link_dir.join("held.db"))
            .expect("open via symlink dir");

        let deleted_file = real_dir.join("unlinked.db");
        let deleted_handle = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&deleted_file)
            .expect("open deleted file");
        std::fs::remove_file(&deleted_file).expect("unlink file");

        let self_pid = std::process::id();
        let mock = MockProcessBackend::new(vec![make_proc(self_pid, "test-runner", None)], 999_999);
        let report =
            inspect_file_locks_userspace(std::slice::from_ref(&real_dir), &mock).expect("report");

        drop(opened_via_symlink);
        drop(deleted_handle);

        assert!(
            report
                .holders
                .iter()
                .any(|h| h.pid == self_pid && h.matched_path.ends_with("held.db")),
            "expected symlinked dir open fd to match real_dir, got: {:?}",
            report.holders
        );
        assert!(
            report.holders.iter().any(|h| h.pid == self_pid
                && h.matched_path.ends_with("unlinked.db")
                && h.access_mode == "open-deleted"
                || (h.pid == self_pid
                    && h.matched_path.ends_with("unlinked.db")
                    && h.access_mode == "read-write")),
            "expected deleted open fd to match real_dir, got: {:?}",
            report.holders
        );
    }

    #[test]
    fn parse_proc_locks_and_fds_matches_multiple_pids_via_indexed_lookup() {
        let locks_txt = "\
1: POSIX  ADVISORY  WRITE 100 08:01:42 0 EOF
2: -> POSIX  ADVISORY  READ 200 08:01:42 0 EOF
3: FLOCK  ADVISORY  WRITE 300 08:01:99 0 EOF
";
        let target = PathBuf::from("/tmp/shared.db");
        let entries = vec![
            ProcFdInput {
                pid: 100,
                process_name: "writer".to_string(),
                exe: None,
                fds: vec![],
                maps_content: Some("7f00-7f01 rw-p 00000000 08:01 42 /tmp/shared.db\n".to_string()),
            },
            ProcFdInput {
                pid: 200,
                process_name: "waiter".to_string(),
                exe: None,
                fds: vec![],
                maps_content: Some("7f00-7f01 r--p 00000000 08:01 42 /tmp/shared.db\n".to_string()),
            },
            ProcFdInput {
                pid: 300,
                process_name: "unrelated".to_string(),
                exe: None,
                fds: vec![],
                maps_content: Some("7f00-7f01 rw-p 00000000 08:01 99 /tmp/other.db\n".to_string()),
            },
        ];

        let holders = parse_proc_locks_and_fds(locks_txt, &entries, &[target]);
        assert!(holders.iter().any(|h| h.pid == 100
            && h.fd_or_handle == "lock:posix"
            && h.access_mode == "advisory-write"));
        assert!(holders.iter().any(|h| h.pid == 200
            && h.fd_or_handle == "lock:posix"
            && h.access_mode == "advisory-read"));
        assert!(!holders.iter().any(|h| h.pid == 300));
    }

    #[test]
    fn path_matches_target_handles_windows_case_and_verbatim_prefix() {
        let targets = vec![PathBuf::from(r"C:\Users\Dev\Project")];
        assert!(path_matches_target(
            Path::new(r"\\?\c:\users\dev\project\target\debug\app.exe"),
            &targets
        ));
        assert!(path_matches_target(
            Path::new(r"C:\USERS\DEV\PROJECT"),
            &targets
        ));
        assert!(!path_matches_target(
            Path::new(r"C:\Users\Dev\Project2\file.txt"),
            &targets
        ));

        let verbatim_targets = vec![PathBuf::from(r"\\?\C:\Temp\Work")];
        assert!(path_matches_target(
            Path::new(r"c:\temp\work\data.db"),
            &verbatim_targets
        ));
    }
}
