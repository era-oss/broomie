#[cfg(target_os = "linux")]
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use broomie_platform::locks::strip_linux_deleted_suffix;

use crate::protocol::{HelperRejectCode, LockAccessMode, MAX_LOCK_TARGET_PATHS, SystemFileLock};

/// Validates and canonicalizes lock-inspection target paths.
pub fn validate_lock_target_paths(
    target_paths: &[PathBuf],
) -> Result<Vec<PathBuf>, (HelperRejectCode, String)> {
    if target_paths.is_empty() || target_paths.len() > MAX_LOCK_TARGET_PATHS {
        return Err((
            HelperRejectCode::BoundsExceeded,
            format!(
                "target_paths length {} out of bounds (expected 1..={MAX_LOCK_TARGET_PATHS})",
                target_paths.len()
            ),
        ));
    }

    let mut canonical = Vec::with_capacity(target_paths.len());
    for raw in target_paths {
        let s = raw.to_string_lossy();
        if s.is_empty() || s.contains('\0') {
            return Err((
                HelperRejectCode::InvalidPath,
                "lock target path must not be empty or contain NUL".to_string(),
            ));
        }
        if !raw.is_absolute() {
            return Err((
                HelperRejectCode::InvalidPath,
                format!("lock target path must be absolute: {}", raw.display()),
            ));
        }
        if raw.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err((
                HelperRejectCode::InvalidPath,
                format!("lock target path must not contain '..': {}", raw.display()),
            ));
        }
        let resolved = std::fs::canonicalize(raw).map_err(|err| {
            (
                HelperRejectCode::InvalidPath,
                format!("cannot canonicalize lock target {}: {err}", raw.display()),
            )
        })?;
        if !canonical.contains(&resolved) {
            canonical.push(resolved);
        }
    }
    Ok(canonical)
}

/// Returns `true` when `candidate` equals or lies underneath any canonical target via
/// component-aware prefix matching (stripping Linux `" (deleted)"` suffixes).
pub fn path_matches_canonical_targets(candidate: &Path, canonical_targets: &[PathBuf]) -> bool {
    let (clean, _) = strip_linux_deleted_suffix(candidate);
    canonical_targets
        .iter()
        .any(|t| clean == *t || clean.starts_with(t))
}

/// Read-only inspection of system file descriptors and advisory locks matching `target_paths`.
pub fn inspect_system_locks(
    target_paths: &[PathBuf],
) -> Result<Vec<SystemFileLock>, (HelperRejectCode, String)> {
    let targets = validate_lock_target_paths(target_paths)?;

    #[cfg(target_os = "linux")]
    {
        Ok(inspect_linux_locks(&targets))
    }

    #[cfg(target_os = "macos")]
    {
        inspect_macos_locks(&targets)
    }

    #[cfg(target_os = "windows")]
    {
        inspect_windows_locks(&targets)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = targets;
        Ok(Vec::new())
    }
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
    cache: &mut std::collections::HashMap<PathBuf, Option<PathBuf>>,
) -> Option<PathBuf> {
    if let Some(cached) = cache.get(path) {
        return cached.clone();
    }
    let resolved = std::fs::canonicalize(path).ok();
    cache.insert(path.to_path_buf(), resolved.clone());
    resolved
}

#[cfg(target_os = "linux")]
fn inspect_linux_locks(targets: &[PathBuf]) -> Vec<SystemFileLock> {
    use std::os::unix::fs::MetadataExt;

    let mut target_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut has_dir_target = false;
    let mut all_targets_have_inodes = true;
    for target in targets {
        if let Ok(meta) = std::fs::metadata(target) {
            if meta.is_dir() {
                has_dir_target = true;
            }
            target_inodes.insert((meta.dev(), meta.ino()));
        } else {
            all_targets_have_inodes = false;
        }
    }
    let may_need_canonical_match = has_dir_target || !all_targets_have_inodes;
    let mut canon_cache: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();

    let locked_pids_by_dev_inode: HashSet<(u32, u64, u64)> = std::fs::read_to_string("/proc/locks")
        .map(|txt| {
            txt.lines()
                .filter_map(parse_proc_locks_line)
                .collect::<HashSet<(u32, u64, u64)>>()
        })
        .unwrap_or_default();

    let mut results = Vec::new();
    let mut seen: HashSet<(u32, PathBuf)> = HashSet::new();
    let mut maps_line_buf = String::with_capacity(256);
    let Ok(proc_entries) = std::fs::read_dir("/proc") else {
        return results;
    };

    for entry in proc_entries.flatten() {
        let fname = entry.file_name();
        let pid_str = fname.to_string_lossy();
        if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let mut lazy_process_name: Option<String> = None;
        let get_process_name = |cache: &mut Option<String>| -> String {
            cache
                .get_or_insert_with(|| {
                    std::fs::read_to_string(proc_dir.join("comm"))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|_| format!("pid-{pid}"))
                })
                .clone()
        };

        let fd_dir = proc_dir.join("fd");
        if let Ok(fds) = std::fs::read_dir(&fd_dir) {
            for fd_entry in fds.flatten() {
                let Ok(link_target) = std::fs::read_link(fd_entry.path()) else {
                    continue;
                };
                if is_linux_pseudo_path(&link_target) {
                    continue;
                }
                let (clean_link, is_deleted) = strip_linux_deleted_suffix(&link_target);
                let matches_raw = path_matches_canonical_targets(&clean_link, targets);

                let mut fd_meta: Option<std::fs::Metadata> = None;
                let mut matches_inode = false;
                let mut canon_link: Option<PathBuf> = None;
                let mut canon_checked = false;

                if !matches_raw {
                    let is_memfd = clean_link
                        .as_os_str()
                        .as_encoded_bytes()
                        .starts_with(b"/memfd:");
                    if !target_inodes.is_empty() && !is_memfd {
                        // Stat `/proc/<pid>/fd/<n>` directly so unlinked/replaced files report live open inode state.
                        fd_meta = std::fs::metadata(fd_entry.path()).ok();
                        matches_inode = fd_meta
                            .as_ref()
                            .is_some_and(|m| target_inodes.contains(&(m.dev(), m.ino())));
                    }
                    if !matches_inode {
                        if is_deleted || !may_need_canonical_match {
                            continue;
                        }
                        canon_checked = true;
                        canon_link = memoized_canonicalize(&clean_link, &mut canon_cache);
                        if !canon_link
                            .as_deref()
                            .is_some_and(|c| path_matches_canonical_targets(c, targets))
                        {
                            continue;
                        }
                    }
                }

                if fd_meta.is_none() {
                    fd_meta = std::fs::metadata(fd_entry.path()).ok();
                }
                if !is_deleted && !canon_checked {
                    canon_link = memoized_canonicalize(&clean_link, &mut canon_cache);
                }

                let resolved_path = canon_link.unwrap_or(clean_link);
                let is_advisory_locked = fd_meta
                    .as_ref()
                    .is_some_and(|m| locked_pids_by_dev_inode.contains(&(pid, m.dev(), m.ino())));
                let mode = if is_advisory_locked {
                    LockAccessMode::AdvisoryLock
                } else {
                    read_linux_fd_mode(&proc_dir, &fd_entry.file_name().to_string_lossy())
                };

                if seen.insert((pid, resolved_path.clone())) {
                    results.push(SystemFileLock {
                        pid,
                        process_name: get_process_name(&mut lazy_process_name),
                        path: resolved_path,
                        mode,
                    });
                    if results.len() >= 1024 {
                        return results;
                    }
                }
            }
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
                let Some((perms, maps_dev, inode, mapped_path)) = parse_proc_maps_line(line) else {
                    continue;
                };
                if is_linux_pseudo_path(&mapped_path) {
                    continue;
                }
                let (clean_path, is_deleted) = strip_linux_deleted_suffix(&mapped_path);
                let matches_inode = inode > 0 && target_inodes.contains(&(maps_dev, inode));
                let matches_raw = path_matches_canonical_targets(&clean_path, targets);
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
                        .is_some_and(|c| path_matches_canonical_targets(c, targets))
                    {
                        continue;
                    }
                }
                if !is_deleted && !canon_checked {
                    canon_path = memoized_canonicalize(&clean_path, &mut canon_cache);
                }

                let resolved_path = canon_path.unwrap_or(clean_path);
                let mode =
                    if inode > 0 && locked_pids_by_dev_inode.contains(&(pid, maps_dev, inode)) {
                        LockAccessMode::AdvisoryLock
                    } else if perms.contains('w') {
                        LockAccessMode::ReadWrite
                    } else if perms.contains('r') {
                        LockAccessMode::Read
                    } else {
                        LockAccessMode::Unknown
                    };

                if seen.insert((pid, resolved_path.clone())) {
                    results.push(SystemFileLock {
                        pid,
                        process_name: get_process_name(&mut lazy_process_name),
                        path: resolved_path,
                        mode,
                    });
                    if results.len() >= 1024 {
                        return results;
                    }
                }
            }
        }
    }

    results
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_maps_line(line: &str) -> Option<(&str, u64, u64, PathBuf)> {
    let mut parts = line.splitn(6, char::is_whitespace);
    let _addr = parts.next()?;
    let perms = parts.next()?;
    let _offset = parts.next()?;
    let dev_str = parts.next()?;
    let dev = parse_hex_major_minor_dev(dev_str)?;
    let inode_str = parts.next()?;
    let inode = inode_str.parse::<u64>().ok()?;
    let rest = parts.next()?.trim();
    if rest.is_empty() || rest.starts_with('[') {
        return None;
    }
    Some((perms, dev, inode, PathBuf::from(rest)))
}

/// Parses a hex `maj:min` Linux device specifier into a `dev_t` matching `stat.st_dev`.
pub fn parse_hex_major_minor_dev(raw: &str) -> Option<u64> {
    let (maj_s, min_s) = raw.split_once(':')?;
    if maj_s.is_empty()
        || min_s.is_empty()
        || !maj_s.bytes().all(|b| b.is_ascii_hexdigit())
        || !min_s.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let maj = u32::from_str_radix(maj_s, 16).ok()?;
    let min = u32::from_str_radix(min_s, 16).ok()?;
    #[cfg(target_os = "linux")]
    {
        #[allow(clippy::useless_conversion)]
        Some(u64::from(libc::makedev(maj, min)))
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Linux glibc `gnu_dev_makedev(maj, min)` encoding for cross-OS unit tests.
        let maj = u64::from(maj);
        let min = u64::from(min);
        Some(
            ((maj & 0x0000_0fff) << 8)
                | ((maj & 0xffff_f000) << 32)
                | (min & 0x0000_00ff)
                | ((min & 0xffff_ff00) << 12),
        )
    }
}

#[cfg(target_os = "linux")]
fn read_linux_fd_mode(proc_dir: &Path, fd_name: &str) -> LockAccessMode {
    let fdinfo_path = proc_dir.join("fdinfo").join(fd_name);
    let Ok(text) = std::fs::read_to_string(fdinfo_path) else {
        return LockAccessMode::Unknown;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("flags:") {
            let trimmed = rest.trim().trim_start_matches('0');
            let val =
                u32::from_str_radix(if trimmed.is_empty() { "0" } else { trimmed }, 8).unwrap_or(0);
            return match val & 0b11 {
                0 => LockAccessMode::Read,
                1 => LockAccessMode::Write,
                2 => LockAccessMode::ReadWrite,
                _ => LockAccessMode::Unknown,
            };
        }
    }
    LockAccessMode::Unknown
}

/// Parses `(pid, dev, inode)` from a Linux `/proc/locks` line (including `->` blocked waiters).
///
/// Including `dev` (encoded from `maj:min`) prevents false-positive advisory-lock matches across
/// separate filesystems that reuse the same inode number.
pub fn parse_proc_locks_line(line: &str) -> Option<(u32, u64, u64)> {
    // Format: "1: POSIX  ADVISORY  WRITE 1234 08:01:567890 0 EOF"
    // or:     "1: -> POSIX  ADVISORY  WRITE 1235 08:01:567890 0 EOF"
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 6 {
        return None;
    }
    let offset = usize::from(cols.get(1) == Some(&"->"));
    if cols.len() < 6 + offset {
        return None;
    }
    let pid = cols[4 + offset].parse::<u32>().ok()?;
    let (maj_min, inode_str) = cols[5 + offset].rsplit_once(':')?;
    let dev = parse_hex_major_minor_dev(maj_min)?;
    let inode = inode_str.parse::<u64>().ok()?;
    Some((pid, dev, inode))
}

/// Builds argument vector for macOS `lsof`, emitting `+D <dir>` per directory before
/// `-- <files>` so `--` is never mistakenly passed as the argument to `+D`.
pub fn build_macos_lsof_args(targets: &[PathBuf]) -> Vec<std::ffi::OsString> {
    let mut args = vec![
        std::ffi::OsString::from("-F"),
        std::ffi::OsString::from("pcfanl"),
        std::ffi::OsString::from("-n"),
        std::ffi::OsString::from("-P"),
    ];
    let mut dirs: Vec<&PathBuf> = Vec::new();
    let mut files: Vec<&PathBuf> = Vec::new();
    for target in targets {
        if target.is_dir() {
            if !dirs.contains(&target) {
                dirs.push(target);
            }
        } else if !files.contains(&target) {
            files.push(target);
        }
    }
    if dirs.is_empty() && files.is_empty() {
        return Vec::new();
    }
    for dir in dirs {
        args.push(std::ffi::OsString::from("+D"));
        args.push(dir.as_os_str().to_os_string());
    }
    if !files.is_empty() {
        args.push(std::ffi::OsString::from("--"));
        for file in files {
            let s = file.to_string_lossy();
            if s.starts_with('-') || s.starts_with('+') {
                args.push(PathBuf::from(".").join(file).into_os_string());
            } else {
                args.push(file.as_os_str().to_os_string());
            }
        }
    }
    args
}

/// Interprets bounded `lsof` execution exit codes without silently discarding errors.
pub fn interpret_helper_macos_lsof_output(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Result<Vec<SystemFileLock>, (HelperRejectCode, String)> {
    match exit_code {
        Some(0) => Ok(parse_lsof_lock_output(stdout)),
        Some(1) => {
            if stderr.trim().is_empty() || !stdout.trim().is_empty() {
                Ok(parse_lsof_lock_output(stdout))
            } else {
                Err((
                    HelperRejectCode::InternalError,
                    format!("lsof lock inspection failed: {}", stderr.trim()),
                ))
            }
        }
        other => Err((
            HelperRejectCode::InternalError,
            format!(
                "lsof lock inspection exited with status {other:?}: {}",
                stderr.trim()
            ),
        )),
    }
}

#[cfg(target_os = "macos")]
fn inspect_macos_locks(
    targets: &[PathBuf],
) -> Result<Vec<SystemFileLock>, (HelperRejectCode, String)> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let args = build_macos_lsof_args(targets);
    if args.is_empty() {
        return Ok(Vec::new());
    }
    let arg_refs: Vec<&std::ffi::OsStr> = args.iter().map(std::ffi::OsString::as_os_str).collect();
    let out = broomie_platform::run_command_bounded_os(
        "lsof",
        &arg_refs,
        &[],
        std::time::Duration::from_secs(2),
        512 * 1024,
    )
    .map_err(|err| {
        (
            HelperRejectCode::InternalError,
            format!("lsof lock inspection failed: {err}"),
        )
    })?;
    let locks = interpret_helper_macos_lsof_output(
        out.status.code(),
        &String::from_utf8_lossy(&out.stdout),
        &String::from_utf8_lossy(&out.stderr),
    )?;
    Ok(locks
        .into_iter()
        .filter(|lock| path_matches_canonical_targets(&lock.path, targets))
        .take(1024)
        .collect())
}

#[cfg(target_os = "windows")]
fn inspect_windows_locks(
    targets: &[PathBuf],
) -> Result<Vec<SystemFileLock>, (HelperRejectCode, String)> {
    static PROC_BACKEND: std::sync::OnceLock<broomie_platform::SysProcessBackend> =
        std::sync::OnceLock::new();
    let backend = PROC_BACKEND.get_or_init(broomie_platform::SysProcessBackend::new);
    let report =
        broomie_platform::inspect_file_locks_userspace(targets, backend).map_err(|err| {
            (
                HelperRejectCode::InternalError,
                format!("windows lock inspection failed: {err}"),
            )
        })?;
    Ok(report
        .holders
        .into_iter()
        .take(1024)
        .map(|h| SystemFileLock {
            pid: h.pid,
            process_name: h.process_name,
            path: h.matched_path,
            mode: match h.access_mode.as_str() {
                "read" => LockAccessMode::Read,
                "write" => LockAccessMode::Write,
                "read-write" => LockAccessMode::ReadWrite,
                s if s.starts_with("advisory") => LockAccessMode::AdvisoryLock,
                _ => LockAccessMode::Unknown,
            },
        })
        .collect())
}

/// Parses `lsof -F pcn` or `lsof -F pcfanl` output into [`SystemFileLock`] entries.
pub fn parse_lsof_lock_output(output: &str) -> Vec<SystemFileLock> {
    let mut locks = Vec::new();
    let mut cur_pid: Option<u32> = None;
    let mut cur_cmd = String::new();
    let mut cur_mode = LockAccessMode::Unknown;
    let mut has_lock = false;

    for line in output.lines() {
        if let Some(pid_s) = line.strip_prefix('p') {
            cur_pid = pid_s.trim().parse::<u32>().ok();
            cur_cmd.clear();
            cur_mode = LockAccessMode::Unknown;
            has_lock = false;
        } else if let Some(cmd_s) = line.strip_prefix('c') {
            cur_cmd = cmd_s.trim().to_string();
        } else if line.starts_with('f') {
            cur_mode = LockAccessMode::Unknown;
            has_lock = false;
        } else if let Some(acc_s) = line.strip_prefix('a')
            && !has_lock
        {
            cur_mode = match acc_s.trim() {
                "r" => LockAccessMode::Read,
                "w" => LockAccessMode::Write,
                "u" => LockAccessMode::ReadWrite,
                _ => LockAccessMode::Unknown,
            };
        } else if let Some(lock_s) = line.strip_prefix('l') {
            let trimmed = lock_s.trim();
            if !trimmed.is_empty() {
                cur_mode = LockAccessMode::AdvisoryLock;
                has_lock = true;
            }
        } else if let Some(name_s) = line.strip_prefix('n')
            && let Some(pid) = cur_pid
        {
            let trimmed = name_s.trim();
            if trimmed.is_empty() {
                continue;
            }
            locks.push(SystemFileLock {
                pid,
                process_name: if cur_cmd.is_empty() {
                    format!("pid-{pid}")
                } else {
                    cur_cmd.clone()
                },
                path: PathBuf::from(trimmed),
                mode: cur_mode,
            });
        }
    }
    locks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_major_minor_dev_rejects_malformed_tokens() {
        assert!(parse_hex_major_minor_dev("08:01").is_some());
        assert!(parse_hex_major_minor_dev("00:00").is_some());
        assert_ne!(
            parse_hex_major_minor_dev("08:01"),
            parse_hex_major_minor_dev("08:02")
        );
        for bad in [
            "", "08", ":01", "08:", "zz:01", "08:zz", "+8:01", "08:-1", "08:01:02",
        ] {
            assert_eq!(
                parse_hex_major_minor_dev(bad),
                None,
                "malformed dev token {bad:?} must return None"
            );
        }
        assert_eq!(
            parse_proc_locks_line("1: POSIX  ADVISORY  WRITE 1234 zz:01:567890 0 EOF"),
            None
        );
        assert_eq!(
            parse_proc_maps_line("00400000-00452000 r-xp 00000000 zz:01 1234 /bin/true"),
            None
        );
    }

    #[test]
    fn macos_lsof_args_place_plus_d_before_double_dash() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("locked_dir");
        let file = tmp.path().join("locked_file.db");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(&file, b"x").expect("write file");

        let args = build_macos_lsof_args(&[dir.clone(), file.clone()]);
        let strs: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let d_pos = strs.iter().position(|s| s == "+D").expect("+D present");
        assert_eq!(strs.get(d_pos + 1), Some(&dir.display().to_string()));
        let sep_pos = strs.iter().position(|s| s == "--").expect("-- present");
        assert!(sep_pos > d_pos + 1, "-- must follow +D <dir>: {strs:?}");
        assert_eq!(strs.get(sep_pos + 1), Some(&file.display().to_string()));
        assert!(build_macos_lsof_args(&[]).is_empty());
    }

    #[test]
    fn interpret_helper_macos_lsof_output_propagates_errors_and_accepts_empty_exit_1() {
        assert!(
            interpret_helper_macos_lsof_output(Some(1), "", "")
                .expect("exit 1 with empty stderr means no locks")
                .is_empty()
        );
        let err = interpret_helper_macos_lsof_output(Some(1), "", "lsof: permission denied")
            .expect_err("exit 1 with stderr and empty stdout must error");
        assert_eq!(err.0, HelperRejectCode::InternalError);
        let err2 = interpret_helper_macos_lsof_output(None, "", "killed")
            .expect_err("terminated by signal must error");
        assert_eq!(err2.0, HelperRejectCode::InternalError);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_deleted_open_fd_stats_proc_fd_for_live_advisory_lock() {
        use std::os::unix::io::AsRawFd;

        let tmp = tempfile::tempdir().expect("tempdir");
        let victim = tmp.path().join("victim.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&victim)
            .expect("open victim");
        // SAFETY: `file` is a valid open file descriptor locked exclusively by this test.
        let flock_rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(flock_rc, 0, "flock must succeed");

        // Unlink the file and create a completely different replacement file at the same path.
        std::fs::remove_file(&victim).expect("unlink held file");
        std::fs::write(&victim, b"replacement").expect("create replacement");

        let locks = inspect_system_locks(&[tmp.path().to_path_buf()]).expect("inspect locks");
        let self_pid = std::process::id();
        assert!(
            locks.iter().any(|l| l.pid == self_pid
                && l.path == victim
                && l.mode == LockAccessMode::AdvisoryLock),
            "expected live fd advisory lock on unlinked inode even after replacement, got: {locks:?}"
        );
        drop(file);
    }

    #[test]
    fn linux_pseudo_path_and_memoized_canonicalize_cache_hits() {
        assert!(is_linux_pseudo_path(Path::new("socket:[111]")));
        assert!(is_linux_pseudo_path(Path::new("pipe:[222]")));
        assert!(is_linux_pseudo_path(Path::new("anon_inode:[signalfd]")));
        assert!(is_linux_pseudo_path(Path::new("[vdso]")));
        assert!(is_linux_pseudo_path(Path::new("[heap]")));

        let tmp = tempfile::tempdir().expect("tempdir");
        let file = tmp.path().join("cached.bin");
        std::fs::write(&file, b"1").expect("write file");

        #[cfg(unix)]
        {
            assert!(!is_linux_pseudo_path(&file));
        }

        let mut cache = std::collections::HashMap::new();
        let first = memoized_canonicalize(&file, &mut cache);
        assert!(first.is_some());
        std::fs::remove_file(&file).expect("remove file");
        assert_eq!(memoized_canonicalize(&file, &mut cache), first);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_detects_symlinked_target_and_symlinked_dir_holder() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real_dir = tmp.path().join("real");
        let link_dir = tmp.path().join("link");
        std::fs::create_dir_all(&real_dir).expect("mkdir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink dir");

        let real_file = real_dir.join("target.lock");
        std::fs::write(&real_file, b"lock").expect("write");
        let link_file = tmp.path().join("target_link.lock");
        std::os::unix::fs::symlink(&real_file, &link_file).expect("symlink file");

        let held = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(link_dir.join("target.lock"))
            .expect("open via link dir");

        let locks = inspect_system_locks(&[link_file]).expect("inspect symlinked file target");
        let self_pid = std::process::id();
        assert!(
            locks
                .iter()
                .any(|l| l.pid == self_pid && l.path.ends_with("target.lock")),
            "expected symlinked target lock match, got: {locks:?}"
        );
        drop(held);
    }
}
