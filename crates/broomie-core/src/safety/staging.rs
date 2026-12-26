use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use tokio_util::sync::CancellationToken;

#[cfg(unix)]
use super::SafetyError;
use super::{DescendantExemptionPolicy, SafetyGuard, load_active_linux_swapfiles};

pub const STAGING_DIR_PREFIX: &str = ".broomie-staging-";

const MIN_ASYNC_STAGING_FREE_BYTES_LARGE_FS: u64 = 2 * 1024 * 1024 * 1024;
const MIN_ASYNC_STAGING_FREE_BYTES_SMALL_FS: u64 = 64 * 1024 * 1024;
const SMALL_FS_TOTAL_THRESHOLD: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StagingPolicy {
    SyncOnly,
    AsyncIfEligible { item_bytes_hint: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StageAttempt {
    StagedAsync,
    FallbackDirect,
}

type PendingStagingDrainList = Vec<(PathBuf, std::thread::JoinHandle<()>)>;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);
static PENDING_STAGING_DRAINS: OnceLock<Mutex<PendingStagingDrainList>> = OnceLock::new();

fn pending_drains() -> &'static Mutex<PendingStagingDrainList> {
    PENDING_STAGING_DRAINS.get_or_init(|| Mutex::new(Vec::new()))
}

pub(super) fn register_drain_handle(staging_root: PathBuf, handle: std::thread::JoinHandle<()>) {
    let mut finished = Vec::new();
    let mut guard = pending_drains()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut i = 0;
    while i < guard.len() {
        if guard[i].1.is_finished() {
            finished.push(guard.swap_remove(i));
        } else {
            i += 1;
        }
    }
    guard.push((staging_root, handle));
    drop(guard);
    for (root, h) in finished {
        if let Err(err) = h.join() {
            tracing::warn!(?err, "background staging drain thread panicked");
        }
        drop(std::fs::remove_dir(&root));
    }
}

/// Waits for all in-flight asynchronous staging drain workers in the current process to complete
/// and cleans up any empty `.broomie-staging-<pid>` directories.
pub fn flush_pending_staging_drains() {
    loop {
        let batch = {
            let mut guard = pending_drains()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_empty() {
                return;
            }
            std::mem::take(&mut *guard)
        };
        for (root, handle) in batch {
            if let Err(err) = handle.join() {
                tracing::warn!(
                    ?err,
                    "background staging drain thread panicked during flush"
                );
            }
            drop(std::fs::remove_dir(&root));
        }
    }
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| {
        let trimmed = v.trim();
        trimmed == "1"
            || trimmed.eq_ignore_ascii_case("true")
            || trimmed.eq_ignore_ascii_case("yes")
    })
}

pub(super) fn async_staging_disabled_by_env() -> bool {
    env_flag_enabled("BROOMIE_DISABLE_ASYNC_STAGING") || env_flag_enabled("BROOMIE_CI")
}

pub(super) fn query_staging_disk_space(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        let st = nix::sys::statvfs::statvfs(path).ok()?;
        #[allow(clippy::unnecessary_cast)]
        let frag = st.fragment_size() as u64;
        #[allow(clippy::unnecessary_cast)]
        let avail = (st.blocks_available() as u64).saturating_mul(frag);
        #[allow(clippy::unnecessary_cast)]
        let total = (st.blocks() as u64).saturating_mul(frag);
        Some((avail, total))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut avail: u64 = 0;
        let mut total: u64 = 0;
        let mut total_free: u64 = 0;
        // SAFETY: `wide` is NUL-terminated and output pointers point to valid stack `u64`s.
        let ok =
            unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut total_free) };
        if ok != 0 { Some((avail, total)) } else { None }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

pub(super) fn has_sufficient_disk_space_for_async_staging(
    staging_base: &Path,
    item_bytes_hint: u64,
) -> bool {
    let probe = if staging_base.exists() {
        staging_base.to_path_buf()
    } else {
        let mut cur = staging_base.to_path_buf();
        while !cur.exists() {
            let Some(parent) = cur.parent() else {
                return false;
            };
            cur = parent.to_path_buf();
        }
        cur
    };
    let Some((avail, total)) = query_staging_disk_space(&probe) else {
        return false;
    };
    let min_floor = if total >= SMALL_FS_TOTAL_THRESHOLD {
        MIN_ASYNC_STAGING_FREE_BYTES_LARGE_FS
    } else {
        MIN_ASYNC_STAGING_FREE_BYTES_SMALL_FS
    };
    let above_floor = avail >= min_floor;
    let above_pct = total == 0 || avail.saturating_mul(20) >= total;
    let above_item = avail >= item_bytes_hint.saturating_mul(2);
    above_floor && above_pct && above_item
}

fn is_process_alive_for_staging(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(unix)]
    {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        match nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw_pid), None) {
            Ok(()) | Err(nix::errno::Errno::EPERM) => true,
            Err(nix::errno::Errno::ESRCH) | Err(_) => false,
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        // SAFETY: `OpenProcess` opens a query handle to inspect liveness and is always closed below.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        // SAFETY: `handle` is non-null and `exit_code` points to a valid stack `u32`.
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        // SAFETY: `handle` is an open handle from `OpenProcess`.
        unsafe { CloseHandle(handle) };
        ok != 0 && exit_code == STILL_ACTIVE as u32
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(super) fn try_stage_and_schedule_drain_unix(
    guard: &SafetyGuard,
    parent_dir_fd: std::os::fd::BorrowedFd<'_>,
    file_name: &std::ffi::OsStr,
    resolved_leaf: &Path,
    validate_stat: &nix::sys::stat::FileStat,
    validated: &mut Option<super::ValidatedDir>,
    policy: DescendantExemptionPolicy,
    active_swaps: &HashSet<PathBuf>,
    item_bytes_hint: u64,
    cancel: &CancellationToken,
) -> StageAttempt {
    use std::ffi::CString;
    use std::os::fd::AsFd;
    use std::os::unix::ffi::OsStrExt;

    use nix::fcntl::{OFlag, open, openat, renameat};
    use nix::sys::stat::{Mode, fstat, mkdirat};
    use nix::unistd::{UnlinkatFlags, unlinkat};

    if cancel.is_cancelled() || async_staging_disabled_by_env() {
        return StageAttempt::FallbackDirect;
    }
    #[cfg(test)]
    if guard.test_force_staging_exdev {
        return StageAttempt::FallbackDirect;
    }
    if validated
        .as_ref()
        .is_none_or(|v| v.leaves.is_empty() && v.subdirs.is_empty())
    {
        return StageAttempt::FallbackDirect;
    }
    let state_dir = &guard.paths.state_dir;
    if broomie_platform::path_starts_with(state_dir, resolved_leaf)
        || broomie_platform::path_starts_with(resolved_leaf, state_dir)
    {
        return StageAttempt::FallbackDirect;
    }
    if !has_sufficient_disk_space_for_async_staging(state_dir, item_bytes_hint) {
        return StageAttempt::FallbackDirect;
    }

    let staging_root = state_dir.join(format!("{STAGING_DIR_PREFIX}{}", std::process::id()));
    if std::fs::create_dir_all(&staging_root).is_err() {
        return StageAttempt::FallbackDirect;
    }

    let open_flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let Ok(staging_root_fd) = open(&staging_root, open_flags, Mode::empty()) else {
        drop(std::fs::remove_dir(&staging_root));
        return StageAttempt::FallbackDirect;
    };
    let Ok(staging_stat) = fstat(staging_root_fd.as_fd()) else {
        drop(staging_root_fd);
        drop(std::fs::remove_dir(&staging_root));
        return StageAttempt::FallbackDirect;
    };
    if staging_stat.st_dev != validate_stat.st_dev {
        drop(staging_root_fd);
        drop(std::fs::remove_dir(&staging_root));
        return StageAttempt::FallbackDirect;
    }

    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let seq_name = seq.to_string();
    let Ok(seq_cstr) = CString::new(seq_name.as_str()) else {
        drop(staging_root_fd);
        drop(std::fs::remove_dir(&staging_root));
        return StageAttempt::FallbackDirect;
    };
    if mkdirat(
        staging_root_fd.as_fd(),
        seq_cstr.as_c_str(),
        Mode::from_bits_truncate(0o700),
    )
    .is_err()
    {
        drop(staging_root_fd);
        drop(std::fs::remove_dir(&staging_root));
        return StageAttempt::FallbackDirect;
    }
    let Ok(slot_fd) = openat(
        staging_root_fd.as_fd(),
        seq_cstr.as_c_str(),
        open_flags,
        Mode::empty(),
    ) else {
        let _ = unlinkat(
            staging_root_fd.as_fd(),
            seq_cstr.as_c_str(),
            UnlinkatFlags::RemoveDir,
        )
        .ok();
        drop(staging_root_fd);
        drop(std::fs::remove_dir(&staging_root));
        return StageAttempt::FallbackDirect;
    };
    let Ok(file_name_cstr) = CString::new(file_name.as_bytes()) else {
        drop(slot_fd);
        let _ = unlinkat(
            staging_root_fd.as_fd(),
            seq_cstr.as_c_str(),
            UnlinkatFlags::RemoveDir,
        )
        .ok();
        drop(staging_root_fd);
        drop(std::fs::remove_dir(&staging_root));
        return StageAttempt::FallbackDirect;
    };

    if let Err(err) = renameat(
        parent_dir_fd,
        file_name_cstr.as_c_str(),
        slot_fd.as_fd(),
        file_name_cstr.as_c_str(),
    ) {
        tracing::debug!(
            path = %resolved_leaf.display(),
            staging = %staging_root.display(),
            %err,
            "atomic staging rename failed; falling back to direct parallel unlink"
        );
        drop(slot_fd);
        let _ = unlinkat(
            staging_root_fd.as_fd(),
            seq_cstr.as_c_str(),
            UnlinkatFlags::RemoveDir,
        )
        .ok();
        drop(staging_root_fd);
        drop(std::fs::remove_dir(&staging_root));
        return StageAttempt::FallbackDirect;
    }

    let Some(validated_tree) = validated.take() else {
        return StageAttempt::FallbackDirect;
    };
    #[allow(clippy::unnecessary_cast)]
    let expected_dev = validate_stat.st_dev as u64;
    #[allow(clippy::unnecessary_cast)]
    let expected_ino = validate_stat.st_ino as u64;
    let staged_root_clone = staging_root.clone();
    let staged_item_path = staging_root.join(&seq_name).join(file_name);
    let guard_clone = guard.clone();
    let active_swaps_clone = active_swaps.clone();
    let whitelist_arc = guard.whitelist_snapshot_arc();

    let spawn_res = std::thread::Builder::new()
        .name(format!("broomie-drain-{seq}"))
        .spawn(move || {
            let _wl = guard_clone.whitelist_scope_with_arc(whitelist_arc);
            let res = super::run_in_safety_pool(|| {
                drain_staged_dir_unix(
                    &guard_clone,
                    slot_fd.as_fd(),
                    file_name_cstr.as_c_str(),
                    &staged_item_path,
                    expected_dev,
                    expected_ino,
                    validated_tree,
                    policy,
                    &active_swaps_clone,
                )
            });
            if let Err(err) = res {
                tracing::warn!(
                    path = %staged_item_path.display(),
                    %err,
                    "background staging drain failed; leftover will be swept on next startup"
                );
            }
            drop(slot_fd);
            let _ = unlinkat(
                staging_root_fd.as_fd(),
                seq_cstr.as_c_str(),
                UnlinkatFlags::RemoveDir,
            )
            .ok();
            drop(staging_root_fd);
            drop(std::fs::remove_dir(&staged_root_clone));
        });

    match spawn_res {
        Ok(handle) => {
            register_drain_handle(staging_root, handle);
            StageAttempt::StagedAsync
        }
        Err(err) => {
            tracing::warn!(
                path = %resolved_leaf.display(),
                %err,
                "failed spawning staging drain thread; draining synchronously"
            );
            // Fall back to synchronous drain on current thread since rename already happened.
            // Re-open isn't needed if we hadn't moved `validated_tree`? We moved it, so sweep
            // staged path via SafetyGuard synchronously.
            drop(guard.safe_remove_target_with_policy_inner(
                &staging_root.join(&seq_name).join(file_name),
                Some(&staging_root),
                false,
                policy,
                active_swaps,
                false,
                StagingPolicy::SyncOnly,
            ));
            drop(std::fs::remove_dir(staging_root.join(&seq_name)));
            drop(std::fs::remove_dir(&staging_root));
            StageAttempt::StagedAsync
        }
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn drain_staged_dir_unix(
    guard: &SafetyGuard,
    slot_fd: std::os::fd::BorrowedFd<'_>,
    file_name_cstr: &std::ffi::CStr,
    staged_item_path: &Path,
    expected_dev: u64,
    expected_ino: u64,
    validated_tree: super::ValidatedDir,
    policy: DescendantExemptionPolicy,
    active_swaps: &HashSet<PathBuf>,
) -> Result<(), SafetyError> {
    use std::os::fd::AsFd;

    use nix::errno::Errno;
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::{Mode, fstat};
    use nix::unistd::UnlinkatFlags;

    const MAX_DIR_REMOVE_ATTEMPTS: usize = 5;
    const RETRY_BACKOFF_MS: [u64; 4] = [10, 20, 40, 80];
    let open_flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let cancel = CancellationToken::new();

    let mut current_validated = Some(validated_tree);
    for attempt in 0..MAX_DIR_REMOVE_ATTEMPTS {
        let sub_dir = match openat(slot_fd, file_name_cstr, open_flags, Mode::empty()) {
            Ok(d) => d,
            Err(Errno::ENOENT) => return Ok(()),
            Err(err) => {
                return Err(SafetyError::Io {
                    path: staged_item_path.to_path_buf(),
                    source: std::io::Error::from(err),
                });
            }
        };
        if attempt == 0 {
            let sub_stat = fstat(sub_dir.as_fd()).map_err(|err| SafetyError::Io {
                path: staged_item_path.to_path_buf(),
                source: std::io::Error::from(err),
            })?;
            #[allow(clippy::unnecessary_cast)]
            if (sub_stat.st_dev as u64) != expected_dev || (sub_stat.st_ino as u64) != expected_ino
            {
                return Err(SafetyError::InvalidPath {
                    path: staged_item_path.to_path_buf(),
                    reason: "staged directory identity changed before background drain".to_string(),
                });
            }
        }
        let validated = match current_validated.take() {
            Some(v) => v,
            None => {
                let re_dir = match openat(slot_fd, file_name_cstr, open_flags, Mode::empty()) {
                    Ok(d) => d,
                    Err(Errno::ENOENT) => return Ok(()),
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: staged_item_path.to_path_buf(),
                            source: std::io::Error::from(err),
                        });
                    }
                };
                let whitelist_arc = guard.whitelist_snapshot_arc();
                let walk = super::UnixDirWalkCtx {
                    policy,
                    cleanup_root: Some(staged_item_path),
                    active_swaps,
                    shred: false,
                    stat_readonly_leaves: false,
                    has_whitelist: !whitelist_arc.is_empty(),
                    may_match_roots: guard
                        .may_contain_protected_roots(staged_item_path, active_swaps),
                    cancel: &cancel,
                    whitelist_arc,
                };
                let mut walk_buf = staged_item_path.to_path_buf();
                guard.validate_dir_descendants_unix_inner(
                    re_dir,
                    &mut walk_buf,
                    &walk,
                    true,
                    false,
                )?
            }
        };

        let mut walk_buf = staged_item_path.to_path_buf();
        let unlink_res =
            super::unlink_validated_dir_unix(sub_dir, &mut walk_buf, &validated, false, &cancel)
                .and_then(|()| {
                    super::unlinkat_with_readonly_dir_retry(
                        slot_fd,
                        file_name_cstr,
                        UnlinkatFlags::RemoveDir,
                    )
                    .map_err(|err| SafetyError::Io {
                        path: staged_item_path.to_path_buf(),
                        source: std::io::Error::from(err),
                    })
                });
        match unlink_res {
            Ok(()) => return Ok(()),
            Err(err) if super::is_not_found_safety_error(&err) => return Ok(()),
            Err(err)
                if super::is_directory_not_empty_safety_error(&err)
                    && attempt + 1 < MAX_DIR_REMOVE_ATTEMPTS =>
            {
                let delay_ms = RETRY_BACKOFF_MS.get(attempt).copied().unwrap_or(80);
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
pub(super) fn try_stage_and_schedule_drain_fallback(
    guard: &SafetyGuard,
    clean_target: &Path,
    top_volume: Option<&str>,
    policy: DescendantExemptionPolicy,
    active_swaps: &HashSet<PathBuf>,
    item_bytes_hint: u64,
    cancel: &CancellationToken,
) -> StageAttempt {
    if cancel.is_cancelled() || async_staging_disabled_by_env() {
        return StageAttempt::FallbackDirect;
    }
    #[cfg(test)]
    if guard.test_force_staging_exdev {
        return StageAttempt::FallbackDirect;
    }
    let Some(file_name) = clean_target.file_name() else {
        return StageAttempt::FallbackDirect;
    };
    let state_dir = &guard.paths.state_dir;
    if broomie_platform::path_starts_with(state_dir, clean_target)
        || broomie_platform::path_starts_with(clean_target, state_dir)
    {
        return StageAttempt::FallbackDirect;
    }
    if !has_sufficient_disk_space_for_async_staging(state_dir, item_bytes_hint) {
        return StageAttempt::FallbackDirect;
    }

    let staging_root = state_dir.join(format!("{STAGING_DIR_PREFIX}{}", std::process::id()));
    if std::fs::create_dir_all(&staging_root).is_err() {
        return StageAttempt::FallbackDirect;
    }
    #[cfg(windows)]
    {
        let staging_vol = super::windows_volume_root(&staging_root);
        if top_volume.is_none() || staging_vol.as_deref() != top_volume {
            drop(std::fs::remove_dir(&staging_root));
            return StageAttempt::FallbackDirect;
        }
    }
    #[cfg(not(windows))]
    let _ = top_volume;

    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let slot_dir = staging_root.join(seq.to_string());
    if std::fs::create_dir_all(&slot_dir).is_err() {
        drop(std::fs::remove_dir(&staging_root));
        return StageAttempt::FallbackDirect;
    }
    let staged_target = slot_dir.join(file_name);
    if let Err(err) = std::fs::rename(clean_target, &staged_target) {
        tracing::debug!(
            path = %clean_target.display(),
            staging = %staged_target.display(),
            %err,
            "atomic staging rename failed; falling back to direct parallel delete"
        );
        drop(std::fs::remove_dir(&slot_dir));
        drop(std::fs::remove_dir(&staging_root));
        return StageAttempt::FallbackDirect;
    }

    let guard_clone = guard.clone();
    let active_swaps_clone = active_swaps.clone();
    let whitelist_arc = guard.whitelist_snapshot_arc();
    let staging_root_clone = staging_root.clone();
    let slot_dir_clone = slot_dir.clone();
    let staged_target_clone = staged_target.clone();

    let spawn_res = std::thread::Builder::new()
        .name(format!("broomie-drain-{seq}"))
        .spawn(move || {
            let _wl = guard_clone.whitelist_scope_with_arc(whitelist_arc);
            let res = super::run_in_safety_pool(|| {
                guard_clone.safe_remove_dir_recursive_fallback(
                    &staged_target_clone,
                    false,
                    policy,
                    Some(&staged_target_clone),
                    &active_swaps_clone,
                )
            });
            if let Err(err) = res {
                tracing::warn!(
                    path = %staged_target_clone.display(),
                    %err,
                    "background staging drain failed; leftover will be swept on next startup"
                );
            }
            drop(std::fs::remove_dir(&slot_dir_clone));
            drop(std::fs::remove_dir(&staging_root_clone));
        });

    match spawn_res {
        Ok(handle) => {
            register_drain_handle(staging_root, handle);
            StageAttempt::StagedAsync
        }
        Err(_) => {
            drop(guard.safe_remove_dir_recursive_fallback(
                &staged_target,
                false,
                policy,
                Some(&staged_target),
                active_swaps,
            ));
            drop(std::fs::remove_dir(&slot_dir));
            drop(std::fs::remove_dir(&staging_root));
            StageAttempt::StagedAsync
        }
    }
}

impl SafetyGuard {
    /// Waits for all in-flight asynchronous staging drain workers to finish and cleans up empty
    /// staging directories.
    pub fn flush_pending_staging_drains(&self) {
        flush_pending_staging_drains();
    }

    /// Safely sweeps leftover `.broomie-staging-<pid>` directories in `paths.state_dir` whose
    /// owning process is no longer alive, routing every deletion strictly through [`SafetyGuard`].
    pub fn sweep_orphan_staging_dirs(&self) -> usize {
        let state_dir = &self.paths.state_dir;
        let Ok(state_meta) = std::fs::symlink_metadata(state_dir) else {
            return 0;
        };
        if super::is_link_like(&state_meta) || !state_meta.file_type().is_dir() {
            return 0;
        }
        let Ok(entries) = std::fs::read_dir(state_dir) else {
            return 0;
        };

        let _whitelist_scope = self.whitelist_scope();
        let active_swaps = load_active_linux_swapfiles();
        let mut swept_count = 0usize;

        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let Some(pid_str) = name_str.strip_prefix(STAGING_DIR_PREFIX) else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            if is_process_alive_for_staging(pid) {
                continue;
            }
            let orphan_dir = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&orphan_dir) else {
                continue;
            };
            if super::is_link_like(&meta) || !meta.file_type().is_dir() {
                continue;
            }

            // Sweep `<seq>/<orig_name>` slot containers using original basename policy first,
            // while never weakening SafetyGuard against `.git`/`.env`/symlink escapes.
            if let Ok(slots) = std::fs::read_dir(&orphan_dir) {
                for slot_entry in slots.flatten() {
                    let slot_name = slot_entry.file_name();
                    let Some(slot_str) = slot_name.to_str() else {
                        continue;
                    };
                    if !slot_str.bytes().all(|b| b.is_ascii_digit()) {
                        continue;
                    }
                    let slot_path = slot_entry.path();
                    let Ok(slot_meta) = std::fs::symlink_metadata(&slot_path) else {
                        continue;
                    };
                    if super::is_link_like(&slot_meta) || !slot_meta.file_type().is_dir() {
                        continue;
                    }
                    if let Ok(items) = std::fs::read_dir(&slot_path) {
                        for item_entry in items.flatten() {
                            let item_path = item_entry.path();
                            let policy = self.descendant_policy_for_automated_root(&item_path);
                            if let Err(err) = self.safe_remove_target_with_policy_inner(
                                &item_path,
                                Some(&slot_path),
                                false,
                                policy,
                                &active_swaps,
                                false,
                                StagingPolicy::SyncOnly,
                            ) {
                                tracing::warn!(
                                    path = %item_path.display(),
                                    %err,
                                    "orphan staging item blocked or failed during SafetyGuard sweep"
                                );
                            }
                        }
                    }
                    drop(std::fs::remove_dir(&slot_path));
                }
            }

            match self.safe_remove_target_with_policy_inner(
                &orphan_dir,
                Some(state_dir),
                false,
                DescendantExemptionPolicy::default(),
                &active_swaps,
                false,
                StagingPolicy::SyncOnly,
            ) {
                Ok(()) => swept_count += 1,
                Err(err) if super::is_not_found_safety_error(&err) => swept_count += 1,
                Err(err) => {
                    tracing::warn!(
                        path = %orphan_dir.display(),
                        %err,
                        "orphan staging directory blocked or failed during SafetyGuard sweep"
                    );
                }
            }
        }

        swept_count
    }
}
