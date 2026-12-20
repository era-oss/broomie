use super::*;

/// Applies fail-closed handling for a directory-read / `ReadDir` item error during basket
/// inspection. Returns `true` when the error is a benign vanished-entry (`NotFound`) error that
/// the caller may skip, and `false` after populating `report.hard_blocked_reason` on any other
/// I/O error.
#[cfg(any(not(unix), test))]
pub(super) fn handle_basket_dir_io_err(
    dir_path: &Path,
    source: std::io::Error,
    report: &mut BasketItemRiskReport,
) -> bool {
    if is_not_found_io_err(&source) {
        return true;
    }
    report.hard_blocked_reason = Some(
        SafetyError::Io {
            path: dir_path.to_path_buf(),
            source,
        }
        .to_string(),
    );
    false
}

impl SafetyGuard {
    ///
    /// Uses tri-state process probing: if `inspector.list_processes_light()` fails/is inconclusive
    /// for an item with active PIDs or process guards, returns
    /// [`SafetyError::ProcessProbeInconclusive`] (fail-closed) rather than assuming the target is idle.
    pub fn check_active_process(
        &self,
        item: &CleanItem,
        inspector: &dyn ProcessInspector,
        allow_active: bool,
    ) -> Result<(), SafetyError> {
        let proc_snapshot = BatchProcessSnapshot::new();
        self.check_active_process_with_snapshot(item, inspector, allow_active, &proc_snapshot)
    }

    pub(super) fn check_active_process_with_snapshot(
        &self,
        item: &CleanItem,
        inspector: &dyn ProcessInspector,
        allow_active: bool,
        proc_snapshot: &BatchProcessSnapshot,
    ) -> Result<(), SafetyError> {
        if allow_active {
            return Ok(());
        }

        let has_process_guard = item_has_process_guard(item);
        if !has_process_guard {
            return Ok(());
        }

        let (live_procs, live_pids) = match proc_snapshot.get_or_probe_procs(inspector) {
            Ok(data) => data,
            Err(reason) => {
                return Err(SafetyError::ProcessProbeInconclusive {
                    path: item.path.clone(),
                    reason: reason.to_string(),
                });
            }
        };

        let is_pid_active =
            |pid: u32| -> bool { live_pids.contains(&pid) || inspector.is_process_alive(pid) };

        let mut active: Vec<u32> = item
            .active_pids
            .iter()
            .copied()
            .filter(|&pid| is_pid_active(pid))
            .collect();

        if let Some(ProjectActivityStatus::Active { pids }) = &item.activity {
            for &pid in pids {
                if is_pid_active(pid) && !active.contains(&pid) {
                    active.push(pid);
                }
            }
        }

        if !item.guard_process_names.is_empty() {
            for pid in matching_process_pids(live_procs, &item.guard_process_names) {
                if !active.contains(&pid) {
                    active.push(pid);
                }
            }
        }

        if !active.is_empty() {
            active.sort_unstable();
            active.dedup();
            return Err(SafetyError::ActiveProcess {
                path: item.path.clone(),
                pids: active,
            });
        }

        Ok(())
    }

    /// Checks companion `<db>-wal` and `<db>-shm` files alongside `db_path`.
    ///
    /// When `!allow_active` and `<db>-wal` exists with non-zero size and was modified recently
    /// (within 5 seconds, or its companion `<db>-shm` was modified within 5 seconds), returns
    /// [`SafetyError::SqliteWalActive`] so the database is skipped safely instead of being vacuumed
    /// or pruned mid-transaction.
    pub fn check_sqlite_wal_in_use(
        &self,
        db_path: &Path,
        allow_active: bool,
    ) -> Result<(), SafetyError> {
        if allow_active {
            return Ok(());
        }
        const WAL_ACTIVE_WINDOW: Duration = Duration::from_secs(5);

        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = PathBuf::from(wal_os);

        let Ok(wal_meta) = std::fs::symlink_metadata(&wal_path) else {
            return Ok(());
        };
        if wal_meta.len() == 0 {
            return Ok(());
        }

        let mut shm_os = db_path.as_os_str().to_os_string();
        shm_os.push("-shm");
        let shm_path = PathBuf::from(shm_os);

        let now = std::time::SystemTime::now();
        let is_recent = |meta: &std::fs::Metadata| -> bool {
            meta.modified().ok().is_some_and(|mtime| {
                now.duration_since(mtime)
                    .map_or(true, |age| age <= WAL_ACTIVE_WINDOW)
            })
        };

        let wal_recent = is_recent(&wal_meta);
        let shm_recent = std::fs::symlink_metadata(&shm_path)
            .ok()
            .is_some_and(|m| is_recent(&m));

        if wal_recent || shm_recent {
            return Err(SafetyError::SqliteWalActive {
                path: db_path.to_path_buf(),
                wal_path,
            });
        }

        Ok(())
    }

    pub(super) fn active_skip_reason(
        &self,
        item: &CleanItem,
        inspector: &dyn ProcessInspector,
        allow_active: bool,
        proc_snapshot: &BatchProcessSnapshot,
    ) -> Option<String> {
        match self.check_active_process_with_snapshot(item, inspector, allow_active, proc_snapshot)
        {
            Ok(()) => None,
            Err(SafetyError::ActiveProcess { pids, .. }) => {
                Some(format!("Active process running (PIDs: {pids:?})"))
            }
            Err(SafetyError::ProcessProbeInconclusive { .. }) => {
                Some("Process probe inconclusive (fail-closed)".to_string())
            }
            Err(other) => Some(other.to_string()),
        }
    }

    /// Inspects staged Collector Basket items for both non-overridable hard-floor blocks
    /// (OS/home/ancestors/credentials/mountpoints/swapfiles/read-only filesystems/escaping symlinks)
    /// and overridable nested `.git` / `.env*` project markers prior to confirmation.
    pub fn inspect_basket_item_risks(
        &self,
        items: &[BasketItem],
        cancel: &CancellationToken,
    ) -> Result<Vec<BasketItemRiskReport>, BroomieError> {
        let active_swaps = load_active_linux_swapfiles();
        let mut reports = Vec::with_capacity(items.len());
        for item in items {
            if cancel.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            reports.push(self.inspect_single_basket_item(item, &active_swaps, cancel)?);
        }
        Ok(reports)
    }

    fn inspect_single_basket_item(
        &self,
        item: &BasketItem,
        active_swaps: &HashSet<PathBuf>,
        cancel: &CancellationToken,
    ) -> Result<BasketItemRiskReport, BroomieError> {
        let mut report = BasketItemRiskReport {
            path: item.path.clone(),
            hard_blocked_reason: None,
            nested_git_samples: Vec::new(),
            nested_git_count: 0,
            nested_env_samples: Vec::new(),
            nested_env_count: 0,
            scan_truncated: false,
            is_cloud_placeholder: false,
            cloud_provider: None,
        };

        if let Err(err) = self.validate_basket_hard_floor_with_swaps(&item.path, active_swaps) {
            report.hard_blocked_reason = Some(err.to_string());
            return Ok(report);
        }

        let clean_target = normalize_leaf_target(&item.path);
        let meta = match std::fs::symlink_metadata(&clean_target) {
            Ok(m) => m,
            Err(err) if is_not_found_io_err(&err) => return Ok(report),
            Err(_) => return Ok(report),
        };
        if !is_link_like(&meta) && self.is_cloud_placeholder_metadata_path(&clean_target, &meta) {
            report.is_cloud_placeholder = true;
            report.cloud_provider = broomie_platform::detect_cloud_provider_for_path(&clean_target)
                .map(|p| p.display_name().to_string());
        }
        if is_link_like(&meta) || !meta.file_type().is_dir() {
            return Ok(report);
        }

        let marker_policy = DescendantExemptionPolicy {
            allow_ephemeral_git: true,
            allow_ephemeral_env: true,
            allow_package_cache_env: true,
            allow_user_confirmed_project_markers: true,
        };
        let _whitelist_scope = self.whitelist_scope();

        #[cfg(unix)]
        {
            self.inspect_basket_dir_unix(
                &clean_target,
                marker_policy,
                active_swaps,
                cancel,
                &mut report,
            )?;
        }
        #[cfg(not(unix))]
        {
            self.inspect_basket_dir_fallback(
                &clean_target,
                marker_policy,
                active_swaps,
                cancel,
                &mut report,
            )?;
        }

        Ok(report)
    }

    #[cfg(unix)]
    fn inspect_basket_dir_unix(
        &self,
        clean_root: &Path,
        marker_policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
        cancel: &CancellationToken,
        report: &mut BasketItemRiskReport,
    ) -> Result<(), BroomieError> {
        use std::ffi::{CString, OsStr};
        use std::os::fd::AsFd;
        use std::os::unix::ffi::OsStrExt;

        use nix::dir::Dir;
        use nix::errno::Errno;
        use nix::fcntl::{AtFlags, OFlag, readlinkat};
        use nix::sys::stat::{Mode, SFlag, fstat, fstatat};

        struct BasketDirFrame {
            dir: Dir,
            dev: u64,
            pending_subdirs: Vec<CString>,
            pushed_component: bool,
        }

        let open_dir_flags =
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let mut root_dir = match Dir::open(clean_root, open_dir_flags, Mode::empty()) {
            Ok(d) => d,
            Err(Errno::ENOENT) => return Ok(()),
            Err(err) => {
                report.hard_blocked_reason = Some(
                    SafetyError::Io {
                        path: clean_root.to_path_buf(),
                        source: std::io::Error::from(err),
                    }
                    .to_string(),
                );
                return Ok(());
            }
        };

        let canon_clean_root = canonicalize_or_lexical(clean_root);
        let mut dir_path = canon_clean_root.clone();
        let mut seen: usize = 0;
        let mut names_buf: Vec<u8> = Vec::new();
        let mut name_ranges: Vec<(usize, usize, Option<nix::dir::Type>)> = Vec::new();

        let mut inspect_dir_entries =
            |dir: &mut Dir,
             cur_path: &mut PathBuf,
             report: &mut BasketItemRiskReport|
             -> Result<Option<(u64, Vec<CString>)>, BroomieError> {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                if broomie_platform::is_fd_read_only_filesystem(dir.as_fd()) {
                    report.hard_blocked_reason = Some(
                        SafetyError::ProtectedPath {
                            path: cur_path.clone(),
                            reason: "target resides on a read-only filesystem".to_string(),
                        }
                        .to_string(),
                    );
                    return Ok(None);
                }
                let dir_stat = match fstat(dir.as_fd()) {
                    Ok(s) => s,
                    Err(err) => {
                        report.hard_blocked_reason = Some(
                            SafetyError::Io {
                                path: cur_path.clone(),
                                source: std::io::Error::from(err),
                            }
                            .to_string(),
                        );
                        return Ok(None);
                    }
                };
                if let Err(err) =
                    collect_dir_entry_cstrs_into(dir, cur_path, &mut names_buf, &mut name_ranges)
                {
                    report.hard_blocked_reason = Some(err.to_string());
                    return Ok(None);
                }

                let mut pending_subdirs: Vec<CString> = Vec::new();
                for &(start, end, _d_type) in &name_ranges {
                    if cancel.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }
                    seen += 1;
                    if seen > MAX_BASKET_INSPECT_ENTRIES {
                        report.scan_truncated = true;
                        return Ok(None);
                    }

                    let Ok(name_cstr) = std::ffi::CStr::from_bytes_with_nul(&names_buf[start..end])
                    else {
                        continue;
                    };
                    let child_name_os = OsStr::from_bytes(name_cstr.to_bytes());
                    let st = match fstatat(dir.as_fd(), name_cstr, AtFlags::AT_SYMLINK_NOFOLLOW) {
                        Ok(st) => st,
                        Err(Errno::ENOENT) => continue,
                        Err(err) => {
                            cur_path.push(child_name_os);
                            report.hard_blocked_reason = Some(
                                SafetyError::Io {
                                    path: cur_path.clone(),
                                    source: std::io::Error::from(err),
                                }
                                .to_string(),
                            );
                            cur_path.pop();
                            return Ok(None);
                        }
                    };
                    let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;

                    cur_path.push(child_name_os);
                    let child_name_raw = child_name_os.to_string_lossy();
                    let child_name = child_name_raw.as_ref();

                    if self.is_whitelisted_descendant(cur_path) {
                        report.hard_blocked_reason = Some(
                            SafetyError::ProtectedPath {
                                path: cur_path.clone(),
                                reason: "nested entry matches user whitelist entry".to_string(),
                            }
                            .to_string(),
                        );
                        cur_path.pop();
                        return Ok(None);
                    }

                    if kind == SFlag::S_IFLNK {
                        if is_protected_credential_component_name(child_name)
                            || is_active_swapfile(cur_path, active_swaps)
                        {
                            let reason = if is_active_swapfile(cur_path, active_swaps) {
                                "target is or contains an active swapfile"
                            } else {
                                "hard-protected credential or system path encountered inside staged folder"
                            };
                            report.hard_blocked_reason = Some(
                                SafetyError::ProtectedPath {
                                    path: cur_path.clone(),
                                    reason: reason.to_string(),
                                }
                                .to_string(),
                            );
                            cur_path.pop();
                            return Ok(None);
                        }
                        let raw_target = match readlinkat(dir.as_fd(), name_cstr) {
                            Ok(t) => t,
                            Err(Errno::ENOENT) => {
                                cur_path.pop();
                                continue;
                            }
                            Err(err) => {
                                report.hard_blocked_reason = Some(
                                    SafetyError::Io {
                                        path: cur_path.clone(),
                                        source: std::io::Error::from(err),
                                    }
                                    .to_string(),
                                );
                                cur_path.pop();
                                return Ok(None);
                            }
                        };
                        if let Err(err) = self.validate_nested_symlink_with_raw(
                            cur_path,
                            Some(PathBuf::from(raw_target)),
                            marker_policy,
                            Some(&canon_clean_root),
                            active_swaps,
                        ) {
                            report.hard_blocked_reason = Some(err.to_string());
                            cur_path.pop();
                            return Ok(None);
                        }
                        record_basket_marker(child_name, cur_path, report);
                    } else {
                        if is_protected_credential_component_name(child_name)
                            || is_active_swapfile_lexical(cur_path, active_swaps)
                            || self.is_protected_path_lexical_with_policy(cur_path, marker_policy)
                        {
                            let reason = if is_active_swapfile_lexical(cur_path, active_swaps) {
                                "target is or contains an active swapfile"
                            } else {
                                "hard-protected credential or system path encountered inside staged folder"
                            };
                            report.hard_blocked_reason = Some(
                                SafetyError::ProtectedPath {
                                    path: cur_path.clone(),
                                    reason: reason.to_string(),
                                }
                                .to_string(),
                            );
                            cur_path.pop();
                            return Ok(None);
                        }

                        if kind == SFlag::S_IFDIR {
                            #[allow(clippy::unnecessary_cast)]
                            if (st.st_dev as u64) != (dir_stat.st_dev as u64) {
                                report.hard_blocked_reason = Some(
                                SafetyError::ProtectedPath {
                                    path: cur_path.clone(),
                                    reason:
                                        "cross-mount filesystem boundary encountered inside staged folder"
                                            .to_string(),
                                }
                                .to_string(),
                            );
                                cur_path.pop();
                                return Ok(None);
                            }
                            record_basket_marker(child_name, cur_path, report);
                            pending_subdirs.push(name_cstr.to_owned());
                        } else {
                            record_basket_marker(child_name, cur_path, report);
                        }
                    }
                    cur_path.pop();
                }

                #[allow(clippy::unnecessary_cast)]
                Ok(Some((dir_stat.st_dev as u64, pending_subdirs)))
            };

        let Some((root_dev, root_subdirs)) =
            inspect_dir_entries(&mut root_dir, &mut dir_path, report)?
        else {
            return Ok(());
        };
        if root_subdirs.is_empty() {
            return Ok(());
        }

        // Depth-first frame stack bounds simultaneously open directory FDs to O(depth),
        // never opening sibling subdirectories at the same time.
        let mut frames: Vec<BasketDirFrame> = vec![BasketDirFrame {
            dir: root_dir,
            dev: root_dev,
            pending_subdirs: root_subdirs,
            pushed_component: false,
        }];

        while let Some(top) = frames.last_mut() {
            let Some(sub_cstr) = top.pending_subdirs.pop() else {
                let finished = frames.pop();
                if finished.is_some_and(|f| f.pushed_component) {
                    dir_path.pop();
                }
                continue;
            };
            if cancel.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            let sub_os = OsStr::from_bytes(sub_cstr.as_bytes());
            dir_path.push(sub_os);

            let mut sub_dir = match Dir::openat(
                top.dir.as_fd(),
                sub_cstr.as_c_str(),
                open_dir_flags,
                Mode::empty(),
            ) {
                Ok(d) => d,
                Err(Errno::ENOENT) => {
                    dir_path.pop();
                    continue;
                }
                Err(err) => {
                    report.hard_blocked_reason = Some(
                        SafetyError::Io {
                            path: dir_path.clone(),
                            source: std::io::Error::from(err),
                        }
                        .to_string(),
                    );
                    return Ok(());
                }
            };

            let sub_stat = match fstat(sub_dir.as_fd()) {
                Ok(s) => s,
                Err(err) => {
                    report.hard_blocked_reason = Some(
                        SafetyError::Io {
                            path: dir_path.clone(),
                            source: std::io::Error::from(err),
                        }
                        .to_string(),
                    );
                    return Ok(());
                }
            };
            #[allow(clippy::unnecessary_cast)]
            if (sub_stat.st_dev as u64) != top.dev {
                report.hard_blocked_reason = Some(
                    SafetyError::ProtectedPath {
                        path: dir_path.clone(),
                        reason: "cross-mount filesystem boundary encountered inside staged folder"
                            .to_string(),
                    }
                    .to_string(),
                );
                return Ok(());
            }

            let Some((sub_dev, sub_subdirs)) =
                inspect_dir_entries(&mut sub_dir, &mut dir_path, report)?
            else {
                return Ok(());
            };
            if sub_subdirs.is_empty() {
                // Leaf directory: close `sub_dir` immediately without pushing onto `frames`.
                dir_path.pop();
            } else {
                frames.push(BasketDirFrame {
                    dir: sub_dir,
                    dev: sub_dev,
                    pending_subdirs: sub_subdirs,
                    pushed_component: true,
                });
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn inspect_basket_dir_fallback(
        &self,
        clean_root: &Path,
        marker_policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
        cancel: &CancellationToken,
        report: &mut BasketItemRiskReport,
    ) -> Result<(), BroomieError> {
        let mut stack: Vec<PathBuf> = vec![clean_root.to_path_buf()];
        let mut seen: usize = 0;

        while let Some(dir_path) = stack.pop() {
            if cancel.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            if broomie_platform::is_read_only_filesystem(&dir_path) {
                report.hard_blocked_reason = Some(
                    SafetyError::ProtectedPath {
                        path: dir_path,
                        reason: "target resides on a read-only filesystem".to_string(),
                    }
                    .to_string(),
                );
                return Ok(());
            }
            let entries = match std::fs::read_dir(&dir_path) {
                Ok(entries) => entries,
                Err(source) => {
                    if handle_basket_dir_io_err(&dir_path, source, report) {
                        continue;
                    }
                    return Ok(());
                }
            };
            for entry_res in entries {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                seen += 1;
                if seen > MAX_BASKET_INSPECT_ENTRIES {
                    report.scan_truncated = true;
                    return Ok(());
                }
                let entry = match entry_res {
                    Ok(entry) => entry,
                    Err(source) => {
                        if handle_basket_dir_io_err(&dir_path, source, report) {
                            continue;
                        }
                        return Ok(());
                    }
                };
                let child_path = entry.path();
                let raw_name = entry.file_name().to_string_lossy().into_owned();
                let child_name = if cfg!(windows) {
                    raw_name.trim_end_matches(['.', ' '])
                } else {
                    raw_name.as_str()
                };
                if is_protected_credential_component_name(child_name)
                    || is_active_swapfile(&child_path, active_swaps)
                    || self.is_protected_path_with_policy(&child_path, marker_policy)
                {
                    report.hard_blocked_reason = Some(
                        SafetyError::ProtectedPath {
                            path: child_path,
                            reason:
                                "hard-protected credential or system path encountered inside staged folder"
                                    .to_string(),
                        }
                        .to_string(),
                    );
                    return Ok(());
                }
                let meta = match std::fs::symlink_metadata(&child_path) {
                    Ok(meta) => meta,
                    Err(source) if is_not_found_io_err(&source) => continue,
                    Err(source) => {
                        report.hard_blocked_reason = Some(
                            SafetyError::Io {
                                path: child_path,
                                source,
                            }
                            .to_string(),
                        );
                        return Ok(());
                    }
                };
                if self.is_whitelisted_descendant(&child_path) {
                    report.hard_blocked_reason = Some(
                        SafetyError::ProtectedPath {
                            path: child_path,
                            reason: "nested entry matches user whitelist entry".to_string(),
                        }
                        .to_string(),
                    );
                    return Ok(());
                }
                if is_link_like(&meta) {
                    if let Err(err) = self.validate_nested_symlink_with_raw(
                        &child_path,
                        None,
                        marker_policy,
                        Some(clean_root),
                        active_swaps,
                    ) {
                        report.hard_blocked_reason = Some(err.to_string());
                        return Ok(());
                    }
                    record_basket_marker(child_name, &child_path, report);
                } else if meta.file_type().is_dir() {
                    if is_mountpoint_boundary(&child_path, &meta) {
                        report.hard_blocked_reason = Some(
                            SafetyError::ProtectedPath {
                                path: child_path,
                                reason:
                                    "cross-mount filesystem boundary encountered inside staged folder"
                                        .to_string(),
                            }
                            .to_string(),
                        );
                        return Ok(());
                    }
                    record_basket_marker(child_name, &child_path, report);
                    stack.push(child_path);
                } else {
                    record_basket_marker(child_name, &child_path, report);
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_cloud_dehydrate_target(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
    ) -> Result<(), SafetyError> {
        let meta = std::fs::symlink_metadata(target).map_err(|source| SafetyError::Io {
            path: target.to_path_buf(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            let resolved = resolve_symlink_target(target).unwrap_or_else(|_| target.to_path_buf());
            return Err(SafetyError::SymlinkEscape {
                path: target.to_path_buf(),
                target: resolved,
                allowed_root: allowed_root.unwrap_or(target).to_path_buf(),
            });
        }
        if !meta.is_file() {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "cloud dehydration requires a regular file".to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn validate_dir_descendants_safe(
        &self,
        dir: &Path,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        let _whitelist_scope = self.whitelist_scope();
        #[cfg(unix)]
        {
            use nix::fcntl::{OFlag, open};
            use nix::sys::stat::Mode;

            let opened = open(
                dir,
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| SafetyError::Io {
                path: dir.to_path_buf(),
                source: std::io::Error::from(err),
            })?;
            let dir_display = canonicalize_with_existing_prefix(dir);
            let root_canon = cleanup_root.map(canonicalize_or_lexical);
            self.validate_dir_descendants_safe_unix(
                opened,
                &dir_display,
                policy,
                root_canon.as_deref(),
                active_swaps,
            )
        }
        #[cfg(not(unix))]
        {
            self.validate_dir_descendants_safe_fallback_with_hint(
                dir,
                policy,
                cleanup_root,
                active_swaps,
            )
            .map(|_| ())
        }
    }

    #[cfg(not(unix))]
    pub(super) fn validate_dir_descendants_safe_fallback_with_hint(
        &self,
        dir: &Path,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<bool, SafetyError> {
        let _whitelist_scope = self.whitelist_scope();
        if broomie_platform::is_read_only_filesystem(dir) {
            return Err(SafetyError::ProtectedPath {
                path: dir.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        let dir_meta = std::fs::symlink_metadata(dir).map_err(|source| SafetyError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        if is_link_like(&dir_meta) || !dir_meta.file_type().is_dir() {
            return Err(SafetyError::InvalidPath {
                path: dir.to_path_buf(),
                reason: "cleanup target descendant changed to non-directory during validation"
                    .to_string(),
            });
        }
        if self.is_protected_path_with_policy(dir, policy) {
            return Err(SafetyError::ProtectedPath {
                path: dir.to_path_buf(),
                reason: "protected entry encountered inside cleanup target".to_string(),
            });
        }
        #[cfg(windows)]
        let top_volume = windows_volume_root(dir);
        #[cfg(not(windows))]
        let top_volume: Option<String> = None;

        let whitelist_arc = self.whitelist_snapshot_arc();
        let ctx = FallbackDirWalkCtx {
            policy,
            cleanup_root,
            active_swaps,
            top_volume: top_volume.as_deref(),
            has_whitelist: !whitelist_arc.is_empty(),
            may_match_roots: self.may_contain_protected_roots(dir, active_swaps),
            whitelist_arc,
        };
        let mut has_readonly = dir_meta.permissions().readonly();
        has_readonly |= self.validate_dir_descendants_fallback_inner(dir, &ctx)?;
        Ok(has_readonly)
    }

    #[cfg(not(unix))]
    fn validate_dir_descendants_fallback_inner(
        &self,
        dir: &Path,
        ctx: &FallbackDirWalkCtx<'_>,
    ) -> Result<bool, SafetyError> {
        use rayon::prelude::*;

        let mut has_readonly = false;
        let entries = std::fs::read_dir(dir).map_err(|source| SafetyError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let mut subdirs: Vec<PathBuf> = Vec::new();

        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(source) if is_not_found_io_err(&source) => continue,
                Err(source) => {
                    return Err(SafetyError::Io {
                        path: dir.to_path_buf(),
                        source,
                    });
                }
            };
            let child = entry.path();
            if ctx.may_match_roots && is_active_swapfile(&child, ctx.active_swaps) {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "active swapfile encountered inside cleanup target".to_string(),
                });
            }
            let file_name = entry.file_name();
            let is_protected = if ctx.may_match_roots {
                self.is_protected_path_lexical_check(&child, ctx.policy)
            } else {
                self.is_protected_descendant_leaf_lexical(&file_name, &child, ctx.policy)
            };
            if is_protected {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "protected entry encountered inside cleanup target".to_string(),
                });
            }
            if ctx.has_whitelist && self.is_whitelisted_descendant(&child) {
                return Err(SafetyError::ProtectedPath {
                    path: child,
                    reason: "descendant matches user whitelist entry in <config_dir>/whitelist"
                        .to_string(),
                });
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(source) if is_not_found_io_err(&source) => continue,
                Err(_) => match std::fs::symlink_metadata(&child) {
                    Ok(m) => m,
                    Err(source) if is_not_found_io_err(&source) => continue,
                    Err(source) => {
                        return Err(SafetyError::Io {
                            path: child,
                            source,
                        });
                    }
                },
            };
            if is_link_like(&meta) {
                if let Err(err) = self.validate_nested_symlink_with_raw(
                    &child,
                    None,
                    ctx.policy,
                    ctx.cleanup_root,
                    ctx.active_swaps,
                ) && !is_not_found_safety_error(&err)
                {
                    return Err(err);
                }
            } else if meta.file_type().is_dir() {
                // Only inspect volume root on anomalies (when top dir may overlap protected roots
                // or non-Windows fallback platforms). On Windows NTFS, mounted volumes are always
                // `FILE_ATTRIBUTE_REPARSE_POINT` caught by `is_link_like(&meta)` above.
                #[cfg(windows)]
                if ctx.may_match_roots
                    && let Some(top_vol) = ctx.top_volume
                    && windows_volume_root(&child)
                        .is_some_and(|child_vol| !child_vol.eq_ignore_ascii_case(top_vol))
                {
                    return Err(SafetyError::ProtectedPath {
                        path: child,
                        reason: "cross-mount filesystem boundary encountered during validation"
                            .to_string(),
                    });
                }
                if meta.permissions().readonly() {
                    has_readonly = true;
                }
                subdirs.push(child);
            } else if meta.file_type().is_file() && meta.permissions().readonly() {
                has_readonly = true;
            }
        }

        if subdirs.len() >= 2 {
            let sub_ro = run_in_safety_pool(|| {
                subdirs
                    .par_iter()
                    .try_fold(
                        || false,
                        |acc, subdir| -> Result<bool, SafetyError> {
                            let _wl = self.whitelist_scope_with_arc(std::sync::Arc::clone(
                                &ctx.whitelist_arc,
                            ));
                            match self.validate_dir_descendants_fallback_inner(subdir, ctx) {
                                Ok(ro) => Ok(acc | ro),
                                Err(err) if is_not_found_safety_error(&err) => Ok(acc),
                                Err(err) => Err(err),
                            }
                        },
                    )
                    .try_reduce(|| false, |a, b| Ok(a | b))
            })?;
            has_readonly |= sub_ro;
        } else {
            for subdir in &subdirs {
                match self.validate_dir_descendants_fallback_inner(subdir, ctx) {
                    Ok(ro) => has_readonly |= ro,
                    Err(err) if is_not_found_safety_error(&err) => {}
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(has_readonly)
    }

    #[cfg(unix)]
    pub(super) fn open_validated_unix_target_parent(
        &self,
        target: &Path,
        clean_target: &Path,
        allowed_root: Option<&Path>,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<
        (
            nix::dir::Dir,
            nix::sys::stat::FileStat,
            std::ffi::OsString,
            PathBuf,
        ),
        SafetyError,
    > {
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt;

        use nix::dir::Dir;
        use nix::fcntl::OFlag;
        use nix::sys::stat::{Mode, fstat};

        let Some(file_name) = clean_target.file_name() else {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "target has no file name".to_string(),
            });
        };
        let parent_path = clean_target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_parent =
            std::fs::canonicalize(parent_path).map_err(|source| SafetyError::Io {
                path: parent_path.to_path_buf(),
                source,
            })?;
        let resolved_leaf = canon_parent.join(file_name);
        if let Some(root) = allowed_root {
            let canon_root = canonicalize_or_lexical(root);
            if !canonical_path_within(&resolved_leaf, &canon_root) {
                return Err(SafetyError::SymlinkEscape {
                    path: target.to_path_buf(),
                    target: resolved_leaf,
                    allowed_root: canon_root,
                });
            }
        }
        if self.is_protected_path_lexical_with_policy(&resolved_leaf, policy) {
            return Err(SafetyError::ProtectedPath {
                path: resolved_leaf,
                reason: "target resolves into a protected path".to_string(),
            });
        }
        if is_active_swapfile(&resolved_leaf, active_swaps) {
            return Err(SafetyError::ProtectedPath {
                path: resolved_leaf,
                reason: "target resolves into an active swapfile".to_string(),
            });
        }
        let parent_meta =
            std::fs::symlink_metadata(&canon_parent).map_err(|source| SafetyError::Io {
                path: canon_parent.clone(),
                source,
            })?;
        if parent_meta.file_type().is_symlink() {
            return Err(SafetyError::SymlinkEscape {
                path: target.to_path_buf(),
                target: resolve_symlink_target(&canon_parent).unwrap_or(canon_parent),
                allowed_root: allowed_root.unwrap_or(parent_path).to_path_buf(),
            });
        }
        let parent_dir = Dir::open(
            &canon_parent,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| SafetyError::Io {
            path: target.to_path_buf(),
            source: std::io::Error::from(err),
        })?;
        let parent_stat = fstat(parent_dir.as_fd()).map_err(|err| SafetyError::Io {
            path: canon_parent,
            source: std::io::Error::from(err),
        })?;
        #[allow(clippy::unnecessary_cast)]
        let dev_mismatch = (parent_stat.st_dev as u64) != parent_meta.dev()
            || (parent_stat.st_ino as u64) != parent_meta.ino();
        if dev_mismatch {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "parent directory changed during open (possible symlink/mount TOCTOU)"
                    .to_string(),
            });
        }
        if broomie_platform::is_fd_read_only_filesystem(parent_dir.as_fd()) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        Ok((
            parent_dir,
            parent_stat,
            file_name.to_os_string(),
            resolved_leaf,
        ))
    }

    #[cfg(unix)]
    pub(super) fn validate_and_relax_readonly_for_trash_unix(
        &self,
        target: &Path,
        clean_target: &Path,
        allowed_root: Option<&Path>,
        policy: DescendantExemptionPolicy,
        active_swaps: &HashSet<PathBuf>,
        expected_meta: &std::fs::Metadata,
    ) -> Result<(), SafetyError> {
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt;

        use nix::dir::Dir;
        use nix::fcntl::{OFlag, openat};
        use nix::sys::stat::{Mode, fstat};

        let (parent_dir, parent_stat, file_name, resolved_leaf) = self
            .open_validated_unix_target_parent(
                target,
                clean_target,
                allowed_root,
                policy,
                active_swaps,
            )?;

        let open_flags =
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let validate_dir = openat(
            parent_dir.as_fd(),
            file_name.as_os_str(),
            open_flags,
            Mode::empty(),
        )
        .map_err(|err| SafetyError::Io {
            path: target.to_path_buf(),
            source: std::io::Error::from(err),
        })?;
        let validate_stat = fstat(validate_dir.as_fd()).map_err(|err| SafetyError::Io {
            path: target.to_path_buf(),
            source: std::io::Error::from(err),
        })?;
        #[allow(clippy::unnecessary_cast)]
        if (validate_stat.st_dev as u64) != expected_meta.dev()
            || (validate_stat.st_ino as u64) != expected_meta.ino()
        {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "target directory changed during validation".to_string(),
            });
        }
        #[allow(clippy::unnecessary_cast)]
        if (validate_stat.st_dev as u64) != (parent_stat.st_dev as u64) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is an active filesystem mountpoint".to_string(),
            });
        }

        let cancel = CancellationToken::new();
        let whitelist_arc = self.whitelist_snapshot_arc();
        let walk = UnixDirWalkCtx {
            policy,
            cleanup_root: Some(&resolved_leaf),
            active_swaps,
            shred: false,
            stat_readonly_leaves: true,
            has_whitelist: !whitelist_arc.is_empty(),
            may_match_roots: self.may_contain_protected_roots(&resolved_leaf, active_swaps),
            cancel: &cancel,
            whitelist_arc,
        };
        let mut walk_buf = resolved_leaf.clone();
        let validated = self.validate_dir_descendants_unix_inner(
            validate_dir,
            &mut walk_buf,
            &walk,
            true,
            true,
        )?;

        if validated.needs_writable || validated.has_readonly_subtree {
            let relax_dir = Dir::openat(
                parent_dir.as_fd(),
                file_name.as_os_str(),
                open_flags,
                Mode::empty(),
            )
            .map_err(|err| SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(err),
            })?;
            walk_buf.clone_from(&resolved_leaf);
            #[allow(clippy::unnecessary_cast)]
            relax_readonly_validated_dir_unix(
                relax_dir,
                &mut walk_buf,
                &validated,
                validate_stat.st_dev as u64,
                validate_stat.st_ino as u64,
            )?;
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(super) fn relax_readonly_regular_file_for_trash_unix(
        &self,
        target: &Path,
        clean_target: &Path,
        allowed_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
        expected_meta: &std::fs::Metadata,
    ) -> Result<(), SafetyError> {
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt;

        use nix::errno::Errno;
        use nix::fcntl::{OFlag, openat};
        use nix::sys::stat::{Mode, SFlag, fstat};

        let mode_bits = expected_meta.mode();
        if (mode_bits & 0o200) != 0 || expected_meta.nlink() > 1 {
            return Ok(());
        }

        let (parent_dir, _, file_name, _) = self.open_validated_unix_target_parent(
            target,
            clean_target,
            allowed_root,
            DescendantExemptionPolicy::default(),
            active_swaps,
        )?;

        match openat(
            parent_dir.as_fd(),
            file_name.as_os_str(),
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let file = std::fs::File::from(fd);
                let st = fstat(file.as_fd()).map_err(|err| SafetyError::Io {
                    path: target.to_path_buf(),
                    source: std::io::Error::from(err),
                })?;
                let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;
                #[allow(clippy::unnecessary_cast)]
                if kind != SFlag::S_IFREG
                    || (st.st_dev as u64) != expected_meta.dev()
                    || (st.st_ino as u64) != expected_meta.ino()
                {
                    return Err(SafetyError::InvalidPath {
                        path: target.to_path_buf(),
                        reason: "file changed between validation and trash".to_string(),
                    });
                }
                #[allow(clippy::unnecessary_cast)]
                if (st.st_nlink as u64) <= 1 {
                    let _ = ensure_fd_user_writable_unix(file.as_fd(), clean_target)?;
                }
                Ok(())
            }
            Err(Errno::ELOOP) => Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "target changed to symlink before trash".to_string(),
            }),
            Err(Errno::EACCES | Errno::EPERM) if (mode_bits & 0o400) == 0 => Ok(()),
            Err(err) => Err(SafetyError::Io {
                path: target.to_path_buf(),
                source: std::io::Error::from(err),
            }),
        }
    }

    pub(super) fn may_contain_protected_roots(
        &self,
        dir_path: &Path,
        active_swaps: &HashSet<PathBuf>,
    ) -> bool {
        let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
        let dir_slash = normalize_slashes_lower(dir_path);
        if self
            .exact_protected
            .iter()
            .chain(self.prefix_protected.iter())
            .chain(active_swaps.iter())
            .any(|prot| cand_is_ancestor_of(dir_path, &dir_slash, prot, case_insensitive))
        {
            return true;
        }
        if case_insensitive || !dir_path.starts_with("/") {
            for win_prefix in &self.win_prefix_protected {
                if win_prefix == &dir_slash
                    || win_prefix
                        .strip_prefix(&dir_slash)
                        .is_some_and(|rest| rest.starts_with('/'))
                {
                    return true;
                }
            }
            if case_insensitive {
                for home_lower in std::iter::once(self.home_norm_lower.as_str())
                    .chain(self.canon_home_norm_lower.as_deref())
                {
                    if home_lower == dir_slash
                        || home_lower
                            .strip_prefix(&dir_slash)
                            .is_some_and(|rest| rest.starts_with('/'))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub(super) fn is_protected_descendant_leaf_lexical(
        &self,
        child_name: &std::ffi::OsStr,
        child_path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        let raw = child_name.to_string_lossy();
        let seg = if cfg!(windows) {
            raw.trim_end_matches(['.', ' '])
        } else {
            raw.as_ref()
        };
        if is_protected_credential_component_name(seg) {
            return true;
        }
        if seg.eq_ignore_ascii_case(".git") {
            if policy.allow_user_confirmed_project_markers {
                return false;
            }
            if !policy.allow_ephemeral_git {
                return true;
            }
            return self.matches_protected_components(child_path, policy);
        }
        if is_protected_env_component_name(seg) {
            if policy.allow_user_confirmed_project_markers {
                return false;
            }
            if !policy.allow_ephemeral_env && !policy.allow_package_cache_env {
                return true;
            }
            return self.matches_protected_components(child_path, policy);
        }
        false
    }

    #[cfg(unix)]
    pub(super) fn validate_dir_descendants_safe_unix(
        &self,
        dir_fd: std::os::fd::OwnedFd,
        dir_path: &Path,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        let cancel = CancellationToken::new();
        let whitelist_arc = self.whitelist_snapshot_arc();
        let walk = UnixDirWalkCtx {
            policy,
            cleanup_root,
            active_swaps,
            shred: false,
            stat_readonly_leaves: false,
            has_whitelist: !whitelist_arc.is_empty(),
            may_match_roots: self.may_contain_protected_roots(dir_path, active_swaps),
            cancel: &cancel,
            whitelist_arc,
        };
        if self.is_protected_path_lexical_with_policy(dir_path, policy) {
            return Err(SafetyError::ProtectedPath {
                path: dir_path.to_path_buf(),
                reason: "protected entry encountered inside cleanup target".to_string(),
            });
        }
        let mut child_buf = dir_path.to_path_buf();
        let _ =
            self.validate_dir_descendants_unix_inner(dir_fd, &mut child_buf, &walk, false, true)?;
        Ok(())
    }

    #[cfg(unix)]
    pub(super) fn validate_dir_descendants_unix_inner(
        &self,
        dir_fd: std::os::fd::OwnedFd,
        dir_buf: &mut PathBuf,
        walk: &UnixDirWalkCtx<'_>,
        build_tree: bool,
        check_rofs: bool,
    ) -> Result<ValidatedDir, SafetyError> {
        use std::ffi::OsStr;
        use std::os::fd::AsFd;
        use std::os::unix::ffi::OsStrExt;

        use nix::dir::Type;
        use nix::errno::Errno;
        use nix::fcntl::{AtFlags, OFlag, openat, readlinkat};
        use nix::sys::stat::{Mode, SFlag, fstat, fstatat};
        use rayon::prelude::*;

        if walk.cancel.is_cancelled() {
            return Err(SafetyError::Io {
                path: dir_buf.clone(),
                source: std::io::Error::from(std::io::ErrorKind::Interrupted),
            });
        }
        if check_rofs && broomie_platform::is_fd_read_only_filesystem(dir_fd.as_fd()) {
            return Err(SafetyError::ProtectedPath {
                path: dir_buf.clone(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }
        let dir_stat = fstat(dir_fd.as_fd()).map_err(|err| SafetyError::Io {
            path: dir_buf.clone(),
            source: std::io::Error::from(err),
        })?;

        let mut names_buf: Vec<u8> = Vec::new();
        let mut name_entries: Vec<(usize, usize, Option<Type>)> = Vec::new();
        collect_dir_entry_cstrs_from_fd(&dir_fd, dir_buf, &mut names_buf, &mut name_entries)?;

        let mut validated = ValidatedDir {
            needs_writable: !Mode::from_bits_truncate(dir_stat.st_mode).contains(Mode::S_IWUSR),
            ..ValidatedDir::default()
        };
        let mut pending_subdirs: Vec<(usize, usize)> = Vec::new();

        for &(start, end, d_type) in &name_entries {
            if walk.cancel.is_cancelled() {
                return Err(SafetyError::Io {
                    path: dir_buf.clone(),
                    source: std::io::Error::from(std::io::ErrorKind::Interrupted),
                });
            }
            let Ok(name_cstr) = std::ffi::CStr::from_bytes_with_nul(&names_buf[start..end]) else {
                continue;
            };
            let name_bytes = name_cstr.to_bytes();
            let child_name = OsStr::from_bytes(name_bytes);

            let can_skip_fstatat = !walk.shred
                && !(walk.stat_readonly_leaves && matches!(d_type, Some(Type::File)))
                && matches!(
                    d_type,
                    Some(
                        Type::File
                            | Type::Fifo
                            | Type::Socket
                            | Type::CharacterDevice
                            | Type::BlockDevice
                    )
                );

            if can_skip_fstatat {
                let dot_candidate = name_bytes.first() == Some(&b'.');
                if walk.has_whitelist || walk.may_match_roots || dot_candidate {
                    dir_buf.push(child_name);
                    if walk.has_whitelist && self.is_whitelisted_descendant(dir_buf) {
                        return Err(SafetyError::ProtectedPath {
                            path: dir_buf.clone(),
                            reason:
                                "descendant matches user whitelist entry in <config_dir>/whitelist"
                                    .to_string(),
                        });
                    }
                    if walk.may_match_roots
                        && is_active_swapfile_lexical(dir_buf, walk.active_swaps)
                    {
                        return Err(SafetyError::ProtectedPath {
                            path: dir_buf.clone(),
                            reason: "active swapfile encountered inside cleanup target".to_string(),
                        });
                    }
                    let is_protected = if walk.may_match_roots {
                        self.is_protected_path_lexical_with_policy(dir_buf, walk.policy)
                    } else {
                        self.is_protected_descendant_leaf_lexical(child_name, dir_buf, walk.policy)
                    };
                    if is_protected {
                        return Err(SafetyError::ProtectedPath {
                            path: dir_buf.clone(),
                            reason: "protected entry encountered inside cleanup target".to_string(),
                        });
                    }
                    dir_buf.pop();
                }
                if build_tree {
                    validated.leaves.push(ValidatedLeaf {
                        name: (start, end),
                        is_reg: matches!(d_type, Some(Type::File)),
                        is_dataless: false,
                        needs_writable: false,
                        dev: 0,
                        ino: 0,
                    });
                }
                continue;
            }

            let st = match fstatat(dir_fd.as_fd(), name_cstr, AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(Errno::ENOENT) => continue,
                Err(err) => {
                    dir_buf.push(child_name);
                    return Err(SafetyError::Io {
                        path: dir_buf.clone(),
                        source: std::io::Error::from(err),
                    });
                }
            };
            let kind = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT;

            if kind == SFlag::S_IFLNK {
                dir_buf.push(child_name);
                if walk.has_whitelist && self.is_whitelisted_descendant(dir_buf) {
                    return Err(SafetyError::ProtectedPath {
                        path: dir_buf.clone(),
                        reason: "descendant matches user whitelist entry in <config_dir>/whitelist"
                            .to_string(),
                    });
                }
                let raw_target = match readlinkat(dir_fd.as_fd(), name_cstr) {
                    Ok(t) => t,
                    Err(Errno::ENOENT) => {
                        dir_buf.pop();
                        continue;
                    }
                    Err(err) => {
                        return Err(SafetyError::Io {
                            path: dir_buf.clone(),
                            source: std::io::Error::from(err),
                        });
                    }
                };
                self.validate_nested_symlink_with_raw(
                    dir_buf,
                    Some(PathBuf::from(raw_target)),
                    walk.policy,
                    walk.cleanup_root,
                    walk.active_swaps,
                )?;
                if build_tree {
                    #[allow(clippy::unnecessary_cast)]
                    validated.leaves.push(ValidatedLeaf {
                        name: (start, end),
                        is_reg: false,
                        is_dataless: false,
                        needs_writable: false,
                        dev: st.st_dev as u64,
                        ino: st.st_ino as u64,
                    });
                }
                dir_buf.pop();
                continue;
            }

            let dot_candidate = name_bytes.first() == Some(&b'.');
            if walk.has_whitelist || walk.may_match_roots || dot_candidate {
                dir_buf.push(child_name);
                if walk.has_whitelist && self.is_whitelisted_descendant(dir_buf) {
                    return Err(SafetyError::ProtectedPath {
                        path: dir_buf.clone(),
                        reason: "descendant matches user whitelist entry in <config_dir>/whitelist"
                            .to_string(),
                    });
                }
                if walk.may_match_roots && is_active_swapfile_lexical(dir_buf, walk.active_swaps) {
                    return Err(SafetyError::ProtectedPath {
                        path: dir_buf.clone(),
                        reason: "active swapfile encountered inside cleanup target".to_string(),
                    });
                }
                let is_protected = if walk.may_match_roots {
                    self.is_protected_path_lexical_with_policy(dir_buf, walk.policy)
                } else {
                    self.is_protected_descendant_leaf_lexical(child_name, dir_buf, walk.policy)
                };
                if is_protected {
                    return Err(SafetyError::ProtectedPath {
                        path: dir_buf.clone(),
                        reason: "protected entry encountered inside cleanup target".to_string(),
                    });
                }
                dir_buf.pop();
            }

            if kind == SFlag::S_IFDIR {
                #[allow(clippy::unnecessary_cast)]
                if (st.st_dev as u64) != (dir_stat.st_dev as u64) {
                    dir_buf.push(child_name);
                    return Err(SafetyError::ProtectedPath {
                        path: dir_buf.clone(),
                        reason: "cross-mount filesystem boundary encountered during validation"
                            .to_string(),
                    });
                }
                pending_subdirs.push((start, end));
            } else if build_tree {
                let is_reg = kind == SFlag::S_IFREG;
                #[allow(clippy::unnecessary_cast)]
                let needs_writable = walk.stat_readonly_leaves
                    && is_reg
                    && !Mode::from_bits_truncate(st.st_mode).contains(Mode::S_IWUSR)
                    && (st.st_nlink as u64) <= 1;
                if needs_writable {
                    validated.has_readonly_subtree = true;
                }
                let is_dataless = walk.shred && is_reg && {
                    #[cfg(target_os = "macos")]
                    let os_dataless =
                        if broomie_platform::cloud::is_macos_dataless_flags(st.st_flags) {
                            true
                        } else if st.st_blocks == 0 && st.st_size > 0 {
                            dir_buf.push(child_name);
                            let in_cloud =
                                broomie_platform::detect_cloud_provider_for_path(dir_buf).is_some();
                            dir_buf.pop();
                            in_cloud
                        } else {
                            false
                        };
                    #[cfg(not(target_os = "macos"))]
                    let os_dataless = false;

                    #[cfg(test)]
                    let test_dataless =
                        !os_dataless && !self.test_cloud_placeholders.is_empty() && {
                            dir_buf.push(child_name);
                            let matched = self.test_cloud_placeholders.contains(dir_buf.as_path());
                            dir_buf.pop();
                            matched
                        };
                    #[cfg(not(test))]
                    let test_dataless = false;

                    os_dataless || test_dataless
                };
                #[allow(clippy::unnecessary_cast)]
                validated.leaves.push(ValidatedLeaf {
                    name: (start, end),
                    is_reg,
                    is_dataless,
                    needs_writable,
                    dev: st.st_dev as u64,
                    ino: st.st_ino as u64,
                });
            }
        }

        let open_subdir_flags =
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let validate_one_subdir = |parent_fd: std::os::fd::BorrowedFd<'_>,
                                   start: usize,
                                   end: usize,
                                   sub_buf: &mut PathBuf|
         -> Result<Option<(bool, ValidatedSubdir)>, SafetyError> {
            let name_cstr =
                std::ffi::CStr::from_bytes_with_nul(&names_buf[start..end]).map_err(|_| {
                    SafetyError::InvalidPath {
                        path: sub_buf.clone(),
                        reason: "invalid directory entry name".to_string(),
                    }
                })?;
            let sub_dir = match openat(parent_fd, name_cstr, open_subdir_flags, Mode::empty()) {
                Ok(d) => d,
                Err(Errno::ENOENT) => return Ok(None),
                Err(Errno::EMFILE | Errno::ENFILE) => {
                    return Ok(Some((false, ValidatedSubdir::empty())));
                }
                Err(err) => {
                    return Err(SafetyError::Io {
                        path: sub_buf.clone(),
                        source: std::io::Error::from(err),
                    });
                }
            };
            let sub_stat = fstat(sub_dir.as_fd()).map_err(|err| SafetyError::Io {
                path: sub_buf.clone(),
                source: std::io::Error::from(err),
            })?;
            #[allow(clippy::unnecessary_cast)]
            if (sub_stat.st_dev as u64) != (dir_stat.st_dev as u64) {
                return Err(SafetyError::ProtectedPath {
                    path: sub_buf.clone(),
                    reason: "cross-mount filesystem boundary encountered during validation"
                        .to_string(),
                });
            }
            let sub_validated = self
                .validate_dir_descendants_unix_inner(sub_dir, sub_buf, walk, build_tree, false)?;
            #[allow(clippy::unnecessary_cast)]
            Ok(Some((
                true,
                ValidatedSubdir {
                    name: (start, end),
                    dev: sub_stat.st_dev as u64,
                    ino: sub_stat.st_ino as u64,
                    tree: sub_validated,
                },
            )))
        };

        if !pending_subdirs.is_empty() {
            let can_parallel = pending_subdirs.len() >= 2
                && !walk.cancel.is_cancelled()
                && ACTIVE_PARALLEL_DIR_FDS.load(Ordering::Relaxed) < MAX_PARALLEL_DIR_FDS;

            if can_parallel {
                let parent_fd = std::sync::Arc::new(dir_fd);
                let base_dir_path = dir_buf.clone();
                enum ParSubOutcome {
                    Done(Option<ValidatedSubdir>),
                    EmfileFallback,
                }
                let outcomes: Vec<ParSubOutcome> = run_in_safety_pool(|| {
                    pending_subdirs
                        .par_iter()
                        .map(|&(start, end)| -> Result<ParSubOutcome, SafetyError> {
                            let Some(_fd_guard) = ParallelDirFdGuard::try_acquire() else {
                                return Ok(ParSubOutcome::EmfileFallback);
                            };
                            let _wl = self.whitelist_scope_with_arc(std::sync::Arc::clone(
                                &walk.whitelist_arc,
                            ));
                            let name_bytes =
                                std::ffi::CStr::from_bytes_with_nul(&names_buf[start..end])
                                    .map(|c| c.to_bytes())
                                    .unwrap_or(&[]);
                            let mut sub_buf = base_dir_path.join(OsStr::from_bytes(name_bytes));
                            match validate_one_subdir(parent_fd.as_fd(), start, end, &mut sub_buf)?
                            {
                                None => Ok(ParSubOutcome::Done(None)),
                                Some((false, _)) => Ok(ParSubOutcome::EmfileFallback),
                                Some((true, sub)) => Ok(ParSubOutcome::Done(Some(sub))),
                            }
                        })
                        .collect::<Result<Vec<_>, SafetyError>>()
                })?;

                for (idx, outcome) in outcomes.into_iter().enumerate() {
                    let sub_opt = match outcome {
                        ParSubOutcome::Done(s) => s,
                        ParSubOutcome::EmfileFallback => {
                            let (start, end) = pending_subdirs[idx];
                            let name_bytes =
                                std::ffi::CStr::from_bytes_with_nul(&names_buf[start..end])
                                    .map(|c| c.to_bytes())
                                    .unwrap_or(&[]);
                            dir_buf.push(OsStr::from_bytes(name_bytes));
                            let res = match validate_one_subdir(
                                parent_fd.as_fd(),
                                start,
                                end,
                                dir_buf,
                            )? {
                                None => None,
                                Some((false, _)) => {
                                    return Err(SafetyError::Io {
                                        path: dir_buf.clone(),
                                        source: std::io::Error::from(Errno::EMFILE),
                                    });
                                }
                                Some((true, sub)) => Some(sub),
                            };
                            dir_buf.pop();
                            res
                        }
                    };
                    if let Some(sub) = sub_opt
                        && build_tree
                    {
                        if sub.tree.needs_writable || sub.tree.has_readonly_subtree {
                            validated.has_readonly_subtree = true;
                        }
                        validated.subdirs.push(sub);
                    }
                }
            } else {
                for (start, end) in pending_subdirs {
                    let name_bytes = std::ffi::CStr::from_bytes_with_nul(&names_buf[start..end])
                        .map(|c| c.to_bytes())
                        .unwrap_or(&[]);
                    dir_buf.push(OsStr::from_bytes(name_bytes));
                    let sub_opt = match validate_one_subdir(dir_fd.as_fd(), start, end, dir_buf)? {
                        None => None,
                        Some((false, _)) => {
                            return Err(SafetyError::Io {
                                path: dir_buf.clone(),
                                source: std::io::Error::from(Errno::EMFILE),
                            });
                        }
                        Some((true, sub)) => Some(sub),
                    };
                    dir_buf.pop();
                    if let Some(sub) = sub_opt
                        && build_tree
                    {
                        if sub.tree.needs_writable || sub.tree.has_readonly_subtree {
                            validated.has_readonly_subtree = true;
                        }
                        validated.subdirs.push(sub);
                    }
                }
            }
        }

        if build_tree {
            validated.names = names_buf;
        }
        Ok(validated)
    }

    /// Validates a nested symlink encountered inside a directory being cleaned.
    ///
    /// Nested symlinks are never followed during Trash or recursive unlink/shred operations, so
    /// symlinks pointing outside `allowed_root` (such as macOS Sparkle DMG symlinks to
    /// `/Applications`) are safe to remove as long as neither the link nor its resolved target
    /// chain touches a protected path.
    pub(super) fn validate_nested_symlink_with_raw(
        &self,
        symlink_path: &Path,
        first_raw_target: Option<PathBuf>,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        let is_project_marker_leaf = symlink_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| {
                let s = if cfg!(windows) {
                    n.trim_end_matches(['.', ' '])
                } else {
                    n
                };
                s.eq_ignore_ascii_case(".git") || is_protected_env_component_name(s)
            });
        let leaf_protected =
            if is_project_marker_leaf && !policy.allow_user_confirmed_project_markers {
                true
            } else {
                // Check the symlink entry's own path without dereferencing the symlink itself:
                // removing a nested symlink only unlinks the link entry and never touches its target.
                self.is_protected_path_without_deref_leaf(symlink_path, policy)
            };
        if leaf_protected || is_active_swapfile(symlink_path, active_swaps) {
            return Err(SafetyError::ProtectedPath {
                path: symlink_path.to_path_buf(),
                reason: "protected entry encountered during cleanup".to_string(),
            });
        }
        match resolve_symlink_chain(
            symlink_path,
            first_raw_target,
            Some(self),
            policy,
            cleanup_root,
        )? {
            SymlinkChainOutcome::Resolved(resolved) => {
                if is_active_swapfile(&resolved, active_swaps) {
                    return Err(SafetyError::ProtectedPath {
                        path: resolved,
                        reason: "symlink resolves into an active swapfile".to_string(),
                    });
                }
                let resolved_policy = if policy.allow_user_confirmed_project_markers
                    && cleanup_root.is_some_and(|root| path_stays_inside_root(&resolved, root))
                {
                    policy
                } else {
                    DescendantExemptionPolicy::default()
                };
                if self.is_protected_nested_symlink_target(&resolved, resolved_policy) {
                    return Err(SafetyError::ProtectedPath {
                        path: resolved,
                        reason: "symlink resolves into a protected path".to_string(),
                    });
                }
                Ok(())
            }
            SymlinkChainOutcome::Cycle => Ok(()),
        }
    }

    pub(super) fn validate_elevated_plan(
        &self,
        item: &CleanItem,
        plan: &ElevationPlan,
    ) -> Result<(), SafetyError> {
        let Some((target_prog, target_args)) = plan.target_command() else {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "elevation plan missing target command".to_string(),
            });
        };
        if has_unsafe_control_or_nul(target_prog)
            || target_args.iter().any(|a| has_unsafe_control_or_nul(a))
        {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "elevation plan contains NUL or control newline characters".to_string(),
            });
        }
        let synthetic_profile = broomie_platform::PlatformProfile {
            os: match plan.tool {
                ElevationTool::Osascript => broomie_platform::OsKind::MacOs {
                    version: String::new(),
                },
                ElevationTool::WindowsUac => broomie_platform::OsKind::Windows {
                    build: String::new(),
                },
                ElevationTool::Pkexec | ElevationTool::Sudo => {
                    broomie_platform::OsKind::Linux(broomie_platform::LinuxDistro::Arch)
                }
            },
            arch: String::new(),
            hostname: String::new(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![plan.tool],
        };
        let target_arg_refs: Vec<&str> = target_args.iter().map(String::as_str).collect();
        let Some(expected_plan) = broomie_platform::ElevationPlan::for_command(
            &synthetic_profile,
            target_prog,
            &target_arg_refs,
            "",
        ) else {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "elevation plan failed outer command validation".to_string(),
            });
        };
        if plan.command != expected_plan.command || plan.args != expected_plan.args {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "elevation plan outer command does not match target command".to_string(),
            });
        }

        let check_bound_path_args = |args_to_check: &[String],
                                     require_at_least_one: bool|
         -> Result<(), SafetyError> {
            let mut seen_match = false;
            let mut after_double_dash = false;
            for arg in args_to_check {
                if !after_double_dash && arg == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash && arg.starts_with('-') {
                    continue;
                }
                let arg_path = Path::new(arg);
                if self.is_protected_path(arg_path) {
                    return Err(SafetyError::ProtectedPath {
                        path: arg_path.to_path_buf(),
                        reason: "elevation plan targets protected path".to_string(),
                    });
                }
                if !elevated_paths_match(arg_path, &item.path) {
                    return Err(SafetyError::SymlinkEscape {
                        path: arg_path.to_path_buf(),
                        target: arg_path.to_path_buf(),
                        allowed_root: item.path.clone(),
                    });
                }
                seen_match = true;
            }
            if require_at_least_one && !seen_match {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "elevation plan target args missing validated item.path".to_string(),
                });
            }
            Ok(())
        };

        match &item.method {
            CleanMethod::FileDelete => {
                if !is_bare_or_trusted_system_exe(target_prog)
                    || !is_destructive_file_program(target_prog)
                {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: format!(
                            "elevation FileDelete only permits rm/rmdir/unlink/shred, rejected '{target_prog}'"
                        ),
                    });
                }
                check_bound_path_args(target_args, true)?;
            }
            CleanMethod::SqliteVacuum | CleanMethod::SqliteDomainPrune { .. } => {
                if is_disallowed_shell_program(target_prog) || is_env_wrapper_program(target_prog) {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "elevated SQLite clean cannot invoke shell interpreter".to_string(),
                    });
                }
                check_bound_path_args(target_args, false)?;
            }
            CleanMethod::CloudDehydrate => {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "cloud dehydration does not execute elevated plans".to_string(),
                });
            }
            CleanMethod::NativeRecycleBin => {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "native Recycle Bin emptying does not execute elevated plans"
                        .to_string(),
                });
            }
            CleanMethod::CliCommand { program, args } => {
                if target_prog != program || target_args != args.as_slice() {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "elevation plan command does not match CleanMethod::CliCommand"
                            .to_string(),
                    });
                }
                if is_destructive_file_program(target_prog) {
                    if !is_bare_or_trusted_system_exe(target_prog) {
                        return Err(SafetyError::InvalidPath {
                            path: item.path.clone(),
                            reason: "destructive elevated executable path must be bare or trusted system path".to_string(),
                        });
                    }
                    check_bound_path_args(target_args, true)?;
                } else {
                    validate_allowlisted_cli_command(self, item, target_prog, target_args)?;
                }
            }
        }

        Ok(())
    }
}

#[cfg(not(unix))]
struct FallbackDirWalkCtx<'a> {
    policy: DescendantExemptionPolicy,
    cleanup_root: Option<&'a Path>,
    active_swaps: &'a HashSet<PathBuf>,
    #[cfg_attr(not(windows), allow(dead_code))]
    top_volume: Option<&'a str>,
    has_whitelist: bool,
    may_match_roots: bool,
    whitelist_arc: std::sync::Arc<Vec<String>>,
}

#[cfg(unix)]
pub(super) fn is_unix_stat_cloud_placeholder(path: &Path, st: &nix::sys::stat::FileStat) -> bool {
    #[cfg(target_os = "macos")]
    {
        if broomie_platform::cloud::is_macos_dataless_flags(st.st_flags) {
            return true;
        }
        let kind =
            nix::sys::stat::SFlag::from_bits_truncate(st.st_mode) & nix::sys::stat::SFlag::S_IFMT;
        kind == nix::sys::stat::SFlag::S_IFREG
            && st.st_blocks == 0
            && st.st_size > 0
            && broomie_platform::detect_cloud_provider_for_path(path).is_some()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, st);
        false
    }
}

#[cfg(unix)]
pub(super) struct ValidatedLeaf {
    pub(super) name: (usize, usize),
    pub(super) is_reg: bool,
    pub(super) is_dataless: bool,
    pub(super) needs_writable: bool,
    pub(super) dev: u64,
    pub(super) ino: u64,
}

#[cfg(unix)]
pub(super) struct ValidatedSubdir {
    pub(super) name: (usize, usize),
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) tree: ValidatedDir,
}

#[cfg(unix)]
impl ValidatedSubdir {
    fn empty() -> Self {
        Self {
            name: (0, 0),
            dev: 0,
            ino: 0,
            tree: ValidatedDir::default(),
        }
    }
}

#[cfg(unix)]
#[derive(Default)]
pub(super) struct ValidatedDir {
    pub(super) names: Vec<u8>,
    pub(super) leaves: Vec<ValidatedLeaf>,
    pub(super) subdirs: Vec<ValidatedSubdir>,
    pub(super) needs_writable: bool,
    pub(super) has_readonly_subtree: bool,
}

#[cfg(unix)]
impl ValidatedDir {
    pub(super) fn get_cstr(&self, range: (usize, usize)) -> &std::ffi::CStr {
        if range.1 <= range.0 || range.1 > self.names.len() {
            return c"";
        }
        std::ffi::CStr::from_bytes_with_nul(&self.names[range.0..range.1]).unwrap_or(c"")
    }
}

#[cfg(unix)]
pub(super) struct UnixDirWalkCtx<'a> {
    pub(super) policy: DescendantExemptionPolicy,
    pub(super) cleanup_root: Option<&'a Path>,
    pub(super) active_swaps: &'a HashSet<PathBuf>,
    pub(super) shred: bool,
    pub(super) stat_readonly_leaves: bool,
    pub(super) has_whitelist: bool,
    pub(super) may_match_roots: bool,
    pub(super) cancel: &'a CancellationToken,
    pub(super) whitelist_arc: std::sync::Arc<Vec<String>>,
}
