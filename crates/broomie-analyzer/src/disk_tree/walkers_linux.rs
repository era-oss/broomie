#[cfg(target_os = "linux")]
pub(super) mod linux_statx {
    use std::ffi::{CStr, CString, OsStr};
    use std::fs::Metadata;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use chrono::{DateTime, Utc};
    use nix::dir::Dir;
    use nix::fcntl::{AT_FDCWD, OFlag, openat};
    use nix::sys::stat::Mode;
    use rayon::prelude::*;
    use tokio_util::sync::CancellationToken;

    use super::super::{
        DiskTreeNode, DiskTreeScanExtras, FirmlinkWalkPolicy, NodeProvenanceFlags,
        ScanProgressTracker, SharedFileCandidate, SubtreeAccumulator,
        finalize_shared_candidates_into_tree, is_sparse_file_entry, merge_scan_extras,
        modified_utc, node_name, sort_disk_children,
    };

    const STATX_MASK: libc::c_uint = libc::STATX_TYPE
        | libc::STATX_MODE
        | libc::STATX_NLINK
        | libc::STATX_SIZE
        | libc::STATX_BLOCKS
        | libc::STATX_INO
        | libc::STATX_MTIME;
    const STATX_FLAGS: libc::c_int = libc::AT_SYMLINK_NOFOLLOW | libc::AT_STATX_DONT_SYNC;
    const MAX_LIVE_PARENT_FD_DEPTH: usize = 64;

    fn dir_open_flags() -> OFlag {
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in crate::disk_tree) enum StatxScanError {
        Unsupported,
        Cancelled,
    }

    enum StatxEntryError {
        Unsupported,
        Skip,
    }

    enum PathChain<'a> {
        Root(&'a Path),
        Child {
            parent: &'a PathChain<'a>,
            name: &'a CStr,
        },
        Tail {
            parent: &'a PathChain<'a>,
            segments: &'a [CString],
        },
    }

    impl PathChain<'_> {
        fn build_path(&self, extra: &[CString], leaf: Option<&CStr>) -> PathBuf {
            enum Seg<'a> {
                One(&'a CStr),
                Slice(&'a [CString]),
            }
            let mut chain_segs: Vec<Seg<'_>> = Vec::new();
            let mut cur = self;
            let root = loop {
                match cur {
                    PathChain::Root(p) => break *p,
                    PathChain::Child { parent, name } => {
                        chain_segs.push(Seg::One(name));
                        cur = parent;
                    }
                    PathChain::Tail { parent, segments } => {
                        if !segments.is_empty() {
                            chain_segs.push(Seg::Slice(segments));
                        }
                        cur = parent;
                    }
                }
            };
            let mut out = root.to_path_buf();
            for seg in chain_segs.into_iter().rev() {
                match seg {
                    Seg::One(c) => out.push(OsStr::from_bytes(c.to_bytes())),
                    Seg::Slice(slice) => {
                        for c in slice {
                            out.push(OsStr::from_bytes(c.to_bytes()));
                        }
                    }
                }
            }
            for c in extra {
                out.push(OsStr::from_bytes(c.to_bytes()));
            }
            if let Some(leaf_c) = leaf {
                out.push(OsStr::from_bytes(leaf_c.to_bytes()));
            }
            out
        }
    }

    #[inline]
    fn statx_entry(dir_fd: libc::c_int, c_name: &CStr) -> Result<libc::statx, StatxEntryError> {
        let mut stx = std::mem::MaybeUninit::<libc::statx>::zeroed();
        // SAFETY: `dir_fd` is an open directory descriptor, `c_name` is a valid NUL-terminated C
        // string, and `stx` points to writable `libc::statx` storage.
        let rc = unsafe {
            libc::statx(
                dir_fd,
                c_name.as_ptr(),
                STATX_FLAGS,
                STATX_MASK,
                stx.as_mut_ptr(),
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return if err.raw_os_error() == Some(libc::ENOSYS) {
                Err(StatxEntryError::Unsupported)
            } else {
                Err(StatxEntryError::Skip)
            };
        }
        // SAFETY: `libc::statx` returned 0, so `stx` is initialized by the kernel.
        Ok(unsafe { stx.assume_init() })
    }

    #[inline]
    fn statx_dev(stx: &libc::statx) -> u64 {
        #[allow(clippy::unnecessary_cast)]
        {
            libc::makedev(stx.stx_dev_major, stx.stx_dev_minor) as u64
        }
    }

    #[inline]
    fn statx_mtime_utc(stx: &libc::statx) -> Option<DateTime<Utc>> {
        if (stx.stx_mask & libc::STATX_MTIME) == 0 {
            return None;
        }
        let nanos = stx.stx_mtime.tv_nsec.min(999_999_999);
        DateTime::from_timestamp(stx.stx_mtime.tv_sec, nanos)
    }

    #[inline]
    fn is_linux_pseudo_fs_entry(at_fs_root: bool, name_bytes: &[u8]) -> bool {
        at_fs_root && matches!(name_bytes, b"proc" | b"sys" | b"dev")
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_dir_rollup_statx(
        mut current_dir: Dir,
        chain: &PathChain<'_>,
        kept_ancestor_path: &Path,
        mut expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        at_fs_root: bool,
        fd_depth: usize,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Result<SubtreeAccumulator, StatxScanError> {
        let mut acc = SubtreeAccumulator::default();
        let mut tail_names: Vec<CString> = Vec::new();
        let mut cur_at_fs_root = at_fs_root;

        loop {
            if cancel.is_cancelled() {
                return Err(StatxScanError::Cancelled);
            }
            let dir_raw_fd = current_dir.as_raw_fd();
            let mut dir_files = 0u64;
            let mut dir_bytes = 0u64;
            let mut pending_subdirs: Vec<(CString, u64)> = Vec::new();

            for entry_res in current_dir.iter() {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let c_name = entry.file_name();
                let name_bytes = c_name.to_bytes();
                if name_bytes.is_empty() || name_bytes == b"." || name_bytes == b".." {
                    continue;
                }
                let stx = match statx_entry(dir_raw_fd, c_name) {
                    Ok(s) => s,
                    Err(StatxEntryError::Unsupported) => return Err(StatxScanError::Unsupported),
                    Err(StatxEntryError::Skip) => continue,
                };
                let mode_type = libc::mode_t::from(stx.stx_mode) & libc::S_IFMT;
                if mode_type == libc::S_IFDIR {
                    if is_linux_pseudo_fs_entry(cur_at_fs_root, name_bytes) {
                        continue;
                    }
                    let child_dev = statx_dev(&stx);
                    let next_dev = if child_dev == expected_dev {
                        expected_dev
                    } else {
                        let candidate_path = chain.build_path(&tail_names, Some(c_name));
                        let Some(allowed_dev) = firmlink_policy.next_dev_for_linux_statx(
                            dir_raw_fd,
                            c_name,
                            &candidate_path,
                            expected_dev,
                            child_dev,
                        ) else {
                            acc.extras.record_provenance(
                                candidate_path,
                                NodeProvenanceFlags::SKIPPED_MOUNT,
                            );
                            continue;
                        };
                        allowed_dev
                    };
                    acc.dir_count = acc.dir_count.saturating_add(1);
                    pending_subdirs.push((c_name.to_owned(), next_dev));
                    continue;
                }
                if mode_type != libc::S_IFREG {
                    continue;
                }

                let raw_apparent = if (stx.stx_mask & libc::STATX_SIZE) != 0 {
                    stx.stx_size
                } else {
                    0
                };
                let raw_phys = if (stx.stx_mask & libc::STATX_BLOCKS) != 0 {
                    stx.stx_blocks.saturating_mul(512)
                } else {
                    raw_apparent
                };
                let is_hardlink = stx.stx_nlink > 1;
                if is_hardlink {
                    dir_files = dir_files.saturating_add(1);
                    let full_path = chain.build_path(&tail_names, Some(c_name));
                    let name = OsStr::from_bytes(name_bytes).to_string_lossy().into_owned();
                    acc.shared_candidates.push(SharedFileCandidate {
                        full_path,
                        parent_kept_path: kept_ancestor_path.to_path_buf(),
                        name,
                        modified_at: statx_mtime_utc(&stx),
                        dev: statx_dev(&stx),
                        ino: stx.stx_ino,
                        clone_id: None,
                        is_placeholder: false,
                        raw_phys,
                        raw_apparent,
                        within_keep_limit: false,
                        is_hardlink: true,
                    });
                    continue;
                }

                let name_lossy = OsStr::from_bytes(name_bytes).to_string_lossy();
                if is_sparse_file_entry(&name_lossy, false, false, raw_phys, raw_apparent) {
                    let full_path = chain.build_path(&tail_names, Some(c_name));
                    acc.extras
                        .record_provenance(full_path, NodeProvenanceFlags::SPARSE_FILE);
                }

                acc.size_bytes = acc.size_bytes.saturating_add(raw_phys);
                acc.apparent_bytes = acc.apparent_bytes.saturating_add(raw_apparent);
                acc.file_count = acc.file_count.saturating_add(1);
                dir_files = dir_files.saturating_add(1);
                dir_bytes = dir_bytes.saturating_add(raw_phys);
            }

            progress.record_batch(dir_files, dir_bytes);

            if pending_subdirs.is_empty() {
                break;
            }

            if pending_subdirs.len() == 1 {
                let Some((sub_cstr, next_dev)) = pending_subdirs.pop() else {
                    break;
                };
                let next_fd = openat(
                    current_dir.as_fd(),
                    sub_cstr.as_c_str(),
                    dir_open_flags(),
                    Mode::empty(),
                );
                drop(current_dir);
                let fd = match next_fd {
                    Ok(fd) => fd,
                    Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                        let denied_path = chain.build_path(&tail_names, Some(sub_cstr.as_c_str()));
                        acc.extras.record_permission_denied(denied_path);
                        break;
                    }
                    Err(_) => break,
                };
                let Ok(next_dir) = Dir::from_fd(fd) else {
                    break;
                };
                current_dir = next_dir;
                expected_dev = next_dev;
                tail_names.push(sub_cstr);
                cur_at_fs_root = false;
                continue;
            }

            let tail_chain = PathChain::Tail {
                parent: chain,
                segments: &tail_names,
            };

            if fd_depth < MAX_LIVE_PARENT_FD_DEPTH {
                let parent_fd = current_dir.as_fd();
                let sub_acc = if rayon::current_num_threads() > 1 {
                    pending_subdirs
                        .into_par_iter()
                        .try_fold(
                            SubtreeAccumulator::default,
                            |mut fold, (sub_cstr, sub_dev)| {
                                if cancel.is_cancelled() {
                                    return Err(StatxScanError::Cancelled);
                                }
                                let fd = match openat(
                                    parent_fd,
                                    sub_cstr.as_c_str(),
                                    dir_open_flags(),
                                    Mode::empty(),
                                ) {
                                    Ok(fd) => fd,
                                    Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                                        let denied_path =
                                            tail_chain.build_path(&[], Some(sub_cstr.as_c_str()));
                                        fold.extras.record_permission_denied(denied_path);
                                        return Ok(fold);
                                    }
                                    Err(_) => return Ok(fold),
                                };
                                let Ok(sub_dir) = Dir::from_fd(fd) else {
                                    return Ok(fold);
                                };
                                let child_chain = PathChain::Child {
                                    parent: &tail_chain,
                                    name: sub_cstr.as_c_str(),
                                };
                                let part = scan_dir_rollup_statx(
                                    sub_dir,
                                    &child_chain,
                                    kept_ancestor_path,
                                    sub_dev,
                                    firmlink_policy,
                                    false,
                                    fd_depth + 1,
                                    progress,
                                    cancel,
                                )?;
                                fold.merge(part);
                                Ok(fold)
                            },
                        )
                        .try_reduce(SubtreeAccumulator::default, |mut a, b| {
                            a.merge(b);
                            Ok(a)
                        })?
                } else {
                    let mut merged = SubtreeAccumulator::default();
                    for (sub_cstr, sub_dev) in pending_subdirs {
                        if cancel.is_cancelled() {
                            return Err(StatxScanError::Cancelled);
                        }
                        let fd = match openat(
                            parent_fd,
                            sub_cstr.as_c_str(),
                            dir_open_flags(),
                            Mode::empty(),
                        ) {
                            Ok(fd) => fd,
                            Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                                let denied_path =
                                    tail_chain.build_path(&[], Some(sub_cstr.as_c_str()));
                                merged.extras.record_permission_denied(denied_path);
                                continue;
                            }
                            Err(_) => continue,
                        };
                        let Ok(sub_dir) = Dir::from_fd(fd) else {
                            continue;
                        };
                        let child_chain = PathChain::Child {
                            parent: &tail_chain,
                            name: sub_cstr.as_c_str(),
                        };
                        let part = scan_dir_rollup_statx(
                            sub_dir,
                            &child_chain,
                            kept_ancestor_path,
                            sub_dev,
                            firmlink_policy,
                            false,
                            fd_depth + 1,
                            progress,
                            cancel,
                        )?;
                        merged.merge(part);
                    }
                    merged
                };
                acc.merge(sub_acc);
            } else {
                let base_dir_path = tail_chain.build_path(&[], None);
                drop(current_dir);
                let sub_acc = if rayon::current_num_threads() > 1 {
                    pending_subdirs
                        .into_par_iter()
                        .try_fold(
                            SubtreeAccumulator::default,
                            |mut fold, (sub_cstr, sub_dev)| {
                                if cancel.is_cancelled() {
                                    return Err(StatxScanError::Cancelled);
                                }
                                let sub_path =
                                    base_dir_path.join(OsStr::from_bytes(sub_cstr.as_bytes()));
                                let fd = match openat(
                                    AT_FDCWD,
                                    &sub_path,
                                    dir_open_flags(),
                                    Mode::empty(),
                                ) {
                                    Ok(fd) => fd,
                                    Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                                        fold.extras.record_permission_denied(sub_path);
                                        return Ok(fold);
                                    }
                                    Err(_) => return Ok(fold),
                                };
                                let Ok(sub_dir) = Dir::from_fd(fd) else {
                                    return Ok(fold);
                                };
                                let sub_chain = PathChain::Root(&sub_path);
                                let part = scan_dir_rollup_statx(
                                    sub_dir,
                                    &sub_chain,
                                    kept_ancestor_path,
                                    sub_dev,
                                    firmlink_policy,
                                    false,
                                    0,
                                    progress,
                                    cancel,
                                )?;
                                fold.merge(part);
                                Ok(fold)
                            },
                        )
                        .try_reduce(SubtreeAccumulator::default, |mut a, b| {
                            a.merge(b);
                            Ok(a)
                        })?
                } else {
                    let mut merged = SubtreeAccumulator::default();
                    for (sub_cstr, sub_dev) in pending_subdirs {
                        if cancel.is_cancelled() {
                            return Err(StatxScanError::Cancelled);
                        }
                        let sub_path = base_dir_path.join(OsStr::from_bytes(sub_cstr.as_bytes()));
                        let fd = match openat(AT_FDCWD, &sub_path, dir_open_flags(), Mode::empty())
                        {
                            Ok(fd) => fd,
                            Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                                merged.extras.record_permission_denied(sub_path);
                                continue;
                            }
                            Err(_) => continue,
                        };
                        let Ok(sub_dir) = Dir::from_fd(fd) else {
                            continue;
                        };
                        let sub_chain = PathChain::Root(&sub_path);
                        let part = scan_dir_rollup_statx(
                            sub_dir,
                            &sub_chain,
                            kept_ancestor_path,
                            sub_dev,
                            firmlink_policy,
                            false,
                            0,
                            progress,
                            cancel,
                        )?;
                        merged.merge(part);
                    }
                    merged
                };
                acc.merge(sub_acc);
            }
            break;
        }

        Ok(acc)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_dir_kept_statx(
        mut dir: Dir,
        fs_dir: PathBuf,
        node_path: PathBuf,
        node_name_str: String,
        modified_at: Option<DateTime<Utc>>,
        depth: usize,
        keep_limit: usize,
        expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        fd_depth: usize,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Result<(DiskTreeNode, DiskTreeScanExtras, Vec<SharedFileCandidate>), StatxScanError> {
        if cancel.is_cancelled() {
            return Err(StatxScanError::Cancelled);
        }

        if depth >= keep_limit {
            let chain = PathChain::Root(&fs_dir);
            let acc = scan_dir_rollup_statx(
                dir,
                &chain,
                &node_path,
                expected_dev,
                firmlink_policy,
                depth == 0 && fs_dir == Path::new("/"),
                fd_depth,
                progress,
                cancel,
            )?;
            return Ok((
                DiskTreeNode {
                    name: node_name_str,
                    path: node_path,
                    size_bytes: acc.size_bytes,
                    apparent_bytes: acc.apparent_bytes,
                    file_count: acc.file_count,
                    dir_count: acc.dir_count,
                    is_dir: true,
                    modified_at,
                    children: Vec::new(),
                },
                acc.extras,
                acc.shared_candidates,
            ));
        }

        let at_fs_root = depth == 0 && fs_dir == Path::new("/");
        let dir_raw_fd = dir.as_raw_fd();

        let mut size_bytes = 0u64;
        let mut apparent_bytes = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        let mut extras = DiskTreeScanExtras::default();
        let mut shared_candidates = Vec::new();
        let mut children: Vec<DiskTreeNode> = Vec::new();
        type StatxKeptSubdir = (CString, PathBuf, String, Option<DateTime<Utc>>, u64);
        let mut subdirs: Vec<StatxKeptSubdir> = Vec::new();
        let mut dir_files = 0u64;
        let mut dir_bytes = 0u64;

        for entry_res in dir.iter() {
            let Ok(entry) = entry_res else {
                continue;
            };
            let c_name = entry.file_name();
            let name_bytes = c_name.to_bytes();
            if name_bytes.is_empty() || name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            let stx = match statx_entry(dir_raw_fd, c_name) {
                Ok(s) => s,
                Err(StatxEntryError::Unsupported) => return Err(StatxScanError::Unsupported),
                Err(StatxEntryError::Skip) => continue,
            };

            let os_name = OsStr::from_bytes(name_bytes);
            let child_name = os_name.to_string_lossy().into_owned();
            let child_path = node_path.join(os_name);
            let mode_type = libc::mode_t::from(stx.stx_mode) & libc::S_IFMT;

            if mode_type == libc::S_IFDIR {
                if is_linux_pseudo_fs_entry(at_fs_root, name_bytes) {
                    continue;
                }
                let child_dev = statx_dev(&stx);
                let next_dev = if child_dev == expected_dev {
                    expected_dev
                } else {
                    let Some(allowed_dev) = firmlink_policy.next_dev_for_linux_statx(
                        dir_raw_fd,
                        c_name,
                        &child_path,
                        expected_dev,
                        child_dev,
                    ) else {
                        extras.record_provenance(
                            child_path.clone(),
                            NodeProvenanceFlags::SKIPPED_MOUNT,
                        );
                        children.push(DiskTreeNode {
                            name: child_name,
                            path: child_path,
                            size_bytes: 0,
                            apparent_bytes: 0,
                            file_count: 0,
                            dir_count: 0,
                            is_dir: true,
                            modified_at: statx_mtime_utc(&stx),
                            children: Vec::new(),
                        });
                        continue;
                    };
                    allowed_dev
                };
                subdirs.push((
                    c_name.to_owned(),
                    child_path,
                    child_name,
                    statx_mtime_utc(&stx),
                    next_dev,
                ));
                continue;
            }
            if mode_type != libc::S_IFREG {
                continue;
            }

            let raw_phys = stx.stx_blocks.saturating_mul(512);
            let raw_apparent = stx.stx_size;
            let mod_at = statx_mtime_utc(&stx);

            if stx.stx_nlink > 1 {
                dir_files = dir_files.saturating_add(1);
                shared_candidates.push(SharedFileCandidate {
                    full_path: child_path,
                    parent_kept_path: node_path.clone(),
                    name: child_name,
                    modified_at: mod_at,
                    dev: statx_dev(&stx),
                    ino: stx.stx_ino,
                    clone_id: None,
                    is_placeholder: false,
                    raw_phys,
                    raw_apparent,
                    within_keep_limit: true,
                    is_hardlink: true,
                });
                continue;
            }

            if is_sparse_file_entry(&child_name, false, false, raw_phys, raw_apparent) {
                extras.record_provenance(child_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
            }

            size_bytes = size_bytes.saturating_add(raw_phys);
            apparent_bytes = apparent_bytes.saturating_add(raw_apparent);
            file_count = file_count.saturating_add(1);
            dir_files = dir_files.saturating_add(1);
            dir_bytes = dir_bytes.saturating_add(raw_phys);

            children.push(DiskTreeNode {
                name: child_name,
                path: child_path,
                size_bytes: raw_phys,
                apparent_bytes: raw_apparent,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: mod_at,
                children: Vec::new(),
            });
        }

        progress.record_batch(dir_files, dir_bytes);

        if !subdirs.is_empty() {
            enum OpenChild {
                Dir(Dir),
                PermissionDenied,
                Skip,
            }
            let open_child =
                |parent_fd: std::os::fd::BorrowedFd<'_>, sub_cstr: &CStr| -> OpenChild {
                    match openat(parent_fd, sub_cstr, dir_open_flags(), Mode::empty()) {
                        Ok(fd) => Dir::from_fd(fd).map_or(OpenChild::Skip, OpenChild::Dir),
                        Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                            OpenChild::PermissionDenied
                        }
                        Err(_) => OpenChild::Skip,
                    }
                };
            let denied_tuple =
                |sub_path: PathBuf, sub_name: String, sub_mod: Option<DateTime<Utc>>| {
                    let mut ex = DiskTreeScanExtras::default();
                    ex.record_permission_denied(sub_path.clone());
                    (
                        DiskTreeNode {
                            name: sub_name,
                            path: sub_path,
                            size_bytes: 0,
                            apparent_bytes: 0,
                            file_count: 0,
                            dir_count: 0,
                            is_dir: true,
                            modified_at: sub_mod,
                            children: Vec::new(),
                        },
                        ex,
                        Vec::new(),
                    )
                };

            let sub_results: Vec<_> = if subdirs.len() == 1 {
                if let Some((sub_cstr, sub_path, sub_name, sub_mod, sub_dev)) = subdirs.pop() {
                    let next_dir = open_child(dir.as_fd(), sub_cstr.as_c_str());
                    drop(dir);
                    match next_dir {
                        OpenChild::Dir(sub_dir) => vec![scan_dir_kept_statx(
                            sub_dir,
                            sub_path.clone(),
                            sub_path,
                            sub_name,
                            sub_mod,
                            depth + 1,
                            keep_limit,
                            sub_dev,
                            firmlink_policy,
                            fd_depth,
                            progress,
                            cancel,
                        )?],
                        OpenChild::PermissionDenied => {
                            vec![denied_tuple(sub_path, sub_name, sub_mod)]
                        }
                        OpenChild::Skip => Vec::new(),
                    }
                } else {
                    Vec::new()
                }
            } else if fd_depth < MAX_LIVE_PARENT_FD_DEPTH {
                let parent_fd = dir.as_fd();
                if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                    subdirs
                        .into_par_iter()
                        .filter_map(|(sub_cstr, sub_path, sub_name, sub_mod, sub_dev)| {
                            match open_child(parent_fd, sub_cstr.as_c_str()) {
                                OpenChild::Dir(sub_dir) => Some(scan_dir_kept_statx(
                                    sub_dir,
                                    sub_path.clone(),
                                    sub_path,
                                    sub_name,
                                    sub_mod,
                                    depth + 1,
                                    keep_limit,
                                    sub_dev,
                                    firmlink_policy,
                                    fd_depth + 1,
                                    progress,
                                    cancel,
                                )),
                                OpenChild::PermissionDenied => {
                                    Some(Ok(denied_tuple(sub_path, sub_name, sub_mod)))
                                }
                                OpenChild::Skip => None,
                            }
                        })
                        .collect::<Result<Vec<_>, StatxScanError>>()?
                } else {
                    subdirs
                        .into_iter()
                        .filter_map(|(sub_cstr, sub_path, sub_name, sub_mod, sub_dev)| {
                            match open_child(parent_fd, sub_cstr.as_c_str()) {
                                OpenChild::Dir(sub_dir) => Some(scan_dir_kept_statx(
                                    sub_dir,
                                    sub_path.clone(),
                                    sub_path,
                                    sub_name,
                                    sub_mod,
                                    depth + 1,
                                    keep_limit,
                                    sub_dev,
                                    firmlink_policy,
                                    fd_depth + 1,
                                    progress,
                                    cancel,
                                )),
                                OpenChild::PermissionDenied => {
                                    Some(Ok(denied_tuple(sub_path, sub_name, sub_mod)))
                                }
                                OpenChild::Skip => None,
                            }
                        })
                        .collect::<Result<Vec<_>, StatxScanError>>()?
                }
            } else {
                drop(dir);
                let open_from_path = |sub_path: &Path| -> OpenChild {
                    match openat(AT_FDCWD, sub_path, dir_open_flags(), Mode::empty()) {
                        Ok(fd) => Dir::from_fd(fd).map_or(OpenChild::Skip, OpenChild::Dir),
                        Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                            OpenChild::PermissionDenied
                        }
                        Err(_) => OpenChild::Skip,
                    }
                };
                if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                    subdirs
                        .into_par_iter()
                        .filter_map(|(_sub_cstr, sub_path, sub_name, sub_mod, sub_dev)| {
                            match open_from_path(&sub_path) {
                                OpenChild::Dir(sub_dir) => Some(scan_dir_kept_statx(
                                    sub_dir,
                                    sub_path.clone(),
                                    sub_path,
                                    sub_name,
                                    sub_mod,
                                    depth + 1,
                                    keep_limit,
                                    sub_dev,
                                    firmlink_policy,
                                    0,
                                    progress,
                                    cancel,
                                )),
                                OpenChild::PermissionDenied => {
                                    Some(Ok(denied_tuple(sub_path, sub_name, sub_mod)))
                                }
                                OpenChild::Skip => None,
                            }
                        })
                        .collect::<Result<Vec<_>, StatxScanError>>()?
                } else {
                    subdirs
                        .into_iter()
                        .filter_map(|(_sub_cstr, sub_path, sub_name, sub_mod, sub_dev)| {
                            match open_from_path(&sub_path) {
                                OpenChild::Dir(sub_dir) => Some(scan_dir_kept_statx(
                                    sub_dir,
                                    sub_path.clone(),
                                    sub_path,
                                    sub_name,
                                    sub_mod,
                                    depth + 1,
                                    keep_limit,
                                    sub_dev,
                                    firmlink_policy,
                                    0,
                                    progress,
                                    cancel,
                                )),
                                OpenChild::PermissionDenied => {
                                    Some(Ok(denied_tuple(sub_path, sub_name, sub_mod)))
                                }
                                OpenChild::Skip => None,
                            }
                        })
                        .collect::<Result<Vec<_>, StatxScanError>>()?
                }
            };

            for (child_node, sub_extras, sub_shared) in sub_results {
                size_bytes = size_bytes.saturating_add(child_node.size_bytes);
                apparent_bytes = apparent_bytes.saturating_add(child_node.apparent_bytes);
                file_count = file_count.saturating_add(child_node.file_count);
                dir_count = dir_count
                    .saturating_add(child_node.dir_count)
                    .saturating_add(1);
                merge_scan_extras(&mut extras, sub_extras);
                shared_candidates.extend(sub_shared);
                children.push(child_node);
            }
        }

        sort_disk_children(&mut children);

        Ok((
            DiskTreeNode {
                name: node_name_str,
                path: node_path,
                size_bytes,
                apparent_bytes,
                file_count,
                dir_count,
                is_dir: true,
                modified_at,
                children,
            },
            extras,
            shared_candidates,
        ))
    }

    pub(in crate::disk_tree) fn try_scan_disk_tree_linux_statx(
        root: &Path,
        walk_root: &Path,
        root_meta: &Metadata,
        max_depth: Option<usize>,
        firmlink_policy: &FirmlinkWalkPolicy,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Result<Option<(DiskTreeNode, DiskTreeScanExtras)>, StatxScanError> {
        if cancel.is_cancelled() {
            return Err(StatxScanError::Cancelled);
        }
        let root_fd = match openat(AT_FDCWD, walk_root, dir_open_flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::EACCES | nix::errno::Errno::EPERM) => {
                let mut extras = DiskTreeScanExtras::default();
                extras.record_permission_denied(root.to_path_buf());
                return Ok(Some((
                    DiskTreeNode {
                        name: node_name(root),
                        path: root.to_path_buf(),
                        size_bytes: 0,
                        apparent_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: modified_utc(root_meta),
                        children: Vec::new(),
                    },
                    extras,
                )));
            }
            Err(_) => return Ok(None),
        };
        let Ok(root_dir) = Dir::from_fd(root_fd) else {
            return Ok(None);
        };
        let root_dev = match statx_entry(root_dir.as_raw_fd(), c".") {
            Ok(stx) => statx_dev(&stx),
            Err(StatxEntryError::Unsupported) => return Ok(None),
            Err(StatxEntryError::Skip) => return Ok(None),
        };

        let keep_limit = max_depth.unwrap_or(usize::MAX);
        match scan_dir_kept_statx(
            root_dir,
            walk_root.to_path_buf(),
            root.to_path_buf(),
            node_name(root),
            modified_utc(root_meta),
            0,
            keep_limit,
            root_dev,
            firmlink_policy,
            0,
            progress,
            cancel,
        ) {
            Ok((mut tree, mut extras, shared_candidates)) => {
                if cancel.is_cancelled() {
                    return Err(StatxScanError::Cancelled);
                }
                finalize_shared_candidates_into_tree(&mut tree, &mut extras, shared_candidates);
                Ok(Some((tree, extras)))
            }
            Err(StatxScanError::Unsupported) => Ok(None),
            Err(StatxScanError::Cancelled) => Err(StatxScanError::Cancelled),
        }
    }
}
