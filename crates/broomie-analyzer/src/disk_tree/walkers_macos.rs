use super::{
    BoundedLargeFile, DiskTreeNode, DiskTreeScanExtras, FirmlinkWalkPolicy, LargeFileEntry,
    LargeOldAcc, LargeOldFilter, LargeOldHardlinkCandidate, MeasureSharedCandidate,
    NodeProvenanceFlags, ScanProgressTracker, SharedFileCandidate, SubtreeAccumulator,
    effective_large_file_rank_bytes, finalize_large_old_acc, finalize_measured_shared,
    finalize_shared_candidates_into_tree, is_sparse_file_entry, is_virtual_pseudo_fs_root,
    macos_apfs, merge_scan_extras, modified_utc, node_name, push_large_bounded, sort_disk_children,
};

#[cfg(target_os = "macos")]
pub(super) mod macos_bulk {
    use std::cell::RefCell;
    use std::collections::BinaryHeap;
    use std::ffi::{CStr, OsString, c_char, c_int, c_void};
    use std::fs::Metadata;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU8, Ordering as AtomicOrdering};

    use chrono::{DateTime, Utc};
    use rayon::prelude::*;
    use tokio_util::sync::CancellationToken;

    use super::super::{
        BoundedLargeFile, DiskTreeNode, DiskTreeScanExtras, FirmlinkWalkPolicy, LargeFileEntry,
        LargeOldAcc, LargeOldFilter, LargeOldHardlinkCandidate, MeasureSharedCandidate,
        NodeProvenanceFlags, ScanProgressTracker, SharedFileCandidate, SubtreeAccumulator,
        effective_large_file_rank_bytes, finalize_large_old_acc, finalize_measured_shared,
        finalize_shared_candidates_into_tree, is_sparse_file_entry, is_virtual_pseudo_fs_root,
        macos_apfs, merge_scan_extras, modified_utc, node_name, push_large_bounded,
        sort_disk_children,
    };

    const ATTR_BIT_MAP_COUNT: u16 = 5;
    const ATTR_CMN_NAME: u32 = 0x0000_0001;
    const ATTR_CMN_DEVID: u32 = 0x0000_0002;
    const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
    const ATTR_CMN_MODTIME: u32 = 0x0000_0400;
    const ATTR_CMN_FLAGS: u32 = 0x0004_0000;
    const ATTR_CMN_FILEID: u32 = 0x0200_0000;
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;

    const ATTR_DIR_MOUNTSTATUS: u32 = 0x0000_0004;
    const DIR_MNTSTATUS_MNTPOINT: u32 = 0x0000_0001;

    const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
    const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;
    const ATTR_FILE_DATALENGTH: u32 = 0x0000_0200;

    const FSOPT_NOFOLLOW: u64 = 0x0000_0001;
    const FSOPT_ATTR_CMN_EXTENDED: u64 = 0x0000_0020;
    const VREG: u32 = 1;
    const VDIR: u32 = 2;

    const O_RDONLY: c_int = 0;
    const O_NOFOLLOW: c_int = 0x0100;
    const O_DIRECTORY: c_int = 0x0010_0000;

    const DOT_CSTR: &CStr = c".";

    #[repr(C)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct AttributeSet {
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AttrReference {
        data_offset: i32,
        length: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timespec64 {
        tv_sec: i64,
        tv_nsec: i64,
    }

    unsafe extern "C" {
        fn getattrlistbulk(
            dirfd: c_int,
            attr_list: *mut c_void,
            attr_buf: *mut c_void,
            attr_buf_size: usize,
            options: u64,
        ) -> c_int;
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn openat(dirfd: c_int, path: *const c_char, oflag: c_int, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    struct FdGuard(c_int);

    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an open file descriptor owned by this guard.
                unsafe {
                    close(self.0);
                }
            }
        }
    }

    thread_local! {
        static BULK_BUF: RefCell<Vec<u8>> = RefCell::new(vec![0u8; 128 * 1024]);
    }

    fn open_dir_nofollow_res(path: &Path) -> Result<FdGuard, std::io::Error> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.contains(&0) {
            return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        }
        let mut stack_buf = [0u8; 1024];
        let mut heap_buf = Vec::new();
        let c_ptr = if bytes.len() < stack_buf.len() {
            stack_buf[..bytes.len()].copy_from_slice(bytes);
            stack_buf[bytes.len()] = 0;
            stack_buf.as_ptr().cast::<c_char>()
        } else {
            heap_buf.reserve_exact(bytes.len() + 1);
            heap_buf.extend_from_slice(bytes);
            heap_buf.push(0);
            heap_buf.as_ptr().cast::<c_char>()
        };
        // SAFETY: `c_ptr` points to a NUL-terminated path buffer valid for the duration of this
        // `open` call, and no `O_CREAT` flag is passed so no mode argument is read.
        let fd = unsafe { open(c_ptr, O_RDONLY | O_DIRECTORY | O_NOFOLLOW) };
        if fd < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(FdGuard(fd))
        }
    }

    fn open_dir_nofollow(path: &Path) -> Option<FdGuard> {
        open_dir_nofollow_res(path).ok()
    }

    fn is_perm_denied(err: &std::io::Error) -> bool {
        matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
    }

    fn reopen_dir_same(dirfd: c_int) -> Option<FdGuard> {
        // SAFETY: `dirfd` is an open directory fd, `DOT_CSTR` is a static NUL-terminated `"."`
        // string, and no `O_CREAT` flag is passed so no mode argument is read.
        let fd = unsafe { openat(dirfd, DOT_CSTR.as_ptr(), O_RDONLY | O_DIRECTORY) };
        if fd < 0 { None } else { Some(FdGuard(fd)) }
    }

    unsafe fn read_unaligned_at<T: Copy>(buf: &[u8], pos: &mut usize, end: usize) -> Option<T> {
        let size = std::mem::size_of::<T>();
        let next = pos.checked_add(size)?;
        if next > end {
            return None;
        }
        // SAFETY: `pos + size <= end <= buf.len()` has been verified immediately above, and
        // `read_unaligned` handles arbitrary alignment inside packed attribute buffers.
        let val = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(*pos).cast::<T>()) };
        *pos = next;
        Some(val)
    }

    struct BulkEntry {
        name: OsString,
        is_dir: bool,
        is_reg: bool,
        is_mount_point: bool,
        dev: Option<u64>,
        file_id: u64,
        flags: u32,
        link_count: u32,
        alloc_size: u64,
        data_length: u64,
        clone_id: Option<u64>,
        modified_at: Option<DateTime<Utc>>,
    }

    fn parse_bulk_entry(
        buf: &[u8],
        entry_off: usize,
        entry_end: usize,
        apfs_state: Option<&AtomicU8>,
    ) -> Option<BulkEntry> {
        let mut pos = entry_off.checked_add(4)?;
        // SAFETY: `pos` advances strictly within `[entry_off, entry_end]` bounds inside `buf`.
        let returned: AttributeSet = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };

        let mut name = OsString::new();
        let mut dev: Option<u64> = None;
        let mut obj_type: u32 = 0;
        let mut modified_at: Option<DateTime<Utc>> = None;
        let mut flags: u32 = 0;
        let mut file_id: u64 = 0;
        let mut mount_status: u32 = 0;
        let mut link_count: u32 = 1;
        let mut alloc_size: u64 = 0;
        let mut data_length: u64 = 0;
        let mut raw_clone_id: u64 = 0;
        let mut ext_flags: u64 = 0;

        if (returned.commonattr & ATTR_CMN_NAME) != 0 {
            let ref_pos = pos;
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let attr_ref: AttrReference = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            let name_start_signed =
                (ref_pos as isize).checked_add(attr_ref.data_offset as isize)?;
            let name_start = usize::try_from(name_start_signed).ok()?;
            let name_end = name_start.checked_add(attr_ref.length as usize)?;
            if name_start < entry_off || name_end > entry_end {
                return None;
            }
            let raw_name = &buf[name_start..name_end];
            let trimmed = raw_name.split(|&b| b == 0).next().unwrap_or(raw_name);
            name = OsString::from_vec(trimmed.to_vec());
        }
        if (returned.commonattr & ATTR_CMN_DEVID) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let raw_dev: i32 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            dev = Some(u64::from(raw_dev as u32));
        }
        if (returned.commonattr & ATTR_CMN_OBJTYPE) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            obj_type = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }
        if (returned.commonattr & ATTR_CMN_MODTIME) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let ts: Timespec64 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            let nanos = u32::try_from(ts.tv_nsec.clamp(0, 999_999_999)).unwrap_or(0);
            modified_at = DateTime::from_timestamp(ts.tv_sec, nanos);
        }
        if (returned.commonattr & ATTR_CMN_FLAGS) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            flags = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }
        if (returned.commonattr & ATTR_CMN_FILEID) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            file_id = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }

        if (returned.dirattr & ATTR_DIR_MOUNTSTATUS) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            mount_status = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }

        if (returned.fileattr & ATTR_FILE_LINKCOUNT) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            link_count = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }
        if (returned.fileattr & ATTR_FILE_ALLOCSIZE) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let raw_alloc: i64 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            alloc_size = u64::try_from(raw_alloc).unwrap_or(0);
        }
        if (returned.fileattr & ATTR_FILE_DATALENGTH) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            let raw_len: i64 = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
            data_length = u64::try_from(raw_len).unwrap_or(0);
        }

        if (returned.forkattr & macos_apfs::ATTR_CMNEXT_CLONEID) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            raw_clone_id = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }
        if (returned.forkattr & macos_apfs::ATTR_CMNEXT_EXT_FLAGS) != 0 {
            // SAFETY: `pos` is checked against `entry_end` inside `read_unaligned_at`.
            ext_flags = unsafe { read_unaligned_at(buf, &mut pos, entry_end)? };
        }

        let required_fork = macos_apfs::ATTR_CMNEXT_CLONEID | macos_apfs::ATTR_CMNEXT_EXT_FLAGS;
        if let Some(state) = apfs_state {
            if (returned.forkattr & required_fork) == required_fork {
                state
                    .compare_exchange(0, 1, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                    .ok();
            } else if obj_type == VREG
                && alloc_size > 0
                && !broomie_platform::cloud::is_macos_dataless_flags(flags)
                && returned.forkattr == 0
            {
                state
                    .compare_exchange(0, 2, AtomicOrdering::Relaxed, AtomicOrdering::Relaxed)
                    .ok();
            }
        }

        let clone_id = if (returned.forkattr & required_fork) == required_fork
            && raw_clone_id != 0
            && (ext_flags & macos_apfs::EF_SHARES_ALL_BLOCKS) != 0
        {
            Some(raw_clone_id)
        } else {
            None
        };

        Some(BulkEntry {
            name,
            is_dir: obj_type == VDIR,
            is_reg: obj_type == VREG,
            is_mount_point: (mount_status & DIR_MNTSTATUS_MNTPOINT) != 0,
            dev,
            file_id,
            flags,
            link_count,
            alloc_size,
            data_length,
            clone_id,
            modified_at,
        })
    }

    fn read_bulk_entries_with_options(
        dirfd: c_int,
        attr_list: &mut AttrList,
        options: u64,
        apfs_state: Option<&AtomicU8>,
        cancel: &CancellationToken,
    ) -> Result<Vec<BulkEntry>, ()> {
        let mut entries = Vec::new();
        BULK_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            loop {
                if cancel.is_cancelled() {
                    return Err(());
                }
                // SAFETY: `dirfd` is an open directory fd, `attr_list` uses `ATTR_BIT_MAP_COUNT`,
                // and `buf` is writable for `buf.len()` bytes.
                let count = unsafe {
                    getattrlistbulk(
                        dirfd,
                        (attr_list as *mut AttrList).cast::<c_void>(),
                        buf.as_mut_ptr().cast::<c_void>(),
                        buf.len(),
                        options,
                    )
                };
                if count < 0 {
                    return Err(());
                }
                if count == 0 {
                    return Ok(());
                }

                let mut entry_off = 0usize;
                for _ in 0..count {
                    if entry_off.checked_add(24).is_none_or(|e| e > buf.len()) {
                        break;
                    }
                    // SAFETY: `entry_off + 4 <= buf.len()` is verified immediately above.
                    let entry_len = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(entry_off).cast::<u32>())
                    } as usize;
                    let Some(entry_end) = entry_off.checked_add(entry_len) else {
                        break;
                    };
                    if entry_len < 24 || entry_end > buf.len() {
                        break;
                    }
                    if let Some(item) = parse_bulk_entry(&buf, entry_off, entry_end, apfs_state) {
                        let name_bytes = item.name.as_bytes();
                        if !name_bytes.is_empty() && name_bytes != b"." && name_bytes != b".." {
                            entries.push(item);
                        }
                    }
                    entry_off = entry_end;
                }
            }
        })?;
        Ok(entries)
    }

    fn read_bulk_entries(
        dirfd: c_int,
        attr_list: &mut AttrList,
        cancel: &CancellationToken,
    ) -> Result<Vec<BulkEntry>, ()> {
        read_bulk_entries_with_options(dirfd, attr_list, FSOPT_NOFOLLOW, None, cancel)
    }

    fn read_bulk_entries_single_pass(
        dirfd: c_int,
        apfs_state: &AtomicU8,
        cancel: &CancellationToken,
    ) -> Result<Vec<BulkEntry>, ()> {
        let try_extended = apfs_state.load(AtomicOrdering::Relaxed) != 2;
        let mut attr_list = scan_attr_list(try_extended);
        let options = if try_extended {
            FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED
        } else {
            FSOPT_NOFOLLOW
        };
        match read_bulk_entries_with_options(
            dirfd,
            &mut attr_list,
            options,
            try_extended.then_some(apfs_state),
            cancel,
        ) {
            Ok(entries) => Ok(entries),
            Err(()) if try_extended && !cancel.is_cancelled() => {
                apfs_state.store(2, AtomicOrdering::Relaxed);
                let fallback_fd = reopen_dir_same(dirfd).ok_or(())?;
                let mut fallback_attrs = scan_attr_list(false);
                read_bulk_entries_with_options(
                    fallback_fd.0,
                    &mut fallback_attrs,
                    FSOPT_NOFOLLOW,
                    None,
                    cancel,
                )
            }
            Err(()) => Err(()),
        }
    }

    fn scan_attr_list(include_clones: bool) -> AttrList {
        AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS
                | ATTR_CMN_NAME
                | ATTR_CMN_DEVID
                | ATTR_CMN_OBJTYPE
                | ATTR_CMN_MODTIME
                | ATTR_CMN_FLAGS
                | ATTR_CMN_FILEID,
            volattr: 0,
            dirattr: ATTR_DIR_MOUNTSTATUS,
            fileattr: ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH,
            forkattr: if include_clones {
                macos_apfs::ATTR_CMNEXT_CLONEID | macos_apfs::ATTR_CMNEXT_EXT_FLAGS
            } else {
                0
            },
        }
    }

    fn is_bulk_file_cloud_placeholder(item: &BulkEntry, dir_path: &Path) -> bool {
        broomie_platform::cloud::is_macos_dataless_flags(item.flags)
            || (item.is_reg
                && item.alloc_size == 0
                && item.data_length > 0
                && broomie_platform::is_macos_cloud_placeholder_raw(
                    &dir_path.join(&item.name),
                    item.flags,
                    item.alloc_size,
                    item.data_length,
                ))
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_dir_rollup_bulk(
        start_dir: PathBuf,
        kept_ancestor_path: &Path,
        expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        apfs_state: &AtomicU8,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> SubtreeAccumulator {
        let mut acc = SubtreeAccumulator::default();
        let mut stack = vec![(start_dir, expected_dev)];

        while let Some((dir_path, dir_expected_dev)) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let fd_guard = match open_dir_nofollow_res(&dir_path) {
                Ok(fd) => fd,
                Err(err) => {
                    if is_perm_denied(&err) {
                        acc.extras.record_permission_denied(dir_path);
                    }
                    continue;
                }
            };
            let Ok(entries) = read_bulk_entries_single_pass(fd_guard.0, apfs_state, cancel) else {
                continue;
            };
            drop(fd_guard);

            let mut dir_files = 0u64;
            let mut dir_bytes = 0u64;
            let mut pending_subdirs: Vec<(PathBuf, u64)> = Vec::new();

            for item in entries {
                let entry_dev = item.dev.unwrap_or(dir_expected_dev);
                if item.is_dir {
                    let child_path = dir_path.join(&item.name);
                    if firmlink_policy.is_twin(&child_path) {
                        acc.extras
                            .record_provenance(child_path, NodeProvenanceFlags::FIRMLINK_TWIN);
                        continue;
                    }
                    if is_virtual_pseudo_fs_root(&child_path)
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &child_path,
                        dir_expected_dev,
                        item.dev,
                        item.is_mount_point,
                    ) else {
                        acc.extras
                            .record_provenance(child_path, NodeProvenanceFlags::SKIPPED_MOUNT);
                        continue;
                    };
                    acc.dir_count = acc.dir_count.saturating_add(1);
                    pending_subdirs.push((child_path, next_dev));
                    continue;
                }
                if !item.is_reg {
                    continue;
                }

                let is_placeholder = is_bulk_file_cloud_placeholder(&item, &dir_path);
                let raw_phys = if is_placeholder { 0 } else { item.alloc_size };
                let raw_apparent = item.data_length;
                let clone_id = if !is_placeholder && raw_phys > 0 && item.is_reg {
                    item.clone_id
                } else {
                    None
                };
                let is_hardlink = item.link_count > 1;

                if is_hardlink || clone_id.is_some() {
                    dir_files = dir_files.saturating_add(1);
                    acc.shared_candidates.push(SharedFileCandidate {
                        full_path: dir_path.join(&item.name),
                        parent_kept_path: kept_ancestor_path.to_path_buf(),
                        name: item.name.to_string_lossy().into_owned(),
                        modified_at: item.modified_at,
                        dev: entry_dev,
                        ino: item.file_id,
                        clone_id,
                        is_placeholder,
                        raw_phys,
                        raw_apparent,
                        within_keep_limit: false,
                        is_hardlink,
                    });
                    continue;
                }

                let child_name = item.name.to_string_lossy();
                if is_sparse_file_entry(&child_name, false, is_placeholder, raw_phys, raw_apparent)
                {
                    acc.extras.record_provenance(
                        dir_path.join(&item.name),
                        NodeProvenanceFlags::SPARSE_FILE,
                    );
                }

                if is_placeholder {
                    acc.extras.record_provenance(
                        dir_path.join(&item.name),
                        NodeProvenanceFlags::CLOUD_PLACEHOLDER,
                    );
                    acc.extras.cloud_stats.placeholder_files =
                        acc.extras.cloud_stats.placeholder_files.saturating_add(1);
                    acc.extras.cloud_stats.placeholder_apparent_bytes = acc
                        .extras
                        .cloud_stats
                        .placeholder_apparent_bytes
                        .saturating_add(raw_apparent);
                }
                acc.size_bytes = acc.size_bytes.saturating_add(raw_phys);
                acc.apparent_bytes = acc.apparent_bytes.saturating_add(raw_apparent);
                acc.file_count = acc.file_count.saturating_add(1);
                dir_files = dir_files.saturating_add(1);
                dir_bytes = dir_bytes.saturating_add(raw_phys);
            }

            progress.record_batch(dir_files, dir_bytes);

            if pending_subdirs.len() >= 2
                && rayon::current_num_threads() > 1
                && !cancel.is_cancelled()
            {
                let sub_acc = pending_subdirs
                    .into_par_iter()
                    .map(|(sub, sub_dev)| {
                        scan_dir_rollup_bulk(
                            sub,
                            kept_ancestor_path,
                            sub_dev,
                            firmlink_policy,
                            apfs_state,
                            progress,
                            cancel,
                        )
                    })
                    .reduce(SubtreeAccumulator::default, |mut a, b| {
                        a.merge(b);
                        a
                    });
                acc.merge(sub_acc);
            } else {
                stack.extend(pending_subdirs);
            }
        }

        acc
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_dir_kept_bulk(
        fs_dir: PathBuf,
        node_path: PathBuf,
        node_name_str: String,
        modified_at: Option<DateTime<Utc>>,
        pre_fd: Option<FdGuard>,
        depth: usize,
        keep_limit: usize,
        expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        apfs_state: &AtomicU8,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Result<(DiskTreeNode, DiskTreeScanExtras, Vec<SharedFileCandidate>), ()> {
        if cancel.is_cancelled() {
            return Err(());
        }

        let is_root = pre_fd.is_some();
        let fd_guard = match pre_fd {
            Some(fd) => fd,
            None => match open_dir_nofollow_res(&fs_dir) {
                Ok(fd) => fd,
                Err(err) => {
                    if !is_root && !cancel.is_cancelled() {
                        let mut extras = DiskTreeScanExtras::default();
                        if is_perm_denied(&err) {
                            extras.record_permission_denied(node_path.clone());
                        }
                        return Ok((
                            DiskTreeNode {
                                name: node_name_str,
                                path: node_path,
                                size_bytes: 0,
                                apparent_bytes: 0,
                                file_count: 0,
                                dir_count: 0,
                                is_dir: true,
                                modified_at,
                                children: Vec::new(),
                            },
                            extras,
                            Vec::new(),
                        ));
                    }
                    return Err(());
                }
            },
        };
        let Ok(entries) = read_bulk_entries_single_pass(fd_guard.0, apfs_state, cancel) else {
            return if !is_root && !cancel.is_cancelled() {
                Ok((
                    DiskTreeNode {
                        name: node_name_str,
                        path: node_path,
                        size_bytes: 0,
                        apparent_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                        is_dir: true,
                        modified_at,
                        children: Vec::new(),
                    },
                    DiskTreeScanExtras::default(),
                    Vec::new(),
                ))
            } else {
                Err(())
            };
        };

        if depth >= keep_limit {
            let mut acc = SubtreeAccumulator::default();
            drop(fd_guard);

            let mut dir_files = 0u64;
            let mut dir_bytes = 0u64;
            let mut pending_subdirs: Vec<(PathBuf, u64)> = Vec::new();

            for item in entries {
                let entry_dev = item.dev.unwrap_or(expected_dev);
                if item.is_dir {
                    let child_path = fs_dir.join(&item.name);
                    if firmlink_policy.is_twin(&child_path) {
                        acc.extras
                            .record_provenance(child_path, NodeProvenanceFlags::FIRMLINK_TWIN);
                        continue;
                    }
                    if is_virtual_pseudo_fs_root(&child_path)
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &child_path,
                        expected_dev,
                        item.dev,
                        item.is_mount_point,
                    ) else {
                        acc.extras
                            .record_provenance(child_path, NodeProvenanceFlags::SKIPPED_MOUNT);
                        continue;
                    };
                    acc.dir_count = acc.dir_count.saturating_add(1);
                    pending_subdirs.push((child_path, next_dev));
                    continue;
                }
                if !item.is_reg {
                    continue;
                }

                let is_placeholder = is_bulk_file_cloud_placeholder(&item, &fs_dir);
                let raw_phys = if is_placeholder { 0 } else { item.alloc_size };
                let raw_apparent = item.data_length;
                let clone_id = if !is_placeholder && raw_phys > 0 && item.is_reg {
                    item.clone_id
                } else {
                    None
                };
                let is_hardlink = item.link_count > 1;

                if is_hardlink || clone_id.is_some() {
                    dir_files = dir_files.saturating_add(1);
                    acc.shared_candidates.push(SharedFileCandidate {
                        full_path: fs_dir.join(&item.name),
                        parent_kept_path: node_path.clone(),
                        name: item.name.to_string_lossy().into_owned(),
                        modified_at: item.modified_at,
                        dev: entry_dev,
                        ino: item.file_id,
                        clone_id,
                        is_placeholder,
                        raw_phys,
                        raw_apparent,
                        within_keep_limit: false,
                        is_hardlink,
                    });
                    continue;
                }

                let child_name = item.name.to_string_lossy();
                if is_sparse_file_entry(&child_name, false, is_placeholder, raw_phys, raw_apparent)
                {
                    acc.extras.record_provenance(
                        fs_dir.join(&item.name),
                        NodeProvenanceFlags::SPARSE_FILE,
                    );
                }

                if is_placeholder {
                    acc.extras.record_provenance(
                        fs_dir.join(&item.name),
                        NodeProvenanceFlags::CLOUD_PLACEHOLDER,
                    );
                    acc.extras.cloud_stats.placeholder_files =
                        acc.extras.cloud_stats.placeholder_files.saturating_add(1);
                    acc.extras.cloud_stats.placeholder_apparent_bytes = acc
                        .extras
                        .cloud_stats
                        .placeholder_apparent_bytes
                        .saturating_add(raw_apparent);
                }
                acc.size_bytes = acc.size_bytes.saturating_add(raw_phys);
                acc.apparent_bytes = acc.apparent_bytes.saturating_add(raw_apparent);
                acc.file_count = acc.file_count.saturating_add(1);
                dir_files = dir_files.saturating_add(1);
                dir_bytes = dir_bytes.saturating_add(raw_phys);
            }

            progress.record_batch(dir_files, dir_bytes);

            if !pending_subdirs.is_empty() && !cancel.is_cancelled() {
                let sub_acc = if pending_subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                    pending_subdirs
                        .into_par_iter()
                        .map(|(sub, sub_dev)| {
                            scan_dir_rollup_bulk(
                                sub,
                                &node_path,
                                sub_dev,
                                firmlink_policy,
                                apfs_state,
                                progress,
                                cancel,
                            )
                        })
                        .reduce(SubtreeAccumulator::default, |mut a, b| {
                            a.merge(b);
                            a
                        })
                } else {
                    let mut merged = SubtreeAccumulator::default();
                    for (sub, sub_dev) in pending_subdirs {
                        merged.merge(scan_dir_rollup_bulk(
                            sub,
                            &node_path,
                            sub_dev,
                            firmlink_policy,
                            apfs_state,
                            progress,
                            cancel,
                        ));
                    }
                    merged
                };
                acc.merge(sub_acc);
            }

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

        drop(fd_guard);

        let mut size_bytes = 0u64;
        let mut apparent_bytes = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        let mut extras = DiskTreeScanExtras::default();
        let mut shared_candidates = Vec::new();
        let mut children: Vec<DiskTreeNode> = Vec::with_capacity(entries.len());
        let mut subdirs: Vec<(PathBuf, String, Option<DateTime<Utc>>, u64)> = Vec::new();
        let mut dir_files = 0u64;
        let mut dir_bytes = 0u64;

        for item in entries {
            let entry_dev = item.dev.unwrap_or(expected_dev);
            let child_path = fs_dir.join(&item.name);
            let child_name = item.name.to_string_lossy().into_owned();
            if item.is_dir {
                if firmlink_policy.is_twin(&child_path) {
                    extras
                        .record_provenance(child_path.clone(), NodeProvenanceFlags::FIRMLINK_TWIN);
                    children.push(DiskTreeNode {
                        name: child_name,
                        path: child_path,
                        size_bytes: 0,
                        apparent_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: item.modified_at,
                        children: Vec::new(),
                    });
                    continue;
                }
                if is_virtual_pseudo_fs_root(&child_path)
                    || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                {
                    continue;
                }
                let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                    &child_path,
                    expected_dev,
                    item.dev,
                    item.is_mount_point,
                ) else {
                    extras
                        .record_provenance(child_path.clone(), NodeProvenanceFlags::SKIPPED_MOUNT);
                    children.push(DiskTreeNode {
                        name: child_name,
                        path: child_path,
                        size_bytes: 0,
                        apparent_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: item.modified_at,
                        children: Vec::new(),
                    });
                    continue;
                };
                subdirs.push((child_path, child_name, item.modified_at, next_dev));
                continue;
            }
            if !item.is_reg {
                continue;
            }

            let is_placeholder = broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                || (item.is_reg
                    && broomie_platform::is_macos_cloud_placeholder_raw(
                        &child_path,
                        item.flags,
                        item.alloc_size,
                        item.data_length,
                    ));
            let raw_phys = if is_placeholder { 0 } else { item.alloc_size };
            let raw_apparent = item.data_length;
            let clone_id = if !is_placeholder && raw_phys > 0 && item.is_reg {
                item.clone_id
            } else {
                None
            };
            let is_hardlink = item.link_count > 1;

            if is_hardlink || clone_id.is_some() {
                dir_files = dir_files.saturating_add(1);
                shared_candidates.push(SharedFileCandidate {
                    full_path: child_path,
                    parent_kept_path: node_path.clone(),
                    name: child_name,
                    modified_at: item.modified_at,
                    dev: entry_dev,
                    ino: item.file_id,
                    clone_id,
                    is_placeholder,
                    raw_phys,
                    raw_apparent,
                    within_keep_limit: true,
                    is_hardlink,
                });
                continue;
            }

            if is_sparse_file_entry(&child_name, false, is_placeholder, raw_phys, raw_apparent) {
                extras.record_provenance(child_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
            }

            if is_placeholder {
                extras
                    .record_provenance(child_path.clone(), NodeProvenanceFlags::CLOUD_PLACEHOLDER);
                extras.cloud_stats.placeholder_files =
                    extras.cloud_stats.placeholder_files.saturating_add(1);
                extras.cloud_stats.placeholder_apparent_bytes = extras
                    .cloud_stats
                    .placeholder_apparent_bytes
                    .saturating_add(raw_apparent);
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
                modified_at: item.modified_at,
                children: Vec::new(),
            });
        }

        progress.record_batch(dir_files, dir_bytes);

        if !subdirs.is_empty() && !cancel.is_cancelled() {
            let sub_results: Vec<_> = if subdirs.len() >= 2 && rayon::current_num_threads() > 1 {
                subdirs
                    .into_par_iter()
                    .filter_map(|(sub_fs, sub_name, sub_mod, sub_dev)| {
                        scan_dir_kept_bulk(
                            sub_fs.clone(),
                            sub_fs,
                            sub_name,
                            sub_mod,
                            None,
                            depth + 1,
                            keep_limit,
                            sub_dev,
                            firmlink_policy,
                            apfs_state,
                            progress,
                            cancel,
                        )
                        .ok()
                    })
                    .collect()
            } else {
                subdirs
                    .into_iter()
                    .filter_map(|(sub_fs, sub_name, sub_mod, sub_dev)| {
                        scan_dir_kept_bulk(
                            sub_fs.clone(),
                            sub_fs,
                            sub_name,
                            sub_mod,
                            None,
                            depth + 1,
                            keep_limit,
                            sub_dev,
                            firmlink_policy,
                            apfs_state,
                            progress,
                            cancel,
                        )
                        .ok()
                    })
                    .collect()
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

    pub(in crate::disk_tree) fn try_scan_disk_tree_getattrlistbulk(
        root: &Path,
        walk_root: &Path,
        root_meta: &Metadata,
        max_depth: Option<usize>,
        firmlink_policy: &FirmlinkWalkPolicy,
        progress: &ScanProgressTracker<'_>,
        cancel: &CancellationToken,
    ) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
        use std::os::unix::fs::MetadataExt;
        if cancel.is_cancelled() {
            return None;
        }
        let root_dev = root_meta.dev();
        let root_fd = open_dir_nofollow(walk_root)?;
        let keep_limit = max_depth.unwrap_or(usize::MAX);
        let apfs_state = AtomicU8::new(0);

        let (mut tree, mut extras, shared_candidates) = scan_dir_kept_bulk(
            walk_root.to_path_buf(),
            root.to_path_buf(),
            node_name(root),
            modified_utc(root_meta),
            Some(root_fd),
            0,
            keep_limit,
            root_dev,
            firmlink_policy,
            &apfs_state,
            progress,
            cancel,
        )
        .ok()?;

        if cancel.is_cancelled() {
            return None;
        }

        finalize_shared_candidates_into_tree(&mut tree, &mut extras, shared_candidates);
        Some((tree, extras))
    }

    fn large_old_attr_list() -> AttrList {
        AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS
                | ATTR_CMN_NAME
                | ATTR_CMN_DEVID
                | ATTR_CMN_OBJTYPE
                | ATTR_CMN_MODTIME
                | ATTR_CMN_FLAGS
                | ATTR_CMN_FILEID,
            volattr: 0,
            dirattr: ATTR_DIR_MOUNTSTATUS,
            fileattr: ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH,
            forkattr: 0,
        }
    }

    fn scan_large_old_dir_bulk(
        start_dir: PathBuf,
        expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        filter: &LargeOldFilter,
        now: DateTime<Utc>,
        cancel: &CancellationToken,
    ) -> LargeOldAcc {
        let mut acc = LargeOldAcc::with_capacity(filter.top);
        let mut stack = vec![(start_dir, expected_dev)];

        while let Some((dir_path, dir_expected_dev)) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let Some(fd_guard) = open_dir_nofollow(&dir_path) else {
                continue;
            };
            let mut attr_list = large_old_attr_list();
            let Ok(entries) = read_bulk_entries(fd_guard.0, &mut attr_list, cancel) else {
                continue;
            };
            drop(fd_guard);

            let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
            for item in entries {
                if item.is_dir {
                    let sub = dir_path.join(&item.name);
                    if firmlink_policy.is_twin(&sub)
                        || is_virtual_pseudo_fs_root(&sub)
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    if let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &sub,
                        dir_expected_dev,
                        item.dev,
                        item.is_mount_point,
                    ) {
                        subdirs.push((sub, next_dev));
                    }
                    continue;
                }
                if !item.is_reg {
                    continue;
                }
                let is_cloud_placeholder = is_bulk_file_cloud_placeholder(&item, &dir_path);
                if is_cloud_placeholder && !filter.include_cloud_placeholders {
                    continue;
                }
                let size_bytes = item.data_length;
                if size_bytes < filter.min_size_bytes {
                    continue;
                }
                let allocated_bytes = if is_cloud_placeholder {
                    0
                } else {
                    item.alloc_size
                };
                if !is_cloud_placeholder && allocated_bytes < filter.min_size_bytes {
                    continue;
                }
                let is_hardlink = item.link_count > 1;
                let effective_alloc = if is_cloud_placeholder {
                    0
                } else {
                    allocated_bytes
                };
                if !is_hardlink
                    && acc.heap.len() == filter.top
                    && let Some(worst) = acc.heap.peek()
                    && (effective_alloc, size_bytes)
                        < (
                            effective_large_file_rank_bytes(&worst.0),
                            worst.0.size_bytes,
                        )
                {
                    continue;
                }
                let Some(modified_at) = item.modified_at else {
                    continue;
                };
                let age_days = now
                    .signed_duration_since(modified_at)
                    .num_days()
                    .max(0)
                    .cast_unsigned();
                if let Some(min_age) = filter.min_age_days
                    && age_days < min_age
                {
                    continue;
                }
                let entry_path = dir_path.join(&item.name);
                let cloud_provider = if is_cloud_placeholder {
                    broomie_platform::detect_cloud_provider_for_path(&entry_path)
                        .map(|p| p.display_name().to_string())
                } else {
                    None
                };
                let entry_rec = LargeFileEntry {
                    path: entry_path,
                    size_bytes,
                    allocated_bytes,
                    is_cloud_placeholder,
                    cloud_provider,
                    age_days,
                    modified_at,
                };
                if is_hardlink {
                    acc.hardlinks.push(LargeOldHardlinkCandidate {
                        dev: item.dev.unwrap_or(dir_expected_dev),
                        ino: item.file_id,
                        entry: entry_rec,
                    });
                } else {
                    push_large_bounded(&mut acc.heap, filter.top, BoundedLargeFile(entry_rec));
                }
            }

            if subdirs.len() >= 2 && rayon::current_num_threads() > 1 && !cancel.is_cancelled() {
                let merged = subdirs
                    .into_par_iter()
                    .map(|(sub, sub_dev)| {
                        scan_large_old_dir_bulk(sub, sub_dev, firmlink_policy, filter, now, cancel)
                    })
                    .reduce(
                        || LargeOldAcc::with_capacity(filter.top),
                        |mut a, b| {
                            a.merge(b, filter.top);
                            a
                        },
                    );
                acc.merge(merged, filter.top);
            } else {
                stack.extend(subdirs);
            }
        }

        acc
    }

    pub(in crate::disk_tree) fn try_find_large_old_files_bulk(
        walk_root: &Path,
        root_meta: &Metadata,
        firmlink_policy: &FirmlinkWalkPolicy,
        filter: &LargeOldFilter,
        now: DateTime<Utc>,
        cancel: &CancellationToken,
    ) -> Option<Vec<LargeFileEntry>> {
        use std::os::unix::fs::MetadataExt;
        if cancel.is_cancelled() {
            return None;
        }
        let root_fd = open_dir_nofollow(walk_root)?;
        let mut attr_list = large_old_attr_list();
        let root_entries = read_bulk_entries(root_fd.0, &mut attr_list, cancel).ok()?;
        drop(root_fd);

        let root_dev = root_meta.dev();
        let mut acc = LargeOldAcc::with_capacity(filter.top);
        let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
        for item in root_entries {
            if item.is_dir {
                let sub = walk_root.join(&item.name);
                if firmlink_policy.is_twin(&sub)
                    || is_virtual_pseudo_fs_root(&sub)
                    || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                {
                    continue;
                }
                if let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                    &sub,
                    root_dev,
                    item.dev,
                    item.is_mount_point,
                ) {
                    subdirs.push((sub, next_dev));
                }
                continue;
            }
            if !item.is_reg {
                continue;
            }
            let is_cloud_placeholder = is_bulk_file_cloud_placeholder(&item, walk_root);
            if is_cloud_placeholder && !filter.include_cloud_placeholders {
                continue;
            }
            let size_bytes = item.data_length;
            if size_bytes < filter.min_size_bytes {
                continue;
            }
            let allocated_bytes = if is_cloud_placeholder {
                0
            } else {
                item.alloc_size
            };
            if !is_cloud_placeholder && allocated_bytes < filter.min_size_bytes {
                continue;
            }
            let Some(modified_at) = item.modified_at else {
                continue;
            };
            let age_days = now
                .signed_duration_since(modified_at)
                .num_days()
                .max(0)
                .cast_unsigned();
            if let Some(min_age) = filter.min_age_days
                && age_days < min_age
            {
                continue;
            }
            let entry_path = walk_root.join(&item.name);
            let cloud_provider = if is_cloud_placeholder {
                broomie_platform::detect_cloud_provider_for_path(&entry_path)
                    .map(|p| p.display_name().to_string())
            } else {
                None
            };
            let entry_rec = LargeFileEntry {
                path: entry_path,
                size_bytes,
                allocated_bytes,
                is_cloud_placeholder,
                cloud_provider,
                age_days,
                modified_at,
            };
            if item.link_count > 1 {
                acc.hardlinks.push(LargeOldHardlinkCandidate {
                    dev: item.dev.unwrap_or(root_dev),
                    ino: item.file_id,
                    entry: entry_rec,
                });
            } else {
                push_large_bounded(&mut acc.heap, filter.top, BoundedLargeFile(entry_rec));
            }
        }

        if !subdirs.is_empty() && !cancel.is_cancelled() {
            let sub_acc = subdirs
                .into_par_iter()
                .map(|(sub, sub_dev)| {
                    scan_large_old_dir_bulk(sub, sub_dev, firmlink_policy, filter, now, cancel)
                })
                .reduce(
                    || LargeOldAcc::with_capacity(filter.top),
                    |mut a, b| {
                        a.merge(b, filter.top);
                        a
                    },
                );
            acc.merge(sub_acc, filter.top);
        }

        if cancel.is_cancelled() {
            return None;
        }
        Some(finalize_large_old_acc(acc, filter.top))
    }

    #[derive(Default)]
    struct MeasureAcc {
        total: u64,
        shared: Vec<super::super::MeasureSharedCandidate>,
    }

    impl MeasureAcc {
        fn merge(&mut self, other: Self) {
            self.total = self.total.saturating_add(other.total);
            self.shared.extend(other.shared);
        }
    }

    fn measure_dir_bulk_inner(
        start_dir: PathBuf,
        expected_dev: u64,
        firmlink_policy: &FirmlinkWalkPolicy,
        min_age_days: Option<u64>,
        now: DateTime<Utc>,
        apfs_state: &AtomicU8,
        cancel: &CancellationToken,
    ) -> MeasureAcc {
        let mut acc = MeasureAcc::default();
        let mut stack = vec![(start_dir, expected_dev)];

        while let Some((dir_path, dir_expected_dev)) = stack.pop() {
            if cancel.is_cancelled() {
                break;
            }
            let Some(fd_guard) = open_dir_nofollow(&dir_path) else {
                continue;
            };
            let Ok(entries) = read_bulk_entries_single_pass(fd_guard.0, apfs_state, cancel) else {
                continue;
            };
            drop(fd_guard);

            let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
            for item in entries {
                let entry_dev = item.dev.unwrap_or(dir_expected_dev);
                if item.is_dir {
                    let sub = dir_path.join(&item.name);
                    if firmlink_policy.is_twin(&sub)
                        || is_virtual_pseudo_fs_root(&sub)
                        || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                    {
                        continue;
                    }
                    if let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                        &sub,
                        dir_expected_dev,
                        item.dev,
                        item.is_mount_point,
                    ) {
                        subdirs.push((sub, next_dev));
                    }
                    continue;
                }
                if broomie_platform::cloud::is_macos_dataless_flags(item.flags) {
                    continue;
                }
                if let Some(min_days) = min_age_days {
                    let Some(mod_at) = item.modified_at else {
                        continue;
                    };
                    let age_days = now
                        .signed_duration_since(mod_at)
                        .num_days()
                        .max(0)
                        .cast_unsigned();
                    if age_days < min_days {
                        continue;
                    }
                }
                let phys = item.alloc_size;
                if phys == 0 {
                    continue;
                }
                let clone_id = if item.is_reg { item.clone_id } else { None };
                let is_hardlink = item.link_count > 1;
                if is_hardlink || clone_id.is_some() {
                    acc.shared.push(super::super::MeasureSharedCandidate {
                        path: dir_path.join(&item.name),
                        dev: entry_dev,
                        ino: item.file_id,
                        clone_id,
                        phys,
                        is_hardlink,
                    });
                } else {
                    acc.total = acc.total.saturating_add(phys);
                }
            }

            if subdirs.len() >= 2 && rayon::current_num_threads() > 1 && !cancel.is_cancelled() {
                let sub = subdirs
                    .into_par_iter()
                    .map(|(s, sub_dev)| {
                        measure_dir_bulk_inner(
                            s,
                            sub_dev,
                            firmlink_policy,
                            min_age_days,
                            now,
                            apfs_state,
                            cancel,
                        )
                    })
                    .reduce(MeasureAcc::default, |mut a, b| {
                        a.merge(b);
                        a
                    });
                acc.merge(sub);
            } else {
                stack.extend(subdirs);
            }
        }

        acc
    }

    pub(in crate::disk_tree) fn try_measure_dir_physical_bytes_bulk(
        walk_root: &Path,
        root_meta: &Metadata,
        firmlink_policy: &FirmlinkWalkPolicy,
        min_age_days: Option<u64>,
        now: DateTime<Utc>,
        cancel: &CancellationToken,
    ) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        let root_fd = open_dir_nofollow(walk_root)?;
        let apfs_state = AtomicU8::new(0);
        let root_entries = read_bulk_entries_single_pass(root_fd.0, &apfs_state, cancel).ok()?;
        drop(root_fd);

        let root_dev = root_meta.dev();
        let mut acc = MeasureAcc::default();
        let mut subdirs: Vec<(PathBuf, u64)> = Vec::new();
        for item in root_entries {
            let entry_dev = item.dev.unwrap_or(root_dev);
            if item.is_dir {
                let sub = walk_root.join(&item.name);
                if firmlink_policy.is_twin(&sub)
                    || is_virtual_pseudo_fs_root(&sub)
                    || broomie_platform::cloud::is_macos_dataless_flags(item.flags)
                {
                    continue;
                }
                if let Some(next_dev) = firmlink_policy.next_dev_if_allowed(
                    &sub,
                    root_dev,
                    item.dev,
                    item.is_mount_point,
                ) {
                    subdirs.push((sub, next_dev));
                }
                continue;
            }
            if broomie_platform::cloud::is_macos_dataless_flags(item.flags) {
                continue;
            }
            if let Some(min_days) = min_age_days {
                let Some(mod_at) = item.modified_at else {
                    continue;
                };
                let age_days = now
                    .signed_duration_since(mod_at)
                    .num_days()
                    .max(0)
                    .cast_unsigned();
                if age_days < min_days {
                    continue;
                }
            }
            let phys = item.alloc_size;
            if phys == 0 {
                continue;
            }
            let clone_id = if item.is_reg { item.clone_id } else { None };
            let is_hardlink = item.link_count > 1;
            if is_hardlink || clone_id.is_some() {
                acc.shared.push(super::super::MeasureSharedCandidate {
                    path: walk_root.join(&item.name),
                    dev: entry_dev,
                    ino: item.file_id,
                    clone_id,
                    phys,
                    is_hardlink,
                });
            } else {
                acc.total = acc.total.saturating_add(phys);
            }
        }

        if !subdirs.is_empty() && !cancel.is_cancelled() {
            let sub = subdirs
                .into_par_iter()
                .map(|(s, sub_dev)| {
                    measure_dir_bulk_inner(
                        s,
                        sub_dev,
                        firmlink_policy,
                        min_age_days,
                        now,
                        &apfs_state,
                        cancel,
                    )
                })
                .reduce(MeasureAcc::default, |mut a, b| {
                    a.merge(b);
                    a
                });
            acc.merge(sub);
        }

        if cancel.is_cancelled() {
            return Some(0);
        }

        Some(super::super::finalize_measured_shared(
            acc.total, acc.shared,
        ))
    }
}
