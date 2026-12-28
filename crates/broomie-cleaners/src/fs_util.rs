use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

pub use broomie_platform::is_container_or_vm_storage_path;
use broomie_platform::{
    ProcessInfo, StandardPaths, collect_mount_points_under, detect_cloud_provider_for_path,
    is_cloud_placeholder, is_read_only_filesystem,
};
use globset::{Glob, GlobBuilder, GlobMatcher, GlobSet, GlobSetBuilder};
use jwalk::{ClientState, WalkDir, WalkDirGeneric};
use tokio::runtime::RuntimeFlavor;
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::traits::{CleanerProgress, ScanContext};

/// O(depth) path-overlap deduplication set tracking exact paths and all strict ancestor prefixes.
///
/// Callers must normalize paths consistently (e.g. via `normalize_dedup_path` for case-insensitive
/// Windows/macOS semantics and `\\?\` stripping) before inserting or querying.
#[derive(Default)]
pub(crate) struct PathDedupSet {
    paths: HashSet<PathBuf>,
    strict_ancestors: HashSet<PathBuf>,
}

impl PathDedupSet {
    pub(crate) fn overlaps(&self, path: &Path) -> bool {
        if self.strict_ancestors.contains(path) {
            return true;
        }
        path.ancestors()
            .any(|ancestor| self.paths.contains(ancestor))
    }

    pub(crate) fn insert(&mut self, path: PathBuf) {
        let mut cur = path.parent();
        while let Some(parent) = cur {
            if !self.strict_ancestors.insert(parent.to_path_buf()) {
                break;
            }
            cur = parent.parent();
        }
        self.paths.insert(path);
    }
}

pub(crate) const MIN_TEMP_ENTRY_AGE: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const VAR_TMP_MIN_ENTRY_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Returns the effective Unix UID of the current process.
#[cfg(unix)]
pub(crate) fn current_unix_uid() -> Option<u32> {
    Some(nix::unistd::geteuid().as_raw())
}

static JWALK_POOL: OnceLock<Option<Arc<rayon::ThreadPool>>> = OnceLock::new();

thread_local! {
    static IN_JWALK_POOL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(crate) fn shared_jwalk_pool() -> Option<&'static Arc<rayon::ThreadPool>> {
    JWALK_POOL
        .get_or_init(|| {
            let threads = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(4, 6));
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(|idx| format!("broomie-jwalk-{idx}"))
                .start_handler(|_| IN_JWALK_POOL.with(|c| c.set(true)))
                .exit_handler(|_| IN_JWALK_POOL.with(|c| c.set(false)))
                .build()
                .map(Arc::new)
                .ok()
        })
        .as_ref()
}

pub(crate) fn in_jwalk_pool() -> bool {
    IN_JWALK_POOL.with(|c| c.get())
}

/// Converts a `jwalk` busy-timeout error into `CleanerError::Io(TimedOut)` so
/// [`run_walk_with_serial_fallback`] can retry serially without emitting spurious warnings.
pub(crate) fn jwalk_busy_to_timed_out(
    path: &Path,
    context: &str,
    err: &jwalk::Error,
) -> CleanerError {
    let thread = std::thread::current()
        .name()
        .unwrap_or("unnamed")
        .to_string();
    tracing::debug!(
        path = %path.display(),
        context,
        pool_mode = "isolated_jwalk",
        %thread,
        io_kind = ?std::io::ErrorKind::TimedOut,
        error_code = "FS_WALK_BUSY",
        error = %err,
        "jwalk busy timeout on parallel pool; requesting serial fallback"
    );
    CleanerError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        err.to_string(),
    ))
}

/// Creates a serial `jwalk::WalkDir` (safe inside `rayon::into_par_iter()` without deadlocking).
pub(crate) fn serial_walk_dir(path: &Path) -> WalkDir {
    serial_walk_dir_generic::<((), ())>(path)
}

/// Creates a serial `jwalk::WalkDirGeneric` (safe inside any Rayon worker without deadlocking).
pub(crate) fn serial_walk_dir_generic<C: ClientState>(path: &Path) -> WalkDirGeneric<C> {
    WalkDirGeneric::<C>::new(path)
        .parallelism(jwalk::Parallelism::Serial)
        .follow_links(false)
        .skip_hidden(false)
}

/// Runs a `jwalk` traversal on the shared bounded 4–6 thread `JWALK_POOL` so concurrent cleaner
/// modules and `HomeProjectScanner` tasks scan in parallel without falling back to a single
/// thread, falling back serially only when invoked re-entrantly from inside `JWALK_POOL` or if
/// `jwalk` reports `TimedOut` (`is_busy()`).
pub(crate) fn run_walk_generic_with_serial_fallback<C, T, F>(
    path: &Path,
    mut run: F,
) -> Result<T, CleanerError>
where
    C: ClientState,
    F: FnMut(WalkDirGeneric<C>) -> Result<T, CleanerError>,
{
    if IN_JWALK_POOL.with(|c| c.get()) {
        return run(serial_walk_dir_generic::<C>(path));
    }
    let Some(pool) = shared_jwalk_pool() else {
        return run(serial_walk_dir_generic::<C>(path));
    };
    let parallel_walker = WalkDirGeneric::<C>::new(path)
        .parallelism(jwalk::Parallelism::RayonExistingPool {
            pool: Arc::clone(pool),
            busy_timeout: None,
        })
        .follow_links(false)
        .skip_hidden(false);

    match run(parallel_walker) {
        Err(CleanerError::Io(ref err)) if err.kind() == std::io::ErrorKind::TimedOut => {
            let thread = std::thread::current()
                .name()
                .unwrap_or("unnamed")
                .to_string();
            tracing::debug!(
                path = %path.display(),
                pool_mode = "isolated_jwalk",
                %thread,
                io_kind = ?err.kind(),
                os_errno = err.raw_os_error(),
                error_code = "FS_WALK_BUSY",
                error = %err,
                "jwalk busy timeout on dedicated pool; retrying serially"
            );
            run(serial_walk_dir_generic::<C>(path))
        }
        other => other,
    }
}

/// Runs a `jwalk::WalkDir` traversal via [`run_walk_generic_with_serial_fallback`].
pub(crate) fn run_walk_with_serial_fallback<T, F>(path: &Path, run: F) -> Result<T, CleanerError>
where
    F: FnMut(WalkDir) -> Result<T, CleanerError>,
{
    run_walk_generic_with_serial_fallback::<((), ()), T, F>(path, run)
}

/// Returns `true` if `meta` represents a symlink or (on Windows) a reparse point such as
/// an NTFS directory junction or volume mount point.
#[allow(clippy::needless_bool)]
pub(crate) fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Returns allocated on-disk bytes for a non-symlink, non-reparse regular file.
///
/// - Unix: `st_blocks * 512` (handles sparse holes cleanly).
/// - Windows: returns `0` for dehydrated cloud placeholders and uses NTFS
///   `GetFileInformationByHandleEx(FileCompressionInfo)` for sparse/compressed files.
pub(crate) fn allocated_regular_file_bytes(path: &Path, meta: &std::fs::Metadata) -> u64 {
    if is_symlink_or_reparse_point(meta) || !meta.is_file() {
        return 0;
    }
    #[cfg(unix)]
    {
        let _ = path;
        use std::os::unix::fs::MetadataExt;
        meta.blocks().saturating_mul(512)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_SPARSE_FILE,
        };
        const FILE_ATTRIBUTE_PINNED: u32 = 0x0008_0000;
        const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
        const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

        let attrs = meta.file_attributes();
        if (attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN)) != 0
            || ((attrs & FILE_ATTRIBUTE_OFFLINE) != 0 && (attrs & FILE_ATTRIBUTE_PINNED) == 0)
        {
            return 0;
        }
        if (attrs & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED)) != 0
            && let Some(actual) = query_windows_compressed_file_size(path)
        {
            return actual;
        }
        meta.len()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        meta.len()
    }
}

#[cfg(windows)]
fn query_windows_compressed_file_size(path: &Path) -> Option<u64> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_COMPRESSION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileCompressionInfo, GetFileInformationByHandleEx, OPEN_EXISTING,
    };

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` was returned by `CreateFileW` and has not yet been closed.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated UTF-16 and security/template pointers are null per `CreateFileW`.
    let raw_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
        return None;
    }
    let _guard = HandleGuard(raw_handle);

    let mut comp_info = FILE_COMPRESSION_INFO::default();
    // SAFETY: `raw_handle` is a valid open file handle and `comp_info` holds `FILE_COMPRESSION_INFO`.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            raw_handle,
            FileCompressionInfo,
            (&raw mut comp_info).cast::<c_void>(),
            std::mem::size_of::<FILE_COMPRESSION_INFO>() as u32,
        )
    };
    (ok != 0 && comp_info.CompressedFileSize >= 0).then_some(comp_info.CompressedFileSize as u64)
}

/// Returns `true` if `path` exists as a non-symlink, non-reparse-point directory.
pub(crate) fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !is_symlink_or_reparse_point(&meta) && meta.is_dir())
}

/// Returns `true` if `path` is a non-symlink file/directory strictly older than `min_age`
/// (fail-closed: returns `false` if mtime is unavailable, in the future, or bounded walk hits cap).
pub(crate) fn is_temp_entry_aged_at_least(
    path: &Path,
    meta: &std::fs::Metadata,
    min_age: Duration,
) -> bool {
    if is_symlink_or_reparse_point(meta) {
        return false;
    }
    let now = SystemTime::now();
    let Ok(root_mtime) = meta.modified() else {
        return false;
    };
    let Ok(root_age) = now.duration_since(root_mtime) else {
        return false;
    };
    if root_age < min_age {
        return false;
    }
    if !meta.is_dir() {
        return true;
    }

    let mut visited = 0usize;
    for entry_res in serial_walk_dir(path).max_depth(4) {
        visited += 1;
        if visited > 512 {
            return false;
        }
        let Ok(entry) = entry_res else {
            return false;
        };
        if entry.depth() > 3 || entry.file_type().is_symlink() {
            return false;
        }
        if entry.depth() == 0 {
            continue;
        }
        let Ok(emeta) = entry.metadata() else {
            return false;
        };
        if is_symlink_or_reparse_point(&emeta) {
            return false;
        }
        let Ok(mtime) = emeta.modified() else {
            return false;
        };
        let Ok(age) = now.duration_since(mtime) else {
            return false;
        };
        if age < min_age {
            return false;
        }
    }
    true
}

/// Measures total apparent bytes and file count for `path` without following symlinks.
pub fn measure_path(path: &Path, cancel: &CancellationToken) -> Result<(u64, u64), CleanerError> {
    measure_path_with_progress(path, cancel, |_, _| {})
}

/// Measures total apparent bytes and file count for `path` without following symlinks,
/// invoking `on_chunk(delta_files, delta_bytes)` incrementally as entries are traversed.
pub fn measure_path_with_progress<F>(
    path: &Path,
    cancel: &CancellationToken,
    mut on_chunk: F,
) -> Result<(u64, u64), CleanerError>
where
    F: FnMut(u64, u64),
{
    const PROGRESS_BATCH_FILES: u64 = 64;

    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok((0, 0));
    };

    if is_symlink_or_reparse_point(&meta) {
        return Ok((0, 0));
    }

    if !meta.is_dir() {
        if !meta.is_file() {
            return Ok((0, 0));
        }
        let allocated = allocated_regular_file_bytes(path, &meta);
        on_chunk(1, allocated);
        return Ok((allocated, 1));
    }

    let mut reported_files: u64 = 0;
    let mut reported_bytes: u64 = 0;

    run_walk_with_serial_fallback(path, |walker| {
        let mut total_bytes: u64 = 0;
        let mut file_count: u64 = 0;
        let mut batch_files: u64 = 0;
        #[cfg(unix)]
        let mut seen_inodes: std::collections::HashSet<(u64, u64)> =
            std::collections::HashSet::new();

        for entry_res in walker {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if err.is_busy() {
                        return Err(jwalk_busy_to_timed_out(path, "directory measurement", &err));
                    }
                    let io_err = err.io_error();
                    let thread = std::thread::current()
                        .name()
                        .unwrap_or("unnamed")
                        .to_string();
                    tracing::debug!(
                        path = %path.display(),
                        pool_mode = "isolated_jwalk",
                        %thread,
                        io_kind = ?io_err.map(std::io::Error::kind),
                        os_errno = io_err.and_then(std::io::Error::raw_os_error),
                        error_code = "FS_WALK_IO",
                        error = %err,
                        "skipping unreadable entry during measure_path"
                    );
                    continue;
                }
            };
            let ft = entry.file_type();
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            if let Ok(m) = entry.metadata()
                && !is_symlink_or_reparse_point(&m)
                && m.is_file()
            {
                #[cfg(unix)]
                let bytes = {
                    use std::os::unix::fs::MetadataExt;
                    if m.nlink() > 1 && !seen_inodes.insert((m.dev(), m.ino())) {
                        continue;
                    }
                    allocated_regular_file_bytes(Path::new(""), &m)
                };
                #[cfg(not(unix))]
                let bytes = {
                    let entry_path = entry.path();
                    allocated_regular_file_bytes(&entry_path, &m)
                };
                file_count += 1;
                batch_files += 1;
                total_bytes = total_bytes.saturating_add(bytes);
                if batch_files >= PROGRESS_BATCH_FILES {
                    let df = file_count.saturating_sub(reported_files);
                    let db = total_bytes.saturating_sub(reported_bytes);
                    if df > 0 || db > 0 {
                        on_chunk(df, db);
                        reported_files = reported_files.max(file_count);
                        reported_bytes = reported_bytes.max(total_bytes);
                    }
                    batch_files = 0;
                }
            }
        }

        let df = file_count.saturating_sub(reported_files);
        let db = total_bytes.saturating_sub(reported_bytes);
        if df > 0 || db > 0 {
            on_chunk(df, db);
            reported_files = reported_files.max(file_count);
            reported_bytes = reported_bytes.max(total_bytes);
        }

        Ok((total_bytes, file_count))
    })
}

/// Hardlink-aware size measurement summary: `(apparent_bytes, dedup_bytes, unique_file_count)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct HardlinkPathStats {
    pub apparent_bytes: u64,
    pub dedup_bytes: u64,
    pub file_count: u64,
}

/// Measures `(apparent_bytes, dedup_bytes, unique_file_count)` in a single traversal,
/// deduplicating hardlinked regular files by `(st_dev, st_ino)` on Unix.
pub(crate) fn measure_path_hardlink_stats(
    path: &Path,
    cancel: &CancellationToken,
) -> Result<HardlinkPathStats, CleanerError> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(HardlinkPathStats::default());
    };

    if is_symlink_or_reparse_point(&meta) {
        return Ok(HardlinkPathStats::default());
    }

    if !meta.is_dir() {
        if !meta.is_file() {
            return Ok(HardlinkPathStats::default());
        }
        return Ok(HardlinkPathStats {
            apparent_bytes: meta.len(),
            dedup_bytes: allocated_regular_file_bytes(path, &meta),
            file_count: 1,
        });
    }

    run_walk_with_serial_fallback(path, |walker| {
        let mut stats = HardlinkPathStats::default();
        #[cfg(unix)]
        let mut seen_inodes: std::collections::HashSet<(u64, u64)> =
            std::collections::HashSet::new();

        for entry_res in walker {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if err.is_busy() {
                        return Err(jwalk_busy_to_timed_out(
                            path,
                            "hardlink-aware directory measurement",
                            &err,
                        ));
                    }
                    let io_err = err.io_error();
                    let thread = std::thread::current()
                        .name()
                        .unwrap_or("unnamed")
                        .to_string();
                    tracing::debug!(
                        path = %path.display(),
                        pool_mode = "isolated_jwalk",
                        %thread,
                        io_kind = ?io_err.map(std::io::Error::kind),
                        os_errno = io_err.and_then(std::io::Error::raw_os_error),
                        error_code = "FS_WALK_IO",
                        error = %err,
                        "skipping unreadable entry during measure_path_dedup_inodes"
                    );
                    continue;
                }
            };
            let ft = entry.file_type();
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let Ok(m) = entry.metadata() else {
                continue;
            };
            if is_symlink_or_reparse_point(&m) || !m.is_file() {
                continue;
            }
            stats.apparent_bytes = stats.apparent_bytes.saturating_add(m.len());

            #[cfg(unix)]
            let allocated = {
                use std::os::unix::fs::MetadataExt;
                if m.nlink() > 1 && !seen_inodes.insert((m.dev(), m.ino())) {
                    continue;
                }
                allocated_regular_file_bytes(Path::new(""), &m)
            };
            #[cfg(not(unix))]
            let allocated = {
                let entry_path = entry.path();
                allocated_regular_file_bytes(&entry_path, &m)
            };
            stats.file_count += 1;
            stats.dedup_bytes = stats.dedup_bytes.saturating_add(allocated);
        }

        Ok(stats)
    })
}

/// Measures `(deduplicated_bytes, unique_file_count)` for `path`, deduplicating Unix hardlinks
/// by `(st_dev, st_ino)` so content-addressable stores (`pnpm`, `uv`, Nix) are not over-counted.
///
/// Symlinks are never followed. On non-Unix platforms this falls back to [`measure_path`].
pub fn measure_path_dedup_inodes(
    path: &Path,
    cancel: &CancellationToken,
) -> Result<(u64, u64), CleanerError> {
    #[cfg(unix)]
    {
        let stats = measure_path_hardlink_stats(path, cancel)?;
        Ok((stats.dedup_bytes, stats.file_count))
    }
    #[cfg(not(unix))]
    {
        measure_path(path, cancel)
    }
}

fn is_allowed_step_non_symlink(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(target_os = "macos")]
    if meta.file_type().is_symlink() && matches!(path.to_str(), Some("/tmp" | "/var" | "/etc")) {
        return true;
    }
    !is_symlink_or_reparse_point(&meta)
}

fn path_has_no_symlinks(path: &Path) -> bool {
    let mut acc = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => acc.push(p.as_os_str()),
            Component::RootDir => acc.push(Component::RootDir.as_os_str()),
            Component::CurDir => {
                if acc.as_os_str().is_empty() {
                    acc.push(".");
                }
            }
            Component::ParentDir => {
                acc.push("..");
                if !is_allowed_step_non_symlink(&acc) {
                    return false;
                }
            }
            Component::Normal(seg) => {
                if acc.as_os_str().is_empty() {
                    acc.push(".");
                }
                acc.push(seg);
                if !is_allowed_step_non_symlink(&acc) {
                    return false;
                }
            }
        }
    }
    std::fs::symlink_metadata(path).is_ok_and(|m| !is_symlink_or_reparse_point(&m))
}

/// Expands an already-template-expanded path that may contain glob wildcards (`*`, `?`, `[...]`).
pub fn expand_glob_path(expanded: &Path) -> Result<Vec<PathBuf>, CleanerError> {
    expand_glob_path_with_cancel(expanded, &CancellationToken::new())
}

/// Expands an already-template-expanded path that may contain glob wildcards (`*`, `?`, `[...]`),
/// aborting early if `cancel` is triggered.
pub fn expand_glob_path_with_cancel(
    expanded: &Path,
    cancel: &CancellationToken,
) -> Result<Vec<PathBuf>, CleanerError> {
    expand_glob_path_with_cancel_and_cache(expanded, cancel, None)
}

pub(crate) fn expand_glob_path_with_cancel_and_cache(
    expanded: &Path,
    cancel: &CancellationToken,
    segment_cache: Option<&HashMap<String, GlobMatcher>>,
) -> Result<Vec<PathBuf>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let text = expanded.to_string_lossy();
    let glob_check_text = strip_windows_verbatim_prefix(&text);
    if !has_glob_meta(glob_check_text.as_ref()) {
        return if path_has_no_symlinks(expanded) {
            Ok(vec![expanded.to_path_buf()])
        } else {
            Ok(Vec::new())
        };
    }

    if glob_check_text.contains("**") {
        return expand_recursive_glob(expanded, cancel);
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    for comp in expanded.components() {
        match comp {
            Component::Prefix(prefix) => {
                if roots.is_empty() {
                    roots.push(PathBuf::from(prefix.as_os_str()));
                } else {
                    for r in &mut roots {
                        r.push(prefix.as_os_str());
                    }
                }
            }
            Component::RootDir => {
                if roots.is_empty() {
                    roots.push(PathBuf::from(Component::RootDir.as_os_str()));
                } else {
                    for r in &mut roots {
                        r.push(Component::RootDir.as_os_str());
                    }
                }
            }
            Component::CurDir => {
                if roots.is_empty() {
                    roots.push(PathBuf::from("."));
                }
            }
            Component::ParentDir => {
                if roots.is_empty() {
                    roots.push(PathBuf::from(".."));
                } else {
                    for r in &mut roots {
                        r.push("..");
                    }
                }
            }
            Component::Normal(seg) => {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if roots.is_empty() {
                    roots.push(PathBuf::from("."));
                }
                let seg_str = seg.to_string_lossy();
                let clean_seg = strip_windows_verbatim_prefix(&seg_str);
                if has_glob_meta(clean_seg.as_ref()) {
                    let owned_matcher;
                    let matcher = if let Some(cached) =
                        segment_cache.and_then(|c| c.get(clean_seg.as_ref()))
                    {
                        cached
                    } else {
                        owned_matcher = Glob::new(clean_seg.as_ref())?.compile_matcher();
                        &owned_matcher
                    };
                    let mut next_roots = Vec::new();
                    for root in roots {
                        if !is_allowed_step_non_symlink(&root) {
                            continue;
                        }
                        let Ok(entries) = std::fs::read_dir(&root) else {
                            continue;
                        };
                        for entry in entries.flatten() {
                            let name = entry.file_name();
                            if !matcher.is_match(name.to_string_lossy().as_ref()) {
                                continue;
                            }
                            let Ok(meta) = entry.metadata() else {
                                continue;
                            };
                            if !is_symlink_or_reparse_point(&meta) {
                                next_roots.push(entry.path());
                            }
                        }
                    }
                    roots = next_roots;
                } else {
                    let mut next_roots = Vec::new();
                    for root in roots {
                        let candidate = root.join(seg);
                        if is_allowed_step_non_symlink(&candidate) {
                            next_roots.push(candidate);
                        }
                    }
                    roots = next_roots;
                }
                if roots.is_empty() {
                    return Ok(Vec::new());
                }
            }
        }
    }

    let unique: BTreeSet<PathBuf> = roots.into_iter().collect();
    Ok(unique.into_iter().collect())
}

fn expand_recursive_glob(
    expanded: &Path,
    cancel: &CancellationToken,
) -> Result<Vec<PathBuf>, CleanerError> {
    let mut prefix = PathBuf::new();
    for comp in expanded.components() {
        match comp {
            Component::Normal(seg)
                if has_glob_meta(
                    strip_windows_verbatim_prefix(&seg.to_string_lossy()).as_ref(),
                ) =>
            {
                break;
            }
            other => prefix.push(other.as_os_str()),
        }
    }
    if prefix.as_os_str().is_empty() {
        prefix.push(".");
    }
    if !path_has_no_symlinks(&prefix)
        || !std::fs::symlink_metadata(&prefix)
            .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.is_dir())
    {
        return Ok(Vec::new());
    }

    let raw_text = expanded.to_string_lossy();
    let stripped_text = strip_windows_verbatim_prefix(&raw_text);
    let normalized: Cow<'_, str> = if stripped_text.contains('\\') {
        Cow::Owned(stripped_text.replace('\\', "/"))
    } else {
        stripped_text
    };
    let matcher = cached_recursive_glob_matcher(normalized.as_ref())?;
    let results = run_walk_with_serial_fallback(&prefix, |walker| {
        let mut results = BTreeSet::new();

        for entry_res in walker {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if err.is_busy() {
                        return Err(jwalk_busy_to_timed_out(
                            &prefix,
                            "recursive glob expansion",
                            &err,
                        ));
                    }
                    let io_err = err.io_error();
                    let thread = std::thread::current()
                        .name()
                        .unwrap_or("unnamed")
                        .to_string();
                    tracing::debug!(
                        path = %prefix.display(),
                        pool_mode = "isolated_jwalk",
                        %thread,
                        io_kind = ?io_err.map(std::io::Error::kind),
                        os_errno = io_err.and_then(std::io::Error::raw_os_error),
                        error_code = "FS_WALK_IO",
                        error = %err,
                        "skipping unreadable entry during recursive glob expansion"
                    );
                    continue;
                }
            };
            if entry.file_type().is_symlink() {
                continue;
            }
            let p = entry.path();
            let p_lossy = p.to_string_lossy();
            let stripped = strip_windows_verbatim_prefix(&p_lossy);
            let p_norm: Cow<'_, str> = if stripped.contains('\\') {
                Cow::Owned(stripped.replace('\\', "/"))
            } else {
                stripped
            };
            if !matcher.is_match(p_norm.as_ref()) {
                continue;
            }
            if entry
                .metadata()
                .is_ok_and(|m| is_symlink_or_reparse_point(&m))
            {
                continue;
            }
            results.insert(p);
        }

        Ok(results)
    })?;

    Ok(results.into_iter().collect())
}

pub(crate) fn strip_windows_verbatim_prefix(s: &str) -> Cow<'_, str> {
    if let Some(rest) = s
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| s.strip_prefix(r"\\?\unc\"))
        .or_else(|| s.strip_prefix(r"\\.\UNC\"))
        .or_else(|| s.strip_prefix(r"\\.\unc\"))
    {
        return Cow::Owned(format!(r"\\{rest}"));
    }
    if let Some(rest) = s
        .strip_prefix("//?/UNC/")
        .or_else(|| s.strip_prefix("//?/unc/"))
        .or_else(|| s.strip_prefix("//./UNC/"))
        .or_else(|| s.strip_prefix("//./unc/"))
    {
        return Cow::Owned(format!("//{rest}"));
    }
    let stripped = s
        .strip_prefix(r"\\?\")
        .or_else(|| s.strip_prefix(r"\\.\"))
        .or_else(|| s.strip_prefix("//?/"))
        .or_else(|| s.strip_prefix("//./"))
        .unwrap_or(s);
    Cow::Borrowed(stripped)
}

pub fn has_glob_meta(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.contains('[')
}

/// Checks whether `program` exists as an executable in `PATH` or standard toolchain directories.
pub fn is_program_in_path(program: &str) -> bool {
    broomie_platform::find_executable_in_enriched_path(program).is_some()
}

/// Scoped exceptions to [`is_protected_cleaner_target`] governed by a single source of truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProtectedTargetException {
    None,
    ClaudeStaleTranscript,
    ClaudeUnreferencedPluginCache,
    AntigravityCliScratch,
    DevinCliOldVersion,
}

fn with_path_segments<R>(path: &Path, f: impl FnOnce(&mut dyn Iterator<Item = &str>) -> R) -> R {
    if let Some(raw) = path.to_str() {
        let mut iter = raw.split(['/', '\\']).filter(|s| !s.is_empty());
        f(&mut iter)
    } else {
        let lossy = path.to_string_lossy();
        let mut iter = lossy.split(['/', '\\']).filter(|s| !s.is_empty());
        f(&mut iter)
    }
}

fn ends_with_ignore_ascii_case(s: &str, suffix_lower: &str) -> bool {
    let sb = s.as_bytes();
    let nb = suffix_lower.as_bytes();
    sb.len() >= nb.len() && sb[sb.len() - nb.len()..].eq_ignore_ascii_case(nb)
}

fn starts_with_ignore_ascii_case(s: &str, prefix_lower: &str) -> bool {
    s.get(..prefix_lower.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix_lower))
}

fn contains_ignore_ascii_case(s: &str, needle_lower: &str) -> bool {
    let hb = s.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() {
        return true;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

pub(crate) fn is_claude_unreferenced_plugin_cache_path(path: &Path) -> bool {
    with_path_segments(path, |segs| {
        let mut prev2 = "";
        let mut prev1 = "";
        let mut cur = "";
        for (len, seg) in segs.enumerate() {
            if len >= 3
                && prev2.eq_ignore_ascii_case(".claude")
                && prev1.eq_ignore_ascii_case("plugins")
                && cur.eq_ignore_ascii_case("cache")
                && !seg.is_empty()
            {
                return true;
            }
            prev2 = prev1;
            prev1 = cur;
            cur = seg;
        }
        false
    })
}

pub(crate) fn is_antigravity_cli_scratch_path(path: &Path) -> bool {
    with_path_segments(path, |segs| {
        let mut w = [""; 5];
        let mut len = 0usize;
        for seg in segs {
            w.copy_within(1.., 0);
            w[4] = seg;
            len += 1;
        }
        // Must strictly end with `.gemini/antigravity-cli/brain/<conv_id>/scratch`.
        len >= 5
            && w[0].eq_ignore_ascii_case(".gemini")
            && w[1].eq_ignore_ascii_case("antigravity-cli")
            && w[2].eq_ignore_ascii_case("brain")
            && !w[3].is_empty()
            && w[4].eq_ignore_ascii_case("scratch")
    })
}

/// Returns `true` when `path` is the Antigravity CLI conversation store root
/// (`.gemini/antigravity-cli/conversations`).
pub(crate) fn is_antigravity_cli_conversations_dir(path: &Path) -> bool {
    with_path_segments(path, |segs| {
        let mut w = [""; 3];
        let mut len = 0usize;
        for seg in segs {
            w.copy_within(1.., 0);
            w[2] = seg;
            len += 1;
        }
        len >= 3
            && w[0].eq_ignore_ascii_case(".gemini")
            && w[1].eq_ignore_ascii_case("antigravity-cli")
            && w[2].eq_ignore_ascii_case("conversations")
    })
}

/// Reports whether an Antigravity CLI cross-process conversation presence lock
/// (`<store>/presence/<conversation-id>.lock`) has at least one live `agy`/Antigravity holder.
///
/// Antigravity takes an exclusive `flock` on that stub for the whole life of the conversation, so
/// probing the lock is the authoritative "is this conversation open right now" signal. Errors open
/// the file read-only and treat *any* failure (permissions, unsupported locks) as held so callers
/// fail closed instead of deleting a session another process is writing.
pub fn antigravity_cli_presence_held(store_root: &Path) -> bool {
    let presence_dir = store_root.join("presence");
    let entries = match std::fs::read_dir(&presence_dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            return true;
        };
        let path = entry.path();
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
        {
            continue;
        }
        if presence_lock_is_held(&path) {
            return true;
        }
    }
    false
}

/// Returns the conversation IDs whose presence lock is currently held by a live process.
///
/// Returns `Some(empty)` when `presence/` does not exist (`NotFound`), and `None` when
/// `presence/` or any directory entry cannot be read so callers fail closed.
pub fn antigravity_cli_active_conversation_ids(store_root: &Path) -> Option<HashSet<String>> {
    let presence_dir = store_root.join("presence");
    let mut out = HashSet::new();
    let entries = match std::fs::read_dir(&presence_dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Some(out),
        Err(_) => return None,
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            return None;
        };
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
            && presence_lock_is_held(&path)
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            out.insert(stem.to_string());
        }
    }
    Some(out)
}

fn presence_lock_is_held(lock_path: &Path) -> bool {
    use std::fs::OpenOptions;
    let Ok(file) = OpenOptions::new().read(true).write(true).open(lock_path) else {
        // Read-only fallback still probes the advisory lock; any open failure fails closed.
        return OpenOptions::new()
            .read(true)
            .open(lock_path)
            .map_or(true, |f| try_shared_lock_held(&f));
    };
    try_shared_lock_held(&file)
}

fn try_shared_lock_held(file: &std::fs::File) -> bool {
    match file.try_lock_shared() {
        // Releasing the probe lock immediately keeps `agy`'s own exclusive flock authoritative;
        // an unlock failure means another holder may still be attached, so fail closed.
        Ok(()) => file.unlock().is_err(),
        Err(_) => true,
    }
}

pub(crate) fn is_devin_cli_old_version_path(path: &Path) -> bool {
    with_path_segments(path, |segs| {
        let mut w = [""; 4];
        let mut len = 0usize;
        for seg in segs {
            w.copy_within(1.., 0);
            w[3] = seg;
            len += 1;
        }
        // Must strictly end with `devin/cli/_versions/<version_dir>` (never `sessions.db`).
        len >= 4
            && w[0].eq_ignore_ascii_case("devin")
            && w[1].eq_ignore_ascii_case("cli")
            && w[2].eq_ignore_ascii_case("_versions")
            && !w[3].is_empty()
            && !w[3].eq_ignore_ascii_case("current")
            && !w[3].starts_with('_')
            && !w[3].starts_with('.')
    })
}

/// Returns `true` if `path` falls inside a high-risk protected path that cleaners must never
/// target (Yarn Berry, Jupyter runtime, Homebrew api/bootsnap, AI session/memory/plugin state,
/// browser MV3 Extension Settings / Service Worker ScriptCache & Database, or EDR/MDM caches).
pub fn is_protected_cleaner_target(path: &Path) -> bool {
    is_protected_cleaner_target_with_exception(path, ProtectedTargetException::None)
}

fn is_protected_single_segment(seg: &str) -> bool {
    seg.eq_ignore_ascii_case(".claude.json")
        || seg.eq_ignore_ascii_case(".credentials.json")
        || seg.eq_ignore_ascii_case(".mcp-auth")
        || seg.eq_ignore_ascii_case("claude.md")
        || seg.eq_ignore_ascii_case("agents.md")
        || seg.eq_ignore_ascii_case("gemini.md")
        || seg.eq_ignore_ascii_case("threads-db.0.mdb")
        || seg.eq_ignore_ascii_case("extension settings")
        || contains_ignore_ascii_case(seg, "extension settings")
        || contains_ignore_ascii_case(seg, "dev.orbstack")
        || seg.eq_ignore_ascii_case("com.apple.e5rt.e5bundlecache")
        || seg.eq_ignore_ascii_case("crowdstrike")
        || seg.eq_ignore_ascii_case("sentinelone")
        || seg.eq_ignore_ascii_case("jamf")
        || seg.eq_ignore_ascii_case("eset")
        || seg.eq_ignore_ascii_case("globalprotect")
        || seg.eq_ignore_ascii_case("cisco")
        || starts_with_ignore_ascii_case(seg, "com.crowdstrike.")
        || starts_with_ignore_ascii_case(seg, "com.sentinelone.")
        || starts_with_ignore_ascii_case(seg, "com.jamf.")
        || starts_with_ignore_ascii_case(seg, "com.eset.")
        || starts_with_ignore_ascii_case(seg, "com.paloaltonetworks.")
        || starts_with_ignore_ascii_case(seg, "com.cisco.")
}

/// Unified protected-target predicate shared across `RuleCleaner`, `AgentStorageCleaner`, and
/// specialized cleaner modules, enforcing the 4 verified-stale exceptions from one source of truth.
pub(crate) fn is_protected_cleaner_target_with_exception(
    path: &Path,
    exception: ProtectedTargetException,
) -> bool {
    is_protected_cleaner_target_with_exception_and_home(path, exception, None)
}

pub(crate) fn is_protected_cleaner_target_with_home(path: &Path, home: Option<&Path>) -> bool {
    is_protected_cleaner_target_with_exception_and_home(path, ProtectedTargetException::None, home)
}

fn is_protected_cleaner_target_with_exception_and_home(
    path: &Path,
    exception: ProtectedTargetException,
    home: Option<&Path>,
) -> bool {
    if is_container_or_vm_storage_path(path, home) || is_protected_messenger_artifact(path) {
        return true;
    }

    const PROTECTED_TWO_CHAINS: &[(&str, &str)] = &[
        (".yarn", "berry"),
        (".jupyter", "runtime"),
        ("homebrew", "api"),
        ("homebrew", "bootsnap"),
        (".claude", "plans"),
        (".claude", "tasks"),
        (".claude", "skills"),
        (".claude", "commands"),
        (".claude", "agents"),
        (".claude", "hooks"),
        (".codex", "auth.json"),
        (".codex", "config.toml"),
        (".codex", "sessions"),
        (".codex", "sqlite"),
        (".codex", "memories"),
        (".codex", "skills"),
        (".gemini", "oauth_creds.json"),
        (".gemini", "google_accounts.json"),
        ("opencode", "auth.json"),
        ("amp", "secrets.json"),
        ("goose", "secrets.yaml"),
        (".factory", "auth.json"),
        (".augment", "session.json"),
        (".qwen", "oauth_creds.json"),
        (".openclaw", "credentials"),
        (".openclaw", "workspace"),
        (".copilot", "mcp-secrets"),
        (".copilot", "mcp-oauth-config"),
        (".continue", "config.yaml"),
        ("service worker", "scriptcache"),
        ("service worker", "database"),
    ];
    const PROTECTED_THREE_CHAINS: &[(&str, &str, &str)] = &[
        (".gemini", "config", "mcp_config.json"),
        (".gemini", "antigravity", "brain"),
        (".pi", "agent", "auth.json"),
    ];

    with_path_segments(path, |segs| {
        let mut w = [""; 5];
        let mut count = 0usize;
        let mut saw_claude_projects_chain = false;
        let mut saw_claude_projects_w4 = false;
        let mut saw_claude_plugins_chain = false;
        let mut saw_claude_plugins_w4 = false;
        let mut saw_agy_chain = false;
        let mut saw_devin_chain = false;

        for seg in segs {
            if is_protected_single_segment(seg) {
                return true;
            }
            if count >= 1 {
                let prev1 = w[4];
                if prev1.eq_ignore_ascii_case(".claude") && seg.eq_ignore_ascii_case("projects") {
                    if exception != ProtectedTargetException::ClaudeStaleTranscript {
                        return true;
                    }
                    saw_claude_projects_chain = true;
                } else if prev1.eq_ignore_ascii_case(".claude")
                    && seg.eq_ignore_ascii_case("plugins")
                {
                    if exception != ProtectedTargetException::ClaudeUnreferencedPluginCache {
                        return true;
                    }
                    saw_claude_plugins_chain = true;
                } else if prev1.eq_ignore_ascii_case(".gemini")
                    && seg.eq_ignore_ascii_case("antigravity-cli")
                {
                    if exception != ProtectedTargetException::AntigravityCliScratch {
                        return true;
                    }
                    saw_agy_chain = true;
                } else if prev1.eq_ignore_ascii_case("devin") && seg.eq_ignore_ascii_case("cli") {
                    if exception != ProtectedTargetException::DevinCliOldVersion {
                        return true;
                    }
                    saw_devin_chain = true;
                } else if PROTECTED_TWO_CHAINS
                    .iter()
                    .any(|&(a, b)| prev1.eq_ignore_ascii_case(a) && seg.eq_ignore_ascii_case(b))
                {
                    return true;
                }
            }
            if count >= 2 {
                let prev2 = w[3];
                let prev1 = w[4];
                if PROTECTED_THREE_CHAINS.iter().any(|&(a, b, c)| {
                    prev2.eq_ignore_ascii_case(a)
                        && prev1.eq_ignore_ascii_case(b)
                        && seg.eq_ignore_ascii_case(c)
                }) {
                    return true;
                }
            }
            if count >= 3 {
                if w[2].eq_ignore_ascii_case(".claude")
                    && w[3].eq_ignore_ascii_case("projects")
                    && !w[4].is_empty()
                {
                    saw_claude_projects_w4 = true;
                }
                if w[2].eq_ignore_ascii_case(".claude")
                    && w[3].eq_ignore_ascii_case("plugins")
                    && w[4].eq_ignore_ascii_case("cache")
                    && !seg.is_empty()
                {
                    saw_claude_plugins_w4 = true;
                }
            }
            w.copy_within(1.., 0);
            w[4] = seg;
            count += 1;
        }

        if count == 0 {
            return false;
        }
        let last = w[4];
        if saw_claude_projects_chain
            && !(saw_claude_projects_w4 && ends_with_ignore_ascii_case(last, ".jsonl"))
        {
            return true;
        }
        if saw_claude_plugins_chain && !saw_claude_plugins_w4 {
            return true;
        }
        if saw_agy_chain
            && !(count >= 5
                && w[0].eq_ignore_ascii_case(".gemini")
                && w[1].eq_ignore_ascii_case("antigravity-cli")
                && w[2].eq_ignore_ascii_case("brain")
                && !w[3].is_empty()
                && w[4].eq_ignore_ascii_case("scratch"))
        {
            return true;
        }
        if saw_devin_chain
            && !(count >= 4
                && w[1].eq_ignore_ascii_case("devin")
                && w[2].eq_ignore_ascii_case("cli")
                && w[3].eq_ignore_ascii_case("_versions")
                && !last.is_empty()
                && !last.eq_ignore_ascii_case("current")
                && !last.starts_with('_')
                && !last.starts_with('.'))
        {
            return true;
        }
        false
    })
}

const NON_SECRET_ENV_TEMPLATE_SUFFIXES: &[&str] = &[
    "example", "sample", "template", "tmpl", "tpl", "dist", "default", "defaults", "schema",
];

/// Returns `true` if `path` identifies a protected messenger database, key, cookie, or storage
/// artifact that must never be deleted by automated or manual cleaners (`SafetyGuard` hard-block).
#[must_use]
pub fn is_protected_messenger_artifact(path: &Path) -> bool {
    let mut in_messenger_root = false;
    let mut result = false;
    with_path_segments(path, |segs| {
        for seg in segs {
            let lower = seg.to_ascii_lowercase();
            // Unconditionally protected everywhere: Telegram account keys, Apple Messages chat DBs,
            // WeChat message databases.
            if lower == "key_datas"
                || lower == "chat.db"
                || lower == "chat.db-wal"
                || lower == "chat.db-shm"
                || lower == "chat.db-journal"
                || lower.starts_with("micromsg.db")
                || (lower.starts_with("msg") && lower.contains(".db"))
            {
                result = true;
                return;
            }
            if matches!(
                lower.as_str(),
                "telegram"
                    | "telegramdesktop"
                    | "telegram desktop"
                    | "tdata"
                    | "slack"
                    | "discord"
                    | "discordptb"
                    | "discordcanary"
                    | "wechat"
                    | "xinwechat"
                    | "wechat files"
                    | "xwechat"
            ) || lower.contains("keepcoder.telegram")
                || lower.contains("tencent.xinwechat")
            {
                in_messenger_root = true;
                continue;
            }
            if in_messenger_root
                && (matches!(
                    lower.as_str(),
                    "cookies"
                        | "cookies-journal"
                        | "local storage"
                        | "session storage"
                        | "indexeddb"
                        | "usertag"
                        | "settingss"
                        | "msg"
                ) || lower.starts_with("msg")
                    || lower.ends_with(".db")
                    || lower.ends_with(".sqlite")
                    || lower.ends_with(".sqlite3")
                    || lower.ends_with("-wal")
                    || lower.ends_with("-shm")
                    || lower.ends_with("-journal"))
            {
                result = true;
                return;
            }
        }
    });
    result
}

/// Returns `true` if a single path component names a protected credential directory/file
/// (`.ssh`, `.gnupg`, `.aws`, `.kube`), which is never exempted anywhere including inside build caches.
pub fn is_protected_credential_component_name(s: &str) -> bool {
    s.eq_ignore_ascii_case(".ssh")
        || s.eq_ignore_ascii_case(".gnupg")
        || s.eq_ignore_ascii_case(".aws")
        || s.eq_ignore_ascii_case(".kube")
}

/// Returns `true` if a single path component names a potentially secret environment file
/// (`.env`, or `.env.<suffix>`), while allowing non-secret template/example files such as
/// `.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `.env.defaults`, `.env.schema`,
/// and compound names like `.env.local.example`.
pub fn is_protected_env_component_name(s: &str) -> bool {
    if s.eq_ignore_ascii_case(".env") {
        return true;
    }
    if let Some(prefix) = s.get(..5)
        && prefix.eq_ignore_ascii_case(".env.")
    {
        let Some(rest) = s.get(5..) else {
            return true;
        };
        if rest.is_empty() {
            return true;
        }
        let final_ext = rest.rsplit('.').next().unwrap_or(rest);
        return !NON_SECRET_ENV_TEMPLATE_SUFFIXES
            .iter()
            .any(|tpl| final_ext.eq_ignore_ascii_case(tpl));
    }
    false
}

/// Returns `true` if a single path component names a protected credential/secret entry
/// (`.ssh`, `.gnupg`, `.aws`, `.env`, or `.env.<suffix>`), while allowing non-secret
/// template/example files.
pub fn is_protected_credential_or_env_component_name(s: &str) -> bool {
    is_protected_credential_component_name(s) || is_protected_env_component_name(s)
}

/// Known package-manager, hook-runner, and build-cache directories inside a standard cache root
/// (`~/.cache/<tool>`, `~/Library/Caches/<tool>`, `%LOCALAPPDATA%/<tool>`) whose nested `.git`
/// checkouts/repositories are ephemeral cache artifacts rather than user source repositories.
const KNOWN_CACHE_TOOL_DIRS: &[&str] = &[
    "prek",
    "pre-commit",
    "uv",
    "pip",
    "pypoetry",
    "pipenv",
    "homebrew",
    "go-build",
    "golangci-lint",
    "cargo",
    "sccache",
    "ccache",
    "zig",
    "deno",
    "nix",
    "mise",
    "composer",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "node",
    "nx",
    "turbo",
    "bazel",
    "ruff",
    "mypy",
    "gem",
    "dart",
    "terraform",
    "helm",
    "coursier",
    "vcpkg",
    "trivy",
    "puppeteer",
    "ms-playwright",
];

fn is_known_cache_tool_dir(seg: &str) -> bool {
    KNOWN_CACHE_TOOL_DIRS
        .iter()
        .any(|tool| seg.eq_ignore_ascii_case(tool))
}

/// Returns `true` when `segments[git_idx]` (`.git`) resides strictly inside a recognized
/// ephemeral dependency checkout, hook-runner cache, or build-cache subtree (e.g.
/// `.build/checkouts/<dep>/.git`, `DerivedData/.../SourcePackages/checkouts/<dep>/.git`,
/// `.cargo/git/{checkouts,db}/.../.git`, `prek/repos/<hash>/.git`, `pre-commit/repo.../.git`,
/// `uv/git-v0/.../.git`, `~/.cache/<known_tool>/<sub...>/.git`, `~/Library/Caches/<known_tool>/<sub...>/.git`,
/// `Pods/.../.git`, `node_modules/.../.git`) while still returning `false` for user repository
/// `.git` directories and unowned/arbitrary cache directories.
pub fn is_ephemeral_cache_git_at<S: AsRef<str>>(segments: &[S], git_idx: usize) -> bool {
    if git_idx < 2 {
        return false;
    }
    for i in 0..git_idx {
        let cur = segments[i].as_ref();
        let next = segments.get(i + 1).map(AsRef::as_ref);
        let third = segments.get(i + 2).map(AsRef::as_ref);

        // Swift Package Manager: `.build/checkouts/<dep>/.../.git`,
        // `.build/index-build/checkouts/<dep>/.../.git`, or
        // `.build/<triple>/checkouts/<dep>/.../.git`
        if cur.eq_ignore_ascii_case(".build")
            && segments[i + 1..git_idx]
                .iter()
                .enumerate()
                .any(|(offset, seg)| {
                    seg.as_ref().eq_ignore_ascii_case("checkouts") && i + offset + 2 < git_idx
                })
        {
            return true;
        }
        // Nx / Moon workspace build caches: `.nx/cache/<entry>/.../.git`,
        // `.moon/cache/<entry>/.../.git`
        if (cur.eq_ignore_ascii_case(".nx") || cur.eq_ignore_ascii_case(".moon"))
            && next.is_some_and(|n| n.eq_ignore_ascii_case("cache"))
            && i + 2 < git_idx
        {
            return true;
        }
        // Xcode DerivedData / SwiftPM SourcePackages:
        // `DerivedData/.../SourcePackages/checkouts/<dep>/.../.git` or `SourcePackages/checkouts/<dep>/.../.git`
        if cur.eq_ignore_ascii_case("SourcePackages")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("checkouts"))
            && i + 2 < git_idx
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("DerivedData")
            && i + 3 < git_idx
            && segments[i + 1..git_idx].windows(2).any(|w| {
                w[0].as_ref().eq_ignore_ascii_case("SourcePackages")
                    && w[1].as_ref().eq_ignore_ascii_case("checkouts")
            })
        {
            return true;
        }
        // Cargo git cache: `.cargo/git/{checkouts,db}/<dep>/.../.git` (or `cargo/git/{checkouts,db}/...`)
        if (cur == ".cargo" || cur.eq_ignore_ascii_case("cargo"))
            && next == Some("git")
            && third.is_some_and(|t| t == "checkouts" || t == "db")
            && i + 3 < git_idx
        {
            return true;
        }
        // Cargo/Rust build directory: `target/<profile_or_dir>/.../.git` (never `target/.git`)
        if cur == "target" && i + 1 < git_idx {
            return true;
        }
        // Node.js / CocoaPods / Elixir / Haskell / Dart / Zig / Terragrunt caches
        if (cur == "node_modules"
            || cur.eq_ignore_ascii_case("Pods")
            || cur.eq_ignore_ascii_case("CocoaPods")
            || cur == "_build"
            || cur == "deps"
            || cur == ".stack-work"
            || cur == "dist-newstyle"
            || cur == ".dart_tool"
            || cur == ".zig-cache"
            || cur == ".terragrunt-cache")
            && i + 1 < git_idx
        {
            return true;
        }
        // Python virtualenvs: `.venv/{src,lib,build}/<pkg>/.../.git`
        if (cur == ".venv" || cur == "venv")
            && next.is_some_and(|n| matches!(n, "src" | "lib" | "build"))
            && i + 2 < git_idx
        {
            return true;
        }
        // Terraform: `.terraform/{modules,providers}/<mod>/.../.git`
        if cur == ".terraform"
            && next.is_some_and(|n| matches!(n, "modules" | "providers"))
            && i + 2 < git_idx
        {
            return true;
        }
        // Composer vendor: `vendor/<org>/<pkg>/.../.git`
        if cur == "vendor" && i + 2 < git_idx {
            return true;
        }
        // Go module cache: `pkg/mod/<mod>/.../.git`
        if cur == "pkg" && next == Some("mod") && i + 2 < git_idx {
            return true;
        }
        // prek hook cache: `prek/repos/<repo>/.../.git` (including custom PREK_HOME named `prek`)
        if cur.eq_ignore_ascii_case("prek")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("repos"))
            && i + 2 < git_idx
        {
            return true;
        }
        // pre-commit hook cache: `pre-commit/repo<id>/.../.git`
        if cur.eq_ignore_ascii_case("pre-commit")
            && next.is_some_and(|n| {
                n.get(..4)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("repo"))
            })
            && i + 1 < git_idx
        {
            return true;
        }
        // uv git dependency cache: `uv/git-v0/<sub...>/.../.git`
        if cur.eq_ignore_ascii_case("uv")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("git-v0"))
            && i + 2 < git_idx
        {
            return true;
        }
        // pip VCS/wheel/HTTP cache: `pip/{vcs,wheels,http,http-v2}/<sub...>/.../.git`
        if cur.eq_ignore_ascii_case("pip")
            && next.is_some_and(|n| {
                n.eq_ignore_ascii_case("vcs")
                    || n.eq_ignore_ascii_case("wheels")
                    || n.eq_ignore_ascii_case("http")
                    || n.eq_ignore_ascii_case("http-v2")
            })
            && i + 2 < git_idx
        {
            return true;
        }
        // Dart/Flutter Pub git cache: `.pub-cache/git/<pkg>/.../.git` or `Pub/Cache/git/<pkg>/.../.git`
        if cur == ".pub-cache"
            && next.is_some_and(|n| n.eq_ignore_ascii_case("git"))
            && i + 2 < git_idx
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("Pub")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Cache"))
            && third.is_some_and(|t| t.eq_ignore_ascii_case("git"))
            && i + 3 < git_idx
        {
            return true;
        }
        // Composer / mise / Homebrew / npm / bun cache checkouts
        if (cur.eq_ignore_ascii_case("composer")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("vcs"))
            && i + 2 < git_idx)
            || (cur == ".composer"
                && next.is_some_and(|n| n.eq_ignore_ascii_case("cache"))
                && i + 2 < git_idx)
            || (cur.eq_ignore_ascii_case("mise")
                && next.is_some_and(|n| n.eq_ignore_ascii_case("downloads"))
                && i + 2 < git_idx)
            || (cur.eq_ignore_ascii_case("Homebrew")
                && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches"))
                && i + 2 < git_idx)
            || (cur == ".npm" && next == Some("_cacache") && i + 2 < git_idx)
            || (cur == ".bun"
                && next == Some("install")
                && third == Some("cache")
                && i + 3 < git_idx)
        {
            return true;
        }
        // Standard cache roots (XDG / macOS / Windows):
        // - `.cache/<tool>/<sub...>/.../.git` (allows `~/.cache/prek/repos/<hash>/.git`,
        //   `~/.cache/helm/plugins/.../.git`, `~/.cache/yay/<pkg>/.git`, `~/.cache/uv/.../.git`,
        //   etc., while STILL protecting top-level `~/.cache/<repo>/.git` where `i + 2 == git_idx`)
        // - `Library/Caches/<tool>/<sub...>/.../.git` (protects `Library/Caches/<repo>/.git`)
        // - `AppData/Local/<tool>/Cache/<sub...>/.../.git` or `AppData/Local/<known_tool>/<sub...>/.../.git`
        if cur == ".cache" && i + 2 < git_idx {
            return true;
        }
        if cur.eq_ignore_ascii_case("Library")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches"))
            && i + 3 < git_idx
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("AppData")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Local"))
        {
            if third.is_some_and(is_known_cache_tool_dir) && i + 3 < git_idx {
                return true;
            }
            if segments.get(i + 3).is_some_and(|s| {
                let s = s.as_ref();
                s.eq_ignore_ascii_case("Cache") || s.eq_ignore_ascii_case("Caches")
            }) && i + 4 < git_idx
            {
                return true;
            }
        }
    }
    false
}

fn path_starts_with_segments<S: AsRef<str>>(segments: &[S], prefix: &[String]) -> bool {
    if prefix.is_empty() || segments.len() < prefix.len() {
        return false;
    }
    if cfg!(any(target_os = "macos", target_os = "windows")) {
        prefix
            .iter()
            .zip(segments.iter())
            .all(|(r, s)| r.eq_ignore_ascii_case(s.as_ref()))
    } else {
        prefix
            .iter()
            .zip(segments.iter())
            .all(|(r, s)| r == s.as_ref())
    }
}

/// Returns `true` when `path`'s `.git` segment at `git_idx` (out of `segments`) lies at least
/// two components inside any configured `ephemeral_cache_roots` (for example custom
/// `$XDG_CACHE_HOME/<tool>/<sub...>/.git`), never matching `<cache_root>/.git` or
/// `<cache_root>/<top_level_repo>/.git`.
pub fn is_ephemeral_cache_git_under_roots<S: AsRef<str>>(
    segments: &[S],
    git_idx: usize,
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let strip_win = cfg!(windows);
    for root in ephemeral_cache_roots {
        let root_segs = normal_path_segments(root, strip_win);
        if root_segs.is_empty() || root_segs.len() + 1 >= git_idx {
            continue;
        }
        if path_starts_with_segments(segments, &root_segs) {
            return true;
        }
    }
    false
}

/// Returns `true` when `segments[env_idx]` (`.env*`) is a compiled/staged artifact copied into a
/// recognized ephemeral build-output cache (`.nx/cache/<entry>/...`, `.cache/nx/<entry>/...`,
/// `Library/Caches/nx/<entry>/...`, `AppData/Local/nx/cache/<entry>/...`,
/// `.moon/cache/<entry>/...`, `.next/standalone/...`, `.turbo/cache/<entry>/...`).
///
/// Dependency checkouts (`.build/checkouts`, `node_modules`, `Pods`, `.venv`, `vendor`) and
/// generic `~/.cache/<tool>` directories are intentionally excluded so developer secrets in
/// dependency caches or arbitrary cache paths are never silently deleted.
pub fn is_ephemeral_build_cache_env_at<S: AsRef<str>>(segments: &[S], env_idx: usize) -> bool {
    if env_idx < 2 {
        return false;
    }
    for i in 0..env_idx {
        let cur = segments[i].as_ref();
        let next = segments.get(i + 1).map(AsRef::as_ref);
        let third = segments.get(i + 2).map(AsRef::as_ref);

        // Workspace Nx / Moon / Turborepo caches:
        // `.nx/cache/<hash>/.../.env*`, `.moon/cache/<hash>/.../.env*`, `.turbo/cache/<hash>/.../.env*`
        if (cur.eq_ignore_ascii_case(".nx")
            || cur.eq_ignore_ascii_case(".moon")
            || cur.eq_ignore_ascii_case(".turbo"))
            && next.is_some_and(|n| n.eq_ignore_ascii_case("cache"))
            && i + 2 < env_idx
        {
            return true;
        }
        // Next.js standalone build output: `.next/standalone/.../.env*` (never `.next/.env`)
        if cur.eq_ignore_ascii_case(".next")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("standalone"))
            && i + 1 < env_idx
        {
            return true;
        }
        // Standard OS cache locations for Nx:
        // `~/.cache/nx/<hash>/.../.env*`, `~/Library/Caches/nx/<hash>/.../.env*`,
        // `AppData/Local/nx/{cache,Cache}/<hash>/.../.env*`
        if cur.eq_ignore_ascii_case(".cache")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("nx"))
            && i + 2 < env_idx
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("Library")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches"))
            && third.is_some_and(|t| t.eq_ignore_ascii_case("nx"))
            && i + 3 < env_idx
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("AppData")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Local"))
            && third.is_some_and(|t| t.eq_ignore_ascii_case("nx"))
            && i + 3 < env_idx
        {
            return true;
        }
    }
    false
}

/// Variant of [`is_ephemeral_build_cache_env_at`] for custom `$XDG_CACHE_HOME/nx/<hash>/.../.env*`.
pub fn is_ephemeral_build_cache_env_under_roots<S: AsRef<str>>(
    segments: &[S],
    env_idx: usize,
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let strip_win = cfg!(windows);
    for root in ephemeral_cache_roots {
        let root_segs = normal_path_segments(root, strip_win);
        if root_segs.is_empty() || root_segs.len() + 1 >= env_idx {
            continue;
        }
        if path_starts_with_segments(segments, &root_segs)
            && segments
                .get(root_segs.len())
                .is_some_and(|s| s.as_ref().eq_ignore_ascii_case("nx"))
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `path` contains at least one `.env*` component, contains no `.ssh`/`.gnupg`/`.aws`
/// credential components, and every `.env*` component resides inside a recognized ephemeral
/// build-output cache subtree.
pub fn is_ephemeral_build_cache_env_path_with_roots(
    path: &Path,
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let segments = normal_path_segments(path, cfg!(windows));
    let mut saw_env = false;
    for (idx, seg) in segments.iter().enumerate() {
        if is_protected_credential_component_name(seg) {
            return false;
        }
        if is_protected_env_component_name(seg) {
            saw_env = true;
            if !is_ephemeral_build_cache_env_at(&segments, idx)
                && !is_ephemeral_build_cache_env_under_roots(&segments, idx, ephemeral_cache_roots)
            {
                return false;
            }
        }
    }
    saw_env
}

fn is_ephemeral_git_cache_root_segments<S: AsRef<str>>(
    segments: &[S],
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let strip_win = cfg!(windows);
    for root in ephemeral_cache_roots {
        let root_segs = normal_path_segments(root, strip_win);
        if !root_segs.is_empty()
            && segments.len() > root_segs.len()
            && path_starts_with_segments(segments, &root_segs)
        {
            return true;
        }
    }
    for i in 0..segments.len() {
        let cur = segments[i].as_ref();
        let next = segments.get(i + 1).map(AsRef::as_ref);
        let third = segments.get(i + 2).map(AsRef::as_ref);

        if cur.eq_ignore_ascii_case(".build")
            || cur.eq_ignore_ascii_case("DerivedData")
            || cur.eq_ignore_ascii_case("SourcePackages")
            || cur == "target"
            || matches!(
                cur,
                "node_modules"
                    | "_build"
                    | "deps"
                    | ".stack-work"
                    | "dist-newstyle"
                    | ".dart_tool"
                    | ".zig-cache"
                    | ".terragrunt-cache"
                    | ".venv"
                    | "venv"
                    | ".terraform"
                    | "vendor"
                    | ".pub-cache"
            )
            || cur.eq_ignore_ascii_case("Pods")
            || cur.eq_ignore_ascii_case("CocoaPods")
            || cur.eq_ignore_ascii_case("prek")
            || cur.eq_ignore_ascii_case("pre-commit")
            || cur.eq_ignore_ascii_case("uv")
            || cur.eq_ignore_ascii_case("pip")
        {
            return true;
        }
        if (cur == ".cargo" || cur.eq_ignore_ascii_case("cargo")) && next == Some("git") {
            return true;
        }
        if cur == "pkg" && next == Some("mod") {
            return true;
        }
        if cur.eq_ignore_ascii_case("Pub") && next.is_some_and(|n| n.eq_ignore_ascii_case("Cache"))
        {
            return true;
        }
        if (cur.eq_ignore_ascii_case("composer")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("vcs")))
            || (cur == ".composer" && next.is_some_and(|n| n.eq_ignore_ascii_case("cache")))
            || (cur.eq_ignore_ascii_case("mise")
                && next.is_some_and(|n| n.eq_ignore_ascii_case("downloads")))
            || (cur.eq_ignore_ascii_case("Homebrew")
                && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches")))
            || (cur == ".npm" && next == Some("_cacache"))
            || (cur == ".bun" && next == Some("install") && third == Some("cache"))
            || ((cur.eq_ignore_ascii_case(".nx") || cur.eq_ignore_ascii_case(".moon"))
                && next.is_some_and(|n| n.eq_ignore_ascii_case("cache")))
        {
            return true;
        }
        if cur.eq_ignore_ascii_case(".cache") && i + 1 < segments.len() {
            return true;
        }
        if cur.eq_ignore_ascii_case("Library")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches"))
            && i + 2 < segments.len()
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("AppData")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Local"))
            && ((third.is_some_and(is_known_cache_tool_dir) && i + 2 < segments.len())
                || (segments.get(i + 3).is_some_and(|s| {
                    let s = s.as_ref();
                    s.eq_ignore_ascii_case("Cache") || s.eq_ignore_ascii_case("Caches")
                }) && i + 3 < segments.len()))
        {
            return true;
        }
    }
    false
}

fn is_ephemeral_env_build_cache_root_segments<S: AsRef<str>>(
    segments: &[S],
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let strip_win = cfg!(windows);
    for root in ephemeral_cache_roots {
        let root_segs = normal_path_segments(root, strip_win);
        if !root_segs.is_empty()
            && segments.len() > root_segs.len()
            && path_starts_with_segments(segments, &root_segs)
            && segments
                .get(root_segs.len())
                .is_some_and(|s| s.as_ref().eq_ignore_ascii_case("nx"))
        {
            return true;
        }
    }
    for i in 0..segments.len() {
        let cur = segments[i].as_ref();
        let next = segments.get(i + 1).map(AsRef::as_ref);
        let third = segments.get(i + 2).map(AsRef::as_ref);
        if (cur.eq_ignore_ascii_case(".nx")
            || cur.eq_ignore_ascii_case(".moon")
            || cur.eq_ignore_ascii_case(".turbo"))
            && next.is_some_and(|n| n.eq_ignore_ascii_case("cache"))
        {
            return true;
        }
        // `HomeProjectScanner` emits `<proj>/.next`, so `.next` itself must qualify as a root
        // while `is_ephemeral_build_cache_env_at` strictly confines `.env*` to `.next/standalone/...`.
        if cur.eq_ignore_ascii_case(".next") {
            return true;
        }
        if cur.eq_ignore_ascii_case(".cache") && next.is_some_and(|n| n.eq_ignore_ascii_case("nx"))
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("Library")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Caches"))
            && third.is_some_and(|t| t.eq_ignore_ascii_case("nx"))
        {
            return true;
        }
        if cur.eq_ignore_ascii_case("AppData")
            && next.is_some_and(|n| n.eq_ignore_ascii_case("Local"))
            && third.is_some_and(|t| t.eq_ignore_ascii_case("nx"))
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `root` itself (either lexically or canonicalized) is an eligible ephemeral
/// cache root under which nested ephemeral dependency `.git` checkouts may be exempted.
pub fn is_ephemeral_git_cache_root(root: &Path, ephemeral_cache_roots: &[PathBuf]) -> bool {
    let strip_win = cfg!(windows);
    if is_ephemeral_git_cache_root_segments(
        &normal_path_segments(root, strip_win),
        ephemeral_cache_roots,
    ) {
        return true;
    }
    std::fs::canonicalize(root).ok().is_some_and(|canon| {
        is_ephemeral_git_cache_root_segments(
            &normal_path_segments(&canon, strip_win),
            ephemeral_cache_roots,
        )
    })
}

/// Returns `true` when `root` itself (either lexically or canonicalized) is an eligible ephemeral
/// build-output cache root under which generated `.env*` copies may be exempted.
pub fn is_ephemeral_env_build_cache_root(root: &Path, ephemeral_cache_roots: &[PathBuf]) -> bool {
    let strip_win = cfg!(windows);
    if is_ephemeral_env_build_cache_root_segments(
        &normal_path_segments(root, strip_win),
        ephemeral_cache_roots,
    ) {
        return true;
    }
    std::fs::canonicalize(root).ok().is_some_and(|canon| {
        is_ephemeral_env_build_cache_root_segments(
            &normal_path_segments(&canon, strip_win),
            ephemeral_cache_roots,
        )
    })
}

/// Returns `true` when `path` contains at least one `.git` component and every `.git` component
/// resides inside a recognized ephemeral cache checkout subtree.
pub fn is_ephemeral_cache_git_path(path: &Path) -> bool {
    is_ephemeral_cache_git_path_with_roots(path, &[])
}

/// Variant of [`is_ephemeral_cache_git_path`] that also recognizes explicit `ephemeral_cache_roots`
/// (such as a custom non-`.cache` `$XDG_CACHE_HOME`).
pub fn is_ephemeral_cache_git_path_with_roots(
    path: &Path,
    ephemeral_cache_roots: &[PathBuf],
) -> bool {
    let segments = normal_path_segments(path, cfg!(windows));
    let mut saw_git = false;
    for (idx, seg) in segments.iter().enumerate() {
        if seg.eq_ignore_ascii_case(".git") {
            saw_git = true;
            if !is_ephemeral_cache_git_at(&segments, idx)
                && !is_ephemeral_cache_git_under_roots(&segments, idx, ephemeral_cache_roots)
            {
                return false;
            }
        }
    }
    saw_git
}

/// Collects normalized and canonicalized user cache roots (`$XDG_CACHE_HOME`, `~/.cache`,
/// `~/Library/Caches`) for [`StandardPaths`].
pub fn collect_ephemeral_cache_roots(paths: &StandardPaths) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for tmpl in ["$XDG_CACHE_HOME", "~/.cache", "~/Library/Caches"] {
        let Some(raw) = paths.expand_template(tmpl) else {
            continue;
        };
        let norm = normalize_lexical_path(&raw);
        if !roots.contains(&norm) {
            roots.push(norm);
        }
        if let Ok(canon) = std::fs::canonicalize(&raw)
            && !roots.contains(&canon)
        {
            roots.push(canon);
        }
    }
    roots
}

fn normal_path_segments(path: &Path, strip_win_trailing: bool) -> Vec<String> {
    path.components()
        .filter_map(|comp| match comp {
            Component::Normal(seg) => {
                let raw = seg.to_string_lossy();
                let trimmed = if strip_win_trailing {
                    raw.trim_end_matches(['.', ' '])
                } else {
                    raw.as_ref()
                };
                Some(trimmed.to_string())
            }
            _ => None,
        })
        .collect()
}

pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

pub(crate) fn canonicalize_with_existing_prefix(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }

    if !path.components().any(|c| matches!(c, Component::ParentDir)) {
        let lex = normalize_lexical_path(path);
        if let Ok(canon) = std::fs::canonicalize(&lex) {
            return canon;
        }
        let mut cur = lex.as_path();
        let mut tail = Vec::new();
        while let Some(parent) = cur.parent() {
            if let Some(name) = cur.file_name() {
                tail.push(name.to_os_string());
            }
            if parent.as_os_str().is_empty() {
                break;
            }
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                let mut out = canon_parent;
                for seg in tail.into_iter().rev() {
                    out.push(seg);
                }
                return normalize_lexical_path(&out);
            }
            cur = parent;
        }
        return lex;
    }

    let mut out = PathBuf::new();
    let mut hit_missing = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !hit_missing {
                    let parent_candidate = if out.as_os_str().is_empty() {
                        PathBuf::from("..")
                    } else {
                        out.join("..")
                    };
                    if let Ok(canon) = std::fs::canonicalize(&parent_candidate) {
                        out = canon;
                        continue;
                    }
                    hit_missing = true;
                }
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => {
                out.push(seg);
                if !hit_missing {
                    if let Ok(canon) = std::fs::canonicalize(&out) {
                        out = canon;
                    } else {
                        hit_missing = true;
                    }
                }
            }
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn normalize_slashes_lower(path: &Path) -> String {
    let raw_owned = path.to_string_lossy().replace('\\', "/");
    let raw = if let Some(rest) = raw_owned
        .strip_prefix("//?/UNC/")
        .or_else(|| raw_owned.strip_prefix("//?/unc/"))
        .or_else(|| raw_owned.strip_prefix("//./UNC/"))
        .or_else(|| raw_owned.strip_prefix("//./unc/"))
    {
        format!("//{rest}")
    } else if let Some(rest) = raw_owned
        .strip_prefix("//?/")
        .or_else(|| raw_owned.strip_prefix("//./"))
    {
        rest.to_string()
    } else {
        raw_owned
    };
    let mut parts: Vec<&str> = Vec::new();
    let has_leading_slash = raw.starts_with('/');
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last()
                    && !last.ends_with(':')
                {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    if has_leading_slash {
        format!("/{joined}").to_ascii_lowercase()
    } else {
        joined.to_ascii_lowercase()
    }
}

const SCAN_UNIX_PROTECTED_PREFIXES: &[&str] = &[
    "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/System",
];

const SCAN_WINDOWS_PROTECTED_PREFIXES: &[&str] =
    &["c:/windows", "c:/program files", "c:/program files (x86)"];

#[derive(Default)]
struct MountPointCache {
    cached_at: Option<Instant>,
    by_anchor: HashMap<PathBuf, Vec<PathBuf>>,
}

/// Pre-resolved protected root/credential context used by cache scanners to pre-screen
/// unowned cache directories in a single traversal so cleaners never emit targets that
/// `SafetyGuard` will reject.
pub(crate) struct ProtectedScanContext {
    home_dir: Option<PathBuf>,
    exact_protected: Vec<PathBuf>,
    prefix_protected: Vec<PathBuf>,
    exact_protected_norm_lower: Vec<String>,
    prefix_protected_norm_lower: Vec<String>,
    win_prefix_protected: Vec<String>,
    ephemeral_cache_roots: Vec<PathBuf>,
    ephemeral_root_segments: Vec<Vec<String>>,
    home_prefix_segments: Vec<Vec<String>>,
    home_norm_lower: Option<String>,
    canon_home_norm_lower: Option<String>,
    mount_cache: RwLock<MountPointCache>,
}

const MAX_PROTECTED_SCAN_CONTEXT_CACHE: usize = 32;

type ProtectedScanContextCacheKey = (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf);
type ProtectedScanContextMap =
    RwLock<HashMap<ProtectedScanContextCacheKey, Arc<ProtectedScanContext>>>;

static PROTECTED_SCAN_CONTEXT_CACHE: OnceLock<ProtectedScanContextMap> = OnceLock::new();

fn protected_scan_context_cache_key(paths: &StandardPaths) -> ProtectedScanContextCacheKey {
    (
        paths.home.clone(),
        paths.cache_dir.clone(),
        paths.data_dir.clone(),
        paths.state_dir.clone(),
        paths.config_dir.clone(),
    )
}

/// Returns a shared, per-`StandardPaths` cached [`ProtectedScanContext`] so cleaner modules (such as
/// `dev/python.rs` calling `scan_dev_targets` 8 times) do not repeatedly `canonicalize()` roots.
pub(crate) fn shared_protected_scan_context(paths: &StandardPaths) -> Arc<ProtectedScanContext> {
    let cache = PROTECTED_SCAN_CONTEXT_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let key = protected_scan_context_cache_key(paths);
    if let Some(hit) = cache.read().ok().and_then(|g| g.get(&key).cloned()) {
        return hit;
    }

    let built = Arc::new(ProtectedScanContext::for_paths(paths));
    if let Ok(mut write_guard) = cache.write() {
        if let Some(hit) = write_guard.get(&key) {
            return Arc::clone(hit);
        }
        if write_guard.len() >= MAX_PROTECTED_SCAN_CONTEXT_CACHE {
            write_guard.clear();
        }
        write_guard.insert(key, Arc::clone(&built));
    }
    built
}

impl ProtectedScanContext {
    pub(crate) fn for_paths(paths: &StandardPaths) -> Self {
        Self::new_with_roots(Some(&paths.home), collect_ephemeral_cache_roots(paths))
    }

    fn new_with_roots(home: Option<&Path>, ephemeral_cache_roots: Vec<PathBuf>) -> Self {
        let mut exact_protected = Vec::new();
        for raw in [
            "/",
            "/tmp",
            "/var",
            "/var/tmp",
            "/private/tmp",
            "/private/var",
            "/private/var/tmp",
        ] {
            let p = PathBuf::from(raw);
            if !exact_protected.contains(&p) {
                exact_protected.push(p.clone());
            }
            if let Ok(canon) = std::fs::canonicalize(&p)
                && !exact_protected.contains(&canon)
            {
                exact_protected.push(canon);
            }
        }

        let mut prefix_protected = Vec::new();
        for raw in SCAN_UNIX_PROTECTED_PREFIXES {
            let p = PathBuf::from(raw);
            prefix_protected.push(p.clone());
            if let Ok(canon) = std::fs::canonicalize(&p)
                && !prefix_protected.contains(&canon)
            {
                prefix_protected.push(canon);
            }
        }

        let mut home_norm_lower = None;
        let mut canon_home_norm_lower = None;
        let strip_win = cfg!(windows);
        let mut expanded_ephemeral_cache_roots =
            Vec::with_capacity(ephemeral_cache_roots.len() * 2);
        let mut ephemeral_root_segments = Vec::new();
        for root in &ephemeral_cache_roots {
            if !expanded_ephemeral_cache_roots.contains(root) {
                expanded_ephemeral_cache_roots.push(root.clone());
            }
            let segs = normal_path_segments(root, strip_win);
            if !segs.is_empty() && !ephemeral_root_segments.contains(&segs) {
                ephemeral_root_segments.push(segs);
            }
            if root.is_absolute()
                && !root
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                let canon = canonicalize_with_existing_prefix(root);
                if !expanded_ephemeral_cache_roots.contains(&canon) {
                    expanded_ephemeral_cache_roots.push(canon.clone());
                }
                let canon_segs = normal_path_segments(&canon, strip_win);
                if !canon_segs.is_empty() && !ephemeral_root_segments.contains(&canon_segs) {
                    ephemeral_root_segments.push(canon_segs);
                }
            }
        }
        let mut home_prefix_segments = Vec::new();
        if let Some(home_raw) = home {
            let home_norm = normalize_lexical_path(home_raw);
            let h_lower = normalize_slashes_lower(&home_norm);
            let canon_home = std::fs::canonicalize(home_raw).ok();
            canon_home_norm_lower = canon_home
                .as_ref()
                .map(|p| normalize_slashes_lower(p))
                .filter(|s| s != &h_lower);
            home_norm_lower = Some(h_lower);
            let home_segs = normal_path_segments(&home_norm, strip_win);
            if !home_segs.is_empty() {
                home_prefix_segments.push(home_segs);
            }
            if let Some(ref ch) = canon_home {
                let canon_segs = normal_path_segments(ch, strip_win);
                if !canon_segs.is_empty() && !home_prefix_segments.contains(&canon_segs) {
                    home_prefix_segments.push(canon_segs);
                }
            }
            if !exact_protected.contains(&home_norm) {
                exact_protected.push(home_norm.clone());
            }
            if let Some(ref ch) = canon_home
                && !exact_protected.contains(ch)
            {
                exact_protected.push(ch.clone());
            }
            for cred in [".ssh", ".gnupg", ".aws", ".kube"] {
                let p = home_norm.join(cred);
                if !prefix_protected.contains(&p) {
                    prefix_protected.push(p.clone());
                }
                if let Some(ref ch) = canon_home {
                    let canon_cred = ch.join(cred);
                    if !prefix_protected.contains(&canon_cred) {
                        prefix_protected.push(canon_cred);
                    }
                }
                if let Ok(canon) = std::fs::canonicalize(&p)
                    && !prefix_protected.contains(&canon)
                {
                    prefix_protected.push(canon);
                }
            }
        }

        let mut win_prefix_protected: Vec<String> = SCAN_WINDOWS_PROTECTED_PREFIXES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for var in [
            "WINDIR",
            "SystemRoot",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
        ] {
            if let Some(val) = std::env::var_os(var) {
                let norm = normalize_slashes_lower(Path::new(&val));
                if !norm.is_empty() && !win_prefix_protected.contains(&norm) {
                    win_prefix_protected.push(norm);
                }
            }
        }

        let exact_protected_norm_lower = exact_protected
            .iter()
            .map(|p| normalize_slashes_lower(p))
            .collect();
        let prefix_protected_norm_lower = prefix_protected
            .iter()
            .map(|p| normalize_slashes_lower(p))
            .collect();

        Self {
            home_dir: home.map(Path::to_path_buf),
            exact_protected,
            prefix_protected,
            exact_protected_norm_lower,
            prefix_protected_norm_lower,
            win_prefix_protected,
            ephemeral_cache_roots: expanded_ephemeral_cache_roots,
            ephemeral_root_segments,
            home_prefix_segments,
            home_norm_lower,
            canon_home_norm_lower,
            mount_cache: RwLock::new(MountPointCache::default()),
        }
    }

    #[cfg(any(unix, windows))]
    fn cached_mounts_for_anchor_with<F>(&self, anchor: &Path, fetch: F) -> Vec<PathBuf>
    where
        F: FnOnce(&Path) -> HashSet<PathBuf>,
    {
        const MOUNT_CACHE_TTL: Duration = Duration::from_secs(5);
        let cached = self.mount_cache.read().ok().and_then(|guard| {
            let fresh = guard
                .cached_at
                .is_some_and(|ts| ts.elapsed() < MOUNT_CACHE_TTL);
            if fresh {
                guard.by_anchor.get(anchor).cloned()
            } else {
                None
            }
        });
        if let Some(hit) = cached {
            return hit;
        }
        let fetched: Vec<PathBuf> = fetch(anchor).into_iter().collect();
        if let Ok(mut guard) = self.mount_cache.write() {
            if guard
                .cached_at
                .is_none_or(|ts| ts.elapsed() >= MOUNT_CACHE_TTL)
            {
                guard.by_anchor.clear();
                guard.cached_at = Some(Instant::now());
            }
            guard
                .by_anchor
                .insert(anchor.to_path_buf(), fetched.clone());
        }
        fetched
    }

    #[cfg(any(unix, windows))]
    fn child_mounts_under_with<C, F>(
        &self,
        path: &Path,
        windows_semantics: bool,
        anchor_fn: fn(&Path) -> PathBuf,
        canon_fn: C,
        mut fetch_mounts: F,
    ) -> HashSet<PathBuf>
    where
        C: FnOnce(&Path) -> Option<PathBuf>,
        F: FnMut(&Path) -> HashSet<PathBuf>,
    {
        let lex_anchor = anchor_fn(path);
        let canon = canon_fn(path);
        let canon_anchor = canon
            .as_deref()
            .map(anchor_fn)
            .filter(|ca| *ca != lex_anchor);

        let mut candidate_mounts =
            self.cached_mounts_for_anchor_with(&lex_anchor, &mut fetch_mounts);
        if let Some(ref ca) = canon_anchor {
            candidate_mounts.extend(self.cached_mounts_for_anchor_with(ca, &mut fetch_mounts));
        }
        if candidate_mounts.is_empty() {
            return HashSet::new();
        }

        let norm_root = normalize_mount_path_for(path, windows_semantics);
        let norm_canon = canon
            .as_deref()
            .map(|p| normalize_mount_path_for(p, windows_semantics));
        let mut mounts = HashSet::new();
        for mp in &candidate_mounts {
            if let Some(rel) = strip_strict_child_mount_prefix(mp, &norm_root, windows_semantics) {
                mounts.insert(path.join(rel));
                mounts.insert(mp.clone());
            }
            if let Some(ref cr) = norm_canon
                && let Some(rel) = strip_strict_child_mount_prefix(mp, cr, windows_semantics)
            {
                mounts.insert(path.join(rel));
                mounts.insert(mp.clone());
            }
        }
        mounts
    }

    fn child_mounts_under(&self, path: &Path) -> HashSet<PathBuf> {
        #[cfg(not(any(unix, windows)))]
        {
            collect_mount_points_under(path)
        }
        #[cfg(any(unix, windows))]
        {
            self.child_mounts_under_with(
                path,
                cfg!(windows),
                mount_query_anchor,
                |p| std::fs::canonicalize(p).ok(),
                collect_mount_points_under,
            )
        }
    }

    fn base_prefix_len(&self, segments: &[String]) -> usize {
        longest_matching_prefix_len(segments, &self.ephemeral_root_segments)
            .into_iter()
            .chain(longest_matching_prefix_len(
                segments,
                &self.home_prefix_segments,
            ))
            .max()
            .unwrap_or(0)
    }

    fn is_ephemeral_git_cache_root(&self, root: &Path) -> bool {
        let strip_win = cfg!(windows);
        let lex = normalize_lexical_path(root);
        let canon = std::fs::canonicalize(root).ok();
        for cand in [Some(&lex), canon.as_ref()].into_iter().flatten() {
            let segs = normal_path_segments(cand, strip_win);
            if let Some(eph_len) = longest_matching_prefix_len(&segs, &self.ephemeral_root_segments)
            {
                if segs.len() > eph_len {
                    return true;
                }
            } else if let Some(home_len) =
                longest_matching_prefix_len(&segs, &self.home_prefix_segments)
            {
                let suffix = &segs[home_len..];
                if !suffix.is_empty() && is_ephemeral_git_cache_root_segments(suffix, &[]) {
                    return true;
                }
            } else if is_ephemeral_git_cache_root_segments(&segs, &self.ephemeral_cache_roots) {
                return true;
            }
        }
        false
    }

    fn is_ephemeral_env_build_cache_root(&self, root: &Path) -> bool {
        let strip_win = cfg!(windows);
        let lex = normalize_lexical_path(root);
        let canon = std::fs::canonicalize(root).ok();
        for cand in [Some(&lex), canon.as_ref()].into_iter().flatten() {
            let segs = normal_path_segments(cand, strip_win);
            if let Some(eph_len) = longest_matching_prefix_len(&segs, &self.ephemeral_root_segments)
            {
                if segs.len() > eph_len {
                    let suffix = &segs[eph_len..];
                    if suffix[0].eq_ignore_ascii_case("nx")
                        || is_ephemeral_env_build_cache_root_segments(suffix, &[])
                    {
                        return true;
                    }
                }
            } else if let Some(home_len) =
                longest_matching_prefix_len(&segs, &self.home_prefix_segments)
            {
                let suffix = &segs[home_len..];
                if !suffix.is_empty() && is_ephemeral_env_build_cache_root_segments(suffix, &[]) {
                    return true;
                }
            } else if is_ephemeral_env_build_cache_root_segments(&segs, &self.ephemeral_cache_roots)
            {
                return true;
            }
        }
        false
    }

    fn is_ephemeral_cache_git_path(&self, path: &Path) -> bool {
        let segments = normal_path_segments(path, cfg!(windows));
        let base_idx = self.base_prefix_len(&segments);
        let mut saw_git = false;
        for (idx, seg) in segments.iter().enumerate() {
            if seg.eq_ignore_ascii_case(".git") {
                saw_git = true;
                if idx < base_idx
                    || (!is_ephemeral_cache_git_at(&segments[base_idx..], idx - base_idx)
                        && !is_ephemeral_cache_git_under_roots(
                            &segments,
                            idx,
                            &self.ephemeral_cache_roots,
                        ))
                {
                    return false;
                }
            }
        }
        saw_git
    }

    fn is_ephemeral_build_cache_env_path(&self, path: &Path) -> bool {
        let segments = normal_path_segments(path, cfg!(windows));
        let base_idx = self.base_prefix_len(&segments);
        let mut saw_env = false;
        for (idx, seg) in segments.iter().enumerate() {
            if is_protected_credential_component_name(seg) {
                return false;
            }
            if is_protected_env_component_name(seg) {
                saw_env = true;
                if idx < base_idx
                    || (!is_ephemeral_build_cache_env_at(&segments[base_idx..], idx - base_idx)
                        && !is_ephemeral_build_cache_env_under_roots(
                            &segments,
                            idx,
                            &self.ephemeral_cache_roots,
                        ))
                {
                    return false;
                }
            }
        }
        saw_env
    }

    fn matches_windows_or_case_insensitive_roots(&self, slash_norm: &str) -> bool {
        for win_prefix in &self.win_prefix_protected {
            if slash_norm == win_prefix
                || slash_norm
                    .strip_prefix(win_prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                return true;
            }
        }
        let bytes = slash_norm.as_bytes();
        if (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
            || (bytes.len() == 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'/')
        {
            return true;
        }
        if cfg!(any(windows, target_os = "macos")) {
            for home_lower in self
                .home_norm_lower
                .as_deref()
                .into_iter()
                .chain(self.canon_home_norm_lower.as_deref())
            {
                if slash_norm == home_lower {
                    return true;
                }
                for cred in [".ssh", ".gnupg", ".aws", ".kube"] {
                    let cred_prefix = format!("{}/{cred}", home_lower.trim_end_matches('/'));
                    if slash_norm == cred_prefix
                        || slash_norm
                            .strip_prefix(&cred_prefix)
                            .is_some_and(|rest| rest.starts_with('/'))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn matches_protected_roots(&self, path: &Path) -> bool {
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            let path_norm = normalize_slashes_lower(path);
            if self
                .exact_protected_norm_lower
                .iter()
                .any(|p| p == &path_norm)
            {
                return true;
            }
            return self.prefix_protected_norm_lower.iter().any(|prefix_norm| {
                path_norm == *prefix_norm
                    || path_norm
                        .strip_prefix(prefix_norm.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            });
        }
        if self.exact_protected.iter().any(|p| p == path) {
            return true;
        }
        self.prefix_protected
            .iter()
            .any(|prefix| path == prefix || path.starts_with(prefix))
    }

    pub(crate) fn is_protected_resolved_path(&self, path: &Path) -> bool {
        self.is_protected_resolved_path_with_exemptions(path, false, false)
    }

    fn is_protected_lexical_with_exemptions(
        &self,
        path: &Path,
        allow_ephemeral_git: bool,
        allow_ephemeral_env: bool,
    ) -> bool {
        if path.as_os_str().is_empty() {
            return true;
        }
        let has_disallowed_segment = |candidate: &Path| {
            normal_path_segments(candidate, cfg!(windows))
                .iter()
                .any(|seg| {
                    is_protected_credential_component_name(seg)
                        || (seg.eq_ignore_ascii_case(".git")
                            && (!allow_ephemeral_git
                                || !self.is_ephemeral_cache_git_path(candidate)))
                        || (is_protected_env_component_name(seg)
                            && (!allow_ephemeral_env
                                || !self.is_ephemeral_build_cache_env_path(candidate)))
                })
        };
        let slash_norm = normalize_slashes_lower(path);
        if self.matches_windows_or_case_insensitive_roots(&slash_norm) {
            return true;
        }
        let lex = normalize_lexical_path(path);
        self.matches_protected_roots(&lex)
            || is_protected_cleaner_target_with_home(&lex, self.home_dir.as_deref())
            || has_disallowed_segment(&lex)
    }

    fn is_protected_resolved_path_with_exemptions(
        &self,
        path: &Path,
        allow_ephemeral_git: bool,
        allow_ephemeral_env: bool,
    ) -> bool {
        if self.is_protected_lexical_with_exemptions(path, allow_ephemeral_git, allow_ephemeral_env)
        {
            return true;
        }
        let has_disallowed_segment = |candidate: &Path| {
            normal_path_segments(candidate, cfg!(windows))
                .iter()
                .any(|seg| {
                    is_protected_credential_component_name(seg)
                        || (seg.eq_ignore_ascii_case(".git")
                            && (!allow_ephemeral_git
                                || !self.is_ephemeral_cache_git_path(candidate)))
                        || (is_protected_env_component_name(seg)
                            && (!allow_ephemeral_env
                                || !self.is_ephemeral_build_cache_env_path(candidate)))
                })
        };
        if let Ok(canon) = std::fs::canonicalize(path) {
            let canon_slash = normalize_slashes_lower(&canon);
            if self.matches_windows_or_case_insensitive_roots(&canon_slash)
                || self.matches_protected_roots(&canon)
                || is_protected_cleaner_target_with_home(&canon, self.home_dir.as_deref())
                || has_disallowed_segment(&canon)
            {
                return true;
            }
        }
        false
    }

    fn symlink_points_to_protected(&self, symlink_path: &Path) -> bool {
        const MAX_SYMLINK_HOPS: usize = 40;
        let mut visited = HashSet::new();
        let mut current = symlink_path.to_path_buf();

        for hop in 0..MAX_SYMLINK_HOPS {
            if hop > 0 {
                if self.is_protected_resolved_path(&current) {
                    return true;
                }
                if let Ok(canon) = std::fs::canonicalize(&current) {
                    return self.is_protected_resolved_path(&canon);
                }
            }
            let visit_key = canonicalize_with_existing_prefix(&current);
            if hop > 0 && self.is_protected_resolved_path(&visit_key) {
                return true;
            }
            if !visited.insert(visit_key) {
                // Self-contained symlink cycle inside a cache dir is safe to unlink.
                return false;
            }

            let raw_target = match std::fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let Ok(target) = std::fs::read_link(&current) else {
                        return true;
                    };
                    target
                }
                Ok(_) | Err(_) => {
                    return self
                        .is_protected_resolved_path(&canonicalize_with_existing_prefix(&current));
                }
            };

            let combined = if raw_target.is_absolute() {
                raw_target
            } else {
                let parent = current
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                canonicalize_with_existing_prefix(parent).join(raw_target)
            };
            current = canonicalize_with_existing_prefix(&combined);
        }

        // Fail closed if symlink chain exceeds MAX_SYMLINK_HOPS.
        true
    }
}

/// Safe directory measurement result including whether unprivileged removal requires elevation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SafeDirMeasure {
    pub bytes: u64,
    pub files: u64,
    pub requires_elevation: bool,
    pub latest_mtime: Option<SystemTime>,
}

#[cfg(any(unix, windows))]
fn normalize_mount_path_for(path: &Path, strip_windows_verbatim: bool) -> PathBuf {
    if strip_windows_verbatim {
        let raw = path.to_string_lossy();
        let stripped = strip_windows_verbatim_prefix(raw.as_ref());
        normalize_lexical_path(Path::new(stripped.as_ref()))
    } else {
        normalize_lexical_path(path)
    }
}

#[cfg(any(windows, test))]
fn windows_mount_query_anchor(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let stripped = strip_windows_verbatim_prefix(raw.as_ref());
    let s = stripped.as_ref();
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        if bytes.get(2).is_some_and(|&b| b == b'\\' || b == b'/') {
            return PathBuf::from(format!("{drive}:\\"));
        }
        return PathBuf::from(format!("{drive}:"));
    }
    if let Some(rest) = s.strip_prefix(r"\\").or_else(|| s.strip_prefix("//")) {
        let mut parts = rest.split(['\\', '/']).filter(|p| !p.is_empty());
        if let (Some(server), Some(share)) = (parts.next(), parts.next()) {
            return PathBuf::from(format!(
                "\\\\{}\\{}\\",
                server.to_ascii_lowercase(),
                share.to_ascii_lowercase()
            ));
        }
    }
    PathBuf::from(s)
}

#[cfg(any(unix, windows))]
fn mount_query_anchor(path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        let _ = path;
        PathBuf::from("/")
    }
    #[cfg(windows)]
    {
        windows_mount_query_anchor(path)
    }
}

#[cfg(any(unix, windows))]
fn strip_strict_child_mount_prefix(
    mp: &Path,
    root: &Path,
    case_insensitive: bool,
) -> Option<PathBuf> {
    if !case_insensitive {
        if mp == root {
            return None;
        }
        return mp.strip_prefix(root).ok().map(Path::to_path_buf);
    }
    let mp_comps: Vec<Component<'_>> = mp.components().collect();
    let root_comps: Vec<Component<'_>> = root.components().collect();
    if mp_comps.len() <= root_comps.len() {
        return None;
    }
    for (a, b) in mp_comps.iter().zip(root_comps.iter()) {
        if !a
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
        {
            return None;
        }
    }
    let mut rel = PathBuf::new();
    for comp in &mp_comps[root_comps.len()..] {
        rel.push(comp.as_os_str());
    }
    Some(rel)
}

#[cfg(unix)]
fn unix_parent_unwritable_for_uid(path: &Path, child_meta: &std::fs::Metadata, euid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return false;
    };
    let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    let is_real_euid = nix::unistd::geteuid().as_raw() == euid;
    if is_real_euid {
        if nix::unistd::access(
            parent,
            nix::unistd::AccessFlags::W_OK | nix::unistd::AccessFlags::X_OK,
        )
        .is_err()
        {
            return true;
        }
    } else if parent_meta.uid() != euid && (parent_meta.mode() & 0o002) == 0 {
        return true;
    }
    // Sticky bit (`S_ISVTX`): only the file owner or directory owner may unlink.
    let sticky = (parent_meta.mode() & 0o1000) != 0;
    sticky && parent_meta.uid() != euid && child_meta.uid() != euid
}

#[cfg(target_os = "macos")]
fn macos_immutable_flags(meta: &std::fs::Metadata) -> (bool, bool) {
    use std::os::macos::fs::MetadataExt;
    const UF_IMMUTABLE_FLAG: u32 = 0x0000_0002;
    const SF_IMMUTABLE_FLAG: u32 = 0x0002_0000;
    let flags = meta.st_flags();
    (
        (flags & UF_IMMUTABLE_FLAG) != 0,
        (flags & SF_IMMUTABLE_FLAG) != 0,
    )
}

#[cfg(all(unix, not(target_os = "macos")))]
fn macos_immutable_flags(_meta: &std::fs::Metadata) -> (bool, bool) {
    (false, false)
}

/// Checks whether cleaning `path` as an unprivileged user requires elevation (foreign UID owner,
/// unwritable parent, or macOS immutable flags) without walking descendants.
#[cfg(unix)]
pub(crate) fn path_requires_elevation_for_uid(path: &Path, euid: u32) -> Result<bool, ()> {
    use std::os::unix::fs::MetadataExt;

    if euid == 0 {
        return Ok(false);
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(false);
    };
    let (uf_imm, sf_imm) = macos_immutable_flags(&meta);
    if sf_imm {
        return Err(());
    }
    if meta.uid() != euid || uf_imm || unix_parent_unwritable_for_uid(path, &meta, euid) {
        return Ok(true);
    }
    Ok(false)
}

/// Single-pass non-following measurement for an unowned cache/temp entry that verifies it
/// contains no sockets, FIFOs, device nodes, protected credentials/env/VCS entries, protected
/// cleaner targets, or symlinks resolving into protected paths.
///
/// Returns `Ok(None)` if the target is missing, a symlink, or contains any unsafe entry so
/// callers never propose targets that `SafetyGuard` will reject.
pub(crate) fn measure_dir_if_safe_for_clean(
    path: &Path,
    ctx: &ProtectedScanContext,
    cancel: &CancellationToken,
) -> Result<Option<(u64, u64)>, CleanerError> {
    Ok(
        measure_dir_if_safe_for_clean_with_ownership(path, ctx, cancel)?
            .map(|m| (m.bytes, m.files)),
    )
}

/// Variant of [`measure_dir_if_safe_for_clean`] that also reports whether unprivileged removal
/// requires administrator elevation (foreign-owned entry/descendant or unwritable parent).
pub(crate) fn measure_dir_if_safe_for_clean_with_ownership(
    path: &Path,
    ctx: &ProtectedScanContext,
    cancel: &CancellationToken,
) -> Result<Option<SafeDirMeasure>, CleanerError> {
    #[cfg(unix)]
    let euid = Some(nix::unistd::geteuid().as_raw());
    #[cfg(not(unix))]
    let euid = None;
    measure_dir_if_safe_for_clean_inner(path, ctx, cancel, euid, |_, _| {})
}

/// Streaming variant of [`measure_dir_if_safe_for_clean`] invoking `on_chunk(delta_files, delta_bytes)`
/// periodically during directory traversal.
pub(crate) fn measure_dir_if_safe_for_clean_with_progress<F>(
    path: &Path,
    ctx: &ProtectedScanContext,
    cancel: &CancellationToken,
    on_chunk: F,
) -> Result<Option<(u64, u64)>, CleanerError>
where
    F: FnMut(u64, u64),
{
    #[cfg(unix)]
    let euid = Some(nix::unistd::geteuid().as_raw());
    #[cfg(not(unix))]
    let euid = None;
    Ok(
        measure_dir_if_safe_for_clean_inner(path, ctx, cancel, euid, on_chunk)?
            .map(|m| (m.bytes, m.files)),
    )
}

pub(crate) fn measure_dir_if_safe_for_clean_inner<F>(
    path: &Path,
    ctx: &ProtectedScanContext,
    cancel: &CancellationToken,
    effective_uid: Option<u32>,
    mut on_chunk: F,
) -> Result<Option<SafeDirMeasure>, CleanerError>
where
    F: FnMut(u64, u64),
{
    const PROGRESS_BATCH_FILES: u64 = 64;

    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(None);
    };
    if is_symlink_or_reparse_point(&meta)
        || is_protected_cleaner_target_with_home(path, ctx.home_dir.as_deref())
        || ctx.is_protected_resolved_path(path)
        || is_read_only_filesystem(path)
    {
        return Ok(None);
    }
    #[cfg(unix)]
    let mut requires_elevation = match effective_uid {
        Some(uid) => match path_requires_elevation_for_uid(path, uid) {
            Ok(elev) => elev,
            Err(()) => return Ok(None),
        },
        None => false,
    };
    #[cfg(not(unix))]
    let requires_elevation = {
        let _ = effective_uid;
        false
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let root_ft = meta.file_type();
        if root_ft.is_socket()
            || root_ft.is_fifo()
            || root_ft.is_block_device()
            || root_ft.is_char_device()
        {
            return Ok(None);
        }
    }
    if normal_path_segments(path, cfg!(windows)).iter().any(|seg| {
        seg.eq_ignore_ascii_case(".git") || is_protected_credential_or_env_component_name(seg)
    }) {
        return Ok(None);
    }
    let mut latest_mtime = meta.modified().ok();
    if !meta.is_dir() {
        if !meta.is_file() {
            return Ok(Some(SafeDirMeasure {
                bytes: 0,
                files: 0,
                requires_elevation,
                latest_mtime,
            }));
        }
        let allocated = allocated_regular_file_bytes(path, &meta);
        on_chunk(1, allocated);
        return Ok(Some(SafeDirMeasure {
            bytes: allocated,
            files: 1,
            requires_elevation,
            latest_mtime,
        }));
    }

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        meta.dev()
    };
    let child_mounts = ctx.child_mounts_under(path);
    let allow_root_git = ctx.is_ephemeral_git_cache_root(path);
    let allow_root_env = ctx.is_ephemeral_env_build_cache_root(path);

    let mut reported_files: u64 = 0;
    let mut reported_bytes: u64 = 0;

    run_walk_with_serial_fallback(path, |walker| {
        let mut total_bytes: u64 = 0;
        let mut file_count: u64 = 0;
        let mut batch_files: u64 = 0;
        #[cfg(unix)]
        let mut seen_inodes: std::collections::HashSet<(u64, u64)> =
            std::collections::HashSet::new();

        for entry_res in walker {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if err.is_busy() {
                        return Err(jwalk_busy_to_timed_out(
                            path,
                            "safe directory measurement",
                            &err,
                        ));
                    }
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "failing closed on unreadable entry during safe directory measurement"
                    );
                    return Ok(None);
                }
            };
            if let Some(child_err) = entry.read_children.as_ref().and_then(|rc| rc.error()) {
                if child_err.is_busy() {
                    return Err(jwalk_busy_to_timed_out(
                        path,
                        "safe directory subdirectory read",
                        child_err,
                    ));
                }
                tracing::debug!(
                    path = %entry.path().display(),
                    error = %child_err,
                    "failing closed on unreadable subdirectory during safe directory measurement"
                );
                return Ok(None);
            }
            if entry.depth() == 0 {
                continue;
            }
            let ft = entry.file_type();
            let entry_meta = entry.metadata().ok();
            if ft.is_file() && entry_meta.is_none() {
                return Ok(None);
            }
            #[cfg(unix)]
            if let (Some(uid), Some(m)) = (effective_uid, entry_meta.as_ref())
                && uid != 0
            {
                use std::os::unix::fs::MetadataExt;
                let (uf_imm, sf_imm) = macos_immutable_flags(m);
                if sf_imm {
                    return Ok(None);
                }
                if m.uid() != uid || uf_imm {
                    requires_elevation = true;
                }
            }
            let entry_is_reparse =
                entry_meta.as_ref().is_some_and(is_symlink_or_reparse_point) || ft.is_symlink();
            if !entry_is_reparse
                && let Some(ref m) = entry_meta
                && let Ok(mtime) = m.modified()
            {
                latest_mtime = Some(match latest_mtime {
                    Some(prev) => prev.max(mtime),
                    None => mtime,
                });
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if ft.is_socket() || ft.is_fifo() || ft.is_block_device() || ft.is_char_device() {
                    return Ok(None);
                }
            }

            let raw_name = entry.file_name().to_string_lossy();
            let name = if cfg!(windows) {
                raw_name.trim_end_matches(['.', ' '])
            } else {
                raw_name.as_ref()
            };
            let entry_path = entry.path();
            if is_protected_credential_component_name(name) {
                return Ok(None);
            }
            if is_protected_env_component_name(name)
                && (!allow_root_env
                    || entry_is_reparse
                    || !ctx.is_ephemeral_build_cache_env_path(&entry_path))
            {
                return Ok(None);
            }
            if ft.is_dir() {
                if entry_is_reparse || child_mounts.contains(&entry_path) {
                    return Ok(None);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let Some(ref dir_meta) = entry_meta else {
                        return Ok(None);
                    };
                    if dir_meta.dev() != root_dev {
                        return Ok(None);
                    }
                }
                #[cfg(not(unix))]
                if entry_meta.is_none() {
                    return Ok(None);
                }
            }
            if name.eq_ignore_ascii_case(".git")
                && (!allow_root_git
                    || entry_is_reparse
                    || !ctx.is_ephemeral_cache_git_path(&entry_path))
            {
                return Ok(None);
            }
            let is_protected_entry = if ft.is_symlink() || entry_is_reparse {
                ctx.is_protected_resolved_path_with_exemptions(
                    &entry_path,
                    allow_root_git && !entry_is_reparse,
                    allow_root_env && !entry_is_reparse,
                )
            } else {
                // Ancestor directories from the validated real root were already checked for
                // symlinks/reparse points and mount boundaries; lexical checks avoid per-file
                // `canonicalize` syscalls here.
                ctx.is_protected_lexical_with_exemptions(
                    &entry_path,
                    allow_root_git,
                    allow_root_env,
                )
            };
            if is_protected_entry {
                return Ok(None);
            }
            if ft.is_symlink() && ctx.symlink_points_to_protected(&entry_path) {
                return Ok(None);
            }

            if !entry_is_reparse
                && ft.is_file()
                && let Some(ref m) = entry_meta
                && !is_symlink_or_reparse_point(m)
                && m.is_file()
            {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if m.nlink() > 1 && !seen_inodes.insert((m.dev(), m.ino())) {
                        continue;
                    }
                }
                let bytes = allocated_regular_file_bytes(&entry_path, m);
                file_count += 1;
                batch_files += 1;
                total_bytes = total_bytes.saturating_add(bytes);
                if batch_files >= PROGRESS_BATCH_FILES {
                    let df = file_count.saturating_sub(reported_files);
                    let db = total_bytes.saturating_sub(reported_bytes);
                    if df > 0 || db > 0 {
                        on_chunk(df, db);
                        reported_files = reported_files.max(file_count);
                        reported_bytes = reported_bytes.max(total_bytes);
                    }
                    batch_files = 0;
                }
            }
        }

        let df = file_count.saturating_sub(reported_files);
        let db = total_bytes.saturating_sub(reported_bytes);
        if df > 0 || db > 0 {
            on_chunk(df, db);
            reported_files = reported_files.max(file_count);
            reported_bytes = reported_bytes.max(total_bytes);
        }

        Ok(Some(SafeDirMeasure {
            bytes: total_bytes,
            files: file_count,
            requires_elevation,
            latest_mtime,
        }))
    })
}

/// Loads the Mole-compatible plain-text whitelist from `paths.config_dir.join("whitelist")`
/// (strictly resolved via [`StandardPaths`], never hardcoded `$HOME`).
///
/// One path or glob pattern per line; blank lines and `#` comments are ignored. Symlinked or
/// oversized (> 1 MiB) whitelist files are skipped safely.
#[must_use]
pub fn load_plain_whitelist_file(paths: &StandardPaths) -> Vec<String> {
    let whitelist_path = paths.config_dir.join("whitelist");
    let Ok(meta) = std::fs::symlink_metadata(&whitelist_path) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 1024 * 1024 {
        return Vec::new();
    }
    let Ok(raw) = std::fs::read_to_string(&whitelist_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let resolved = if trimmed.starts_with("~/")
            || trimmed == "~"
            || trimmed.starts_with("$HOME")
            || trimmed.starts_with("${HOME}")
            || trimmed.starts_with("$XDG_")
            || trimmed.starts_with("${XDG_")
            || trimmed.starts_with("%USERPROFILE%")
            || trimmed.starts_with("%LOCALAPPDATA%")
            || trimmed.starts_with("%APPDATA%")
            || trimmed.starts_with("%TEMP%")
        {
            paths
                .expand_template(trimmed)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| trimmed.to_string())
        } else {
            trimmed.to_string()
        };
        if !resolved.is_empty() && !out.contains(&resolved) {
            out.push(resolved);
        }
    }
    out
}

/// Merges `base_excludes` with entries loaded from [`load_plain_whitelist_file`], preserving order
/// without duplicates.
#[must_use]
pub fn merge_whitelist_excludes(paths: &StandardPaths, base_excludes: &[String]) -> Vec<String> {
    let whitelist = load_plain_whitelist_file(paths);
    if whitelist.is_empty() {
        return base_excludes.to_vec();
    }
    let mut merged = base_excludes.to_vec();
    for entry in whitelist {
        if !merged.contains(&entry) {
            merged.push(entry);
        }
    }
    merged
}

/// Parses `WorkingDirectory=` entries from a systemd `.service` unit file.
#[must_use]
pub fn parse_systemd_service_working_dirs(unit_content: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for raw_line in unit_content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("WorkingDirectory") {
            continue;
        }
        let mut cleaned = val.trim();
        if let Some(rest) = cleaned.strip_prefix('-') {
            cleaned = rest.trim();
        }
        if (cleaned.starts_with('"') && cleaned.ends_with('"') && cleaned.len() >= 2)
            || (cleaned.starts_with('\'') && cleaned.ends_with('\'') && cleaned.len() >= 2)
        {
            cleaned = &cleaned[1..cleaned.len() - 1];
        }
        if cleaned.is_empty() || cleaned == "~" {
            continue;
        }
        let p = PathBuf::from(cleaned);
        if (cleaned.starts_with('/') || p.is_absolute()) && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Parses `<key>WorkingDirectory</key>` (and non-system `<key>ProgramArguments</key>` project paths)
/// from a macOS LaunchAgent `.plist` file.
#[must_use]
pub fn parse_launchd_working_dirs(plist_content: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut rest = plist_content;
    let mut expect_working_dir = false;
    let mut in_prog_args = false;

    while let Some(lt) = rest.find('<') {
        rest = &rest[lt + 1..];
        let Some(gt) = rest.find('>') else {
            break;
        };
        let tag = rest[..gt].trim();
        rest = &rest[gt + 1..];

        if tag.eq_ignore_ascii_case("key") {
            if let Some(end) = rest.find("</key>") {
                let key_name = rest[..end].trim();
                expect_working_dir = key_name == "WorkingDirectory";
                in_prog_args = key_name == "ProgramArguments";
                rest = &rest[end + 6..];
            }
        } else if tag.eq_ignore_ascii_case("string") {
            if let Some(end) = rest.find("</string>") {
                let val = rest[..end].trim();
                rest = &rest[end + 9..];
                if expect_working_dir {
                    let p = PathBuf::from(val);
                    if (val.starts_with('/') || p.is_absolute()) && !out.contains(&p) {
                        out.push(p);
                    }
                    expect_working_dir = false;
                } else if in_prog_args {
                    let p = PathBuf::from(val);
                    if (val.starts_with('/') || p.is_absolute())
                        && !is_launchd_system_bin_path(&p)
                        && !out.contains(&p)
                    {
                        out.push(p);
                    }
                }
            }
        } else if tag.eq_ignore_ascii_case("/array") {
            in_prog_args = false;
        } else if !tag.starts_with('/')
            && !tag.starts_with('?')
            && !tag.starts_with('!')
            && tag != "array"
        {
            expect_working_dir = false;
        }
    }

    out
}

fn is_launchd_system_bin_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('\\', "/");
    norm.starts_with("/bin/")
        || norm.starts_with("/sbin/")
        || norm.starts_with("/usr/bin/")
        || norm.starts_with("/usr/sbin/")
        || norm.starts_with("/usr/libexec/")
        || norm.starts_with("/System/")
        || norm.starts_with("/opt/homebrew/bin/")
        || norm.starts_with("/usr/local/bin/")
}

/// Reads a regular file (bounded to `max_bytes`) safely without reading devices/FIFOs.
pub(crate) fn read_bounded_file_bytes(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    use std::io::Read;

    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max_bytes as u64 {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take(max_bytes as u64 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

/// Reads an XML or Apple binary (`bplist00`) property list file into an XML plist string.
pub(crate) fn read_plist_as_xml_text(path: &Path, max_bytes: usize) -> Option<String> {
    let bytes = read_bounded_file_bytes(path, max_bytes)?;
    if bytes.starts_with(b"bplist00") {
        decode_bplist00_to_xml(&bytes)
    } else {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// Decodes an Apple `bplist00` binary property list buffer into an XML plist string.
pub(crate) fn decode_bplist00_to_xml(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 40 || !bytes.starts_with(b"bplist00") {
        return None;
    }
    let trailer_start = bytes.len() - 32;
    let trailer = &bytes[trailer_start..];
    let offset_int_size = usize::from(trailer[6]);
    let object_ref_size = usize::from(trailer[7]);
    if !matches!(offset_int_size, 1 | 2 | 4 | 8) || !matches!(object_ref_size, 1 | 2 | 4 | 8) {
        return None;
    }
    let num_objects = u64::from_be_bytes(trailer[8..16].try_into().ok()?);
    let top_object = u64::from_be_bytes(trailer[16..24].try_into().ok()?);
    let offset_table_offset = u64::from_be_bytes(trailer[24..32].try_into().ok()?);
    if num_objects == 0 || num_objects > 65_536 || top_object >= num_objects {
        return None;
    }
    let table_bytes = usize::try_from(num_objects)
        .ok()?
        .checked_mul(offset_int_size)?;
    let offset_table_start = usize::try_from(offset_table_offset).ok()?;
    if offset_table_start < 8 || offset_table_start.checked_add(table_bytes)? != trailer_start {
        return None;
    }

    fn read_be_uint(slice: &[u8]) -> Option<u64> {
        if slice.is_empty() || slice.len() > 8 {
            return None;
        }
        let mut acc = 0u64;
        for &b in slice {
            acc = (acc << 8) | u64::from(b);
        }
        Some(acc)
    }

    fn read_obj_offset(
        bytes: &[u8],
        offset_table_start: usize,
        offset_int_size: usize,
        num_objects: u64,
        idx: u64,
    ) -> Option<usize> {
        if idx >= num_objects {
            return None;
        }
        let pos = offset_table_start
            .checked_add(usize::try_from(idx).ok()?.checked_mul(offset_int_size)?)?;
        let end = pos.checked_add(offset_int_size)?;
        let off = usize::try_from(read_be_uint(bytes.get(pos..end)?)?).ok()?;
        if off < 8 || off >= offset_table_start {
            return None;
        }
        Some(off)
    }

    fn read_count(
        bytes: &[u8],
        offset_table_start: usize,
        pos: usize,
        nibble: u8,
    ) -> Option<(usize, usize)> {
        if nibble < 0x0f {
            return Some((usize::from(nibble), pos));
        }
        let int_marker = *bytes.get(pos)?;
        if (int_marker & 0xf0) != 0x10 {
            return None;
        }
        let exp = int_marker & 0x0f;
        if exp > 3 {
            return None;
        }
        let byte_len = 1usize << exp;
        let start = pos.checked_add(1)?;
        let end = start.checked_add(byte_len)?;
        if end > offset_table_start {
            return None;
        }
        let count = usize::try_from(read_be_uint(bytes.get(start..end)?)?).ok()?;
        Some((count, end))
    }

    fn push_xml_escaped(out: &mut String, s: &str) {
        for ch in s.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&apos;"),
                _ => out.push(ch),
            }
        }
    }

    struct BplistCtx<'a> {
        bytes: &'a [u8],
        offset_table_start: usize,
        offset_int_size: usize,
        object_ref_size: usize,
        num_objects: u64,
        nodes_remaining: usize,
        visiting: HashSet<u64>,
    }

    fn emit_obj(
        ctx: &mut BplistCtx<'_>,
        obj_idx: u64,
        depth: usize,
        as_key: bool,
        out: &mut String,
    ) -> Option<()> {
        const MAX_BPLIST_DEPTH: usize = 32;
        if depth > MAX_BPLIST_DEPTH || ctx.nodes_remaining == 0 {
            return None;
        }
        ctx.nodes_remaining -= 1;
        if !ctx.visiting.insert(obj_idx) {
            return None;
        }

        let res = (|| -> Option<()> {
            let off = read_obj_offset(
                ctx.bytes,
                ctx.offset_table_start,
                ctx.offset_int_size,
                ctx.num_objects,
                obj_idx,
            )?;
            let marker = *ctx.bytes.get(off)?;
            let kind = marker & 0xf0;
            let info = marker & 0x0f;
            let body_pos = off.checked_add(1)?;

            match marker {
                0x00 | 0x0f => {
                    if as_key {
                        out.push_str("<key></key>");
                    } else {
                        out.push_str("<string></string>");
                    }
                }
                0x08 => out.push_str("<false/>"),
                0x09 => out.push_str("<true/>"),
                _ if kind == 0x10 => {
                    if info > 4 {
                        return None;
                    }
                    let len = 1usize << info;
                    let end = body_pos.checked_add(len)?;
                    if end > ctx.offset_table_start {
                        return None;
                    }
                    let raw = ctx.bytes.get(body_pos..end)?;
                    let val_str = if raw.len() <= 8 {
                        if raw.len() == 8 {
                            (read_be_uint(raw)? as i64).to_string()
                        } else {
                            read_be_uint(raw)?.to_string()
                        }
                    } else {
                        "0".to_string()
                    };
                    out.push_str("<integer>");
                    out.push_str(&val_str);
                    out.push_str("</integer>");
                }
                _ if kind == 0x20 => {
                    if info > 3 {
                        return None;
                    }
                    let len = 1usize << info;
                    let end = body_pos.checked_add(len)?;
                    if end > ctx.offset_table_start {
                        return None;
                    }
                    out.push_str("<real>0</real>");
                }
                0x33 => {
                    let end = body_pos.checked_add(8)?;
                    if end > ctx.offset_table_start {
                        return None;
                    }
                    out.push_str("<date></date>");
                }
                _ if kind == 0x40 => {
                    let (len, start) =
                        read_count(ctx.bytes, ctx.offset_table_start, body_pos, info)?;
                    let end = start.checked_add(len)?;
                    if end > ctx.offset_table_start {
                        return None;
                    }
                    out.push_str("<data></data>");
                }
                _ if kind == 0x50 => {
                    let (len, start) =
                        read_count(ctx.bytes, ctx.offset_table_start, body_pos, info)?;
                    let end = start.checked_add(len)?;
                    if end > ctx.offset_table_start {
                        return None;
                    }
                    let s = String::from_utf8_lossy(ctx.bytes.get(start..end)?);
                    out.push_str(if as_key { "<key>" } else { "<string>" });
                    push_xml_escaped(out, &s);
                    out.push_str(if as_key { "</key>" } else { "</string>" });
                }
                _ if kind == 0x60 => {
                    let (units, start) =
                        read_count(ctx.bytes, ctx.offset_table_start, body_pos, info)?;
                    let byte_len = units.checked_mul(2)?;
                    let end = start.checked_add(byte_len)?;
                    if end > ctx.offset_table_start {
                        return None;
                    }
                    let raw = ctx.bytes.get(start..end)?;
                    let code_units: Vec<u16> = raw
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_be_bytes(*c))
                        .collect();
                    let s = String::from_utf16_lossy(&code_units);
                    out.push_str(if as_key { "<key>" } else { "<string>" });
                    push_xml_escaped(out, &s);
                    out.push_str(if as_key { "</key>" } else { "</string>" });
                }
                _ if kind == 0x80 => {
                    let len = usize::from(info).checked_add(1)?;
                    let end = body_pos.checked_add(len)?;
                    if end > ctx.offset_table_start {
                        return None;
                    }
                    let val = read_be_uint(ctx.bytes.get(body_pos..end)?).unwrap_or(0);
                    out.push_str("<integer>");
                    out.push_str(&val.to_string());
                    out.push_str("</integer>");
                }
                _ if kind == 0xa0 => {
                    let (count, start) =
                        read_count(ctx.bytes, ctx.offset_table_start, body_pos, info)?;
                    let ref_bytes = count.checked_mul(ctx.object_ref_size)?;
                    let end = start.checked_add(ref_bytes)?;
                    if end > ctx.offset_table_start {
                        return None;
                    }
                    out.push_str("<array>");
                    for i in 0..count {
                        let rpos = start + i * ctx.object_ref_size;
                        let child_idx =
                            read_be_uint(ctx.bytes.get(rpos..rpos + ctx.object_ref_size)?)?;
                        emit_obj(ctx, child_idx, depth + 1, false, out)?;
                    }
                    out.push_str("</array>");
                }
                _ if kind == 0xd0 => {
                    let (count, start) =
                        read_count(ctx.bytes, ctx.offset_table_start, body_pos, info)?;
                    let refs_total = count.checked_mul(2)?.checked_mul(ctx.object_ref_size)?;
                    let end = start.checked_add(refs_total)?;
                    if end > ctx.offset_table_start {
                        return None;
                    }
                    out.push_str("<dict>");
                    for i in 0..count {
                        let kpos = start + i * ctx.object_ref_size;
                        let vpos = start + (count + i) * ctx.object_ref_size;
                        let key_idx =
                            read_be_uint(ctx.bytes.get(kpos..kpos + ctx.object_ref_size)?)?;
                        let val_idx =
                            read_be_uint(ctx.bytes.get(vpos..vpos + ctx.object_ref_size)?)?;
                        emit_obj(ctx, key_idx, depth + 1, true, out)?;
                        emit_obj(ctx, val_idx, depth + 1, false, out)?;
                    }
                    out.push_str("</dict>");
                }
                _ => return None,
            }
            Some(())
        })();

        ctx.visiting.remove(&obj_idx);
        res
    }

    let mut ctx = BplistCtx {
        bytes,
        offset_table_start,
        offset_int_size,
        object_ref_size,
        num_objects,
        nodes_remaining: 16_384,
        visiting: HashSet::new(),
    };
    let mut out = String::from("<plist version=\"1.0\">");
    emit_obj(&mut ctx, top_object, 0, false, &mut out)?;
    out.push_str("</plist>");
    Some(out)
}

/// Collects `WorkingDirectory` paths from user systemd `.service` units and macOS `LaunchAgents`
/// `.plist` definitions strictly rooted inside [`StandardPaths`].
#[must_use]
pub fn collect_active_service_working_dirs(paths: &StandardPaths) -> Vec<PathBuf> {
    const MAX_SERVICE_FILE_BYTES: usize = 256 * 1024;
    let mut unit_dirs = Vec::new();
    if let Some(config_parent) = paths.config_dir.parent() {
        unit_dirs.push(config_parent.join("systemd/user"));
    }
    let home_systemd = paths.home.join(".config/systemd/user");
    if !unit_dirs.contains(&home_systemd) {
        unit_dirs.push(home_systemd);
    }
    unit_dirs.push(paths.home.join(".local/share/systemd/user"));
    let launch_agents_dir = paths.home.join("Library/LaunchAgents");

    let home_norm = normalize_lexical_path(&paths.home);
    let canon_home = std::fs::canonicalize(&paths.home).ok();
    let mut out = Vec::new();
    let mut seen_unit_files = HashSet::new();

    // Collect systemd `.service` files from top-level unit dirs and `*.wants`/`*.requires` subdirs,
    // safely following regular-file symlinks (common for `systemctl --user enable` and Nix/Home-Manager).
    let mut candidate_unit_dirs = Vec::new();
    for dir in unit_dirs {
        if !candidate_unit_dirs.contains(&dir) {
            candidate_unit_dirs.push(dir.clone());
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten().take(64) {
                let sub = entry.path();
                if let Some(name) = sub.file_name().and_then(|n| n.to_str())
                    && (name.ends_with(".wants") || name.ends_with(".requires"))
                    && std::fs::symlink_metadata(&sub)
                        .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.is_dir())
                    && !candidate_unit_dirs.contains(&sub)
                {
                    candidate_unit_dirs.push(sub);
                }
            }
        }
    }

    for dir in candidate_unit_dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten().take(256) {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("service") {
                continue;
            }
            let dedup_key = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if !seen_unit_files.insert(dedup_key) {
                continue;
            }
            if let Some(bytes) = read_bounded_file_bytes(&p, MAX_SERVICE_FILE_BYTES) {
                let content = String::from_utf8_lossy(&bytes);
                for wd in parse_systemd_service_working_dirs(&content) {
                    push_non_home_service_dir(&wd, &home_norm, canon_home.as_deref(), &mut out);
                }
            }
        }
    }

    let mut seen_plists = HashSet::new();
    if let Ok(entries) = std::fs::read_dir(&launch_agents_dir) {
        for entry in entries.flatten().take(256) {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let dedup_key = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if !seen_plists.insert(dedup_key) {
                continue;
            }
            if let Some(content) = read_plist_as_xml_text(&p, MAX_SERVICE_FILE_BYTES) {
                for wd in parse_launchd_working_dirs(&content) {
                    push_non_home_service_dir(&wd, &home_norm, canon_home.as_deref(), &mut out);
                }
            }
        }
    }

    out
}

fn push_non_home_service_dir(
    candidate: &Path,
    home_norm: &Path,
    canon_home: Option<&Path>,
    out: &mut Vec<PathBuf>,
) {
    let norm = normalize_lexical_path(candidate);
    if norm == Path::new("/") || norm == *home_norm || canon_home.is_some_and(|ch| norm == ch) {
        return;
    }
    if !out.contains(&norm) {
        out.push(norm);
    }
}

/// Returns `true` if `path` is a cloud placeholder or resides inside a recognized cloud-sync mount
/// (`OneDrive`, `Dropbox`, `Google Drive`, `iCloud Drive`).
#[must_use]
pub fn is_cloud_sync_mount_path(path: &Path) -> bool {
    if is_cloud_placeholder(path) || detect_cloud_provider_for_path(path).is_some() {
        return true;
    }
    with_path_segments(path, |segs| {
        let mut prev = "";
        for seg in segs {
            if seg.eq_ignore_ascii_case("onedrive")
                || seg.eq_ignore_ascii_case("dropbox")
                || seg.eq_ignore_ascii_case("google drive")
                || seg.eq_ignore_ascii_case("googledrive")
                || seg.eq_ignore_ascii_case("icloud drive")
                || seg.eq_ignore_ascii_case("iclouddrive")
                || starts_with_ignore_ascii_case(seg, "onedrive - ")
            {
                return true;
            }
            if prev.eq_ignore_ascii_case("library")
                && (seg.eq_ignore_ascii_case("mobile documents")
                    || seg.eq_ignore_ascii_case("cloudstorage"))
            {
                return true;
            }
            prev = seg;
        }
        false
    })
}

/// Pre-normalized and pre-canonicalized active service `WorkingDirectory` list for fast,
/// repeated per-artifact screening during a single scan.
pub(crate) struct PreparedServiceWorkingDirs {
    entries: Vec<(PathBuf, PathBuf, PathBuf)>,
}

impl PreparedServiceWorkingDirs {
    pub(crate) fn new(service_working_dirs: &[PathBuf]) -> Self {
        let entries = service_working_dirs
            .iter()
            .map(|raw| {
                let norm = normalize_lexical_path(raw);
                let canon = std::fs::canonicalize(raw).unwrap_or_else(|_| norm.clone());
                (raw.clone(), norm, canon)
            })
            .collect();
        Self { entries }
    }
}

pub(crate) fn active_service_working_dir_or_cloud_mount_reason_prepared(
    path: &Path,
    prepared: &PreparedServiceWorkingDirs,
) -> Option<String> {
    if is_cloud_sync_mount_path(path) {
        return Some(
            "Mole guard: cloud-sync mount or placeholder detected; protected from auto-selection"
                .to_string(),
        );
    }

    let norm_path = normalize_lexical_path(path);
    let canon_path = std::fs::canonicalize(path).ok();

    for (svc_dir, norm_svc, canon_svc) in &prepared.entries {
        let matches_lex = norm_path == *norm_svc
            || broomie_platform::path_starts_with(&norm_path, norm_svc)
            || broomie_platform::path_starts_with(norm_svc, &norm_path);
        let matches_canon = canon_path.as_ref().is_some_and(|cp| {
            *cp == *canon_svc
                || broomie_platform::path_starts_with(cp, canon_svc)
                || broomie_platform::path_starts_with(canon_svc, cp)
        });
        if matches_lex || matches_canon {
            return Some(format!(
                "Mole guard: active service WorkingDirectory ({}) detected; protected from auto-selection",
                svc_dir.display()
            ));
        }
    }

    None
}

/// Returns a human-readable protection reason if `path` is covered by an active service
/// `WorkingDirectory` or resides inside a cloud-sync mount/placeholder.
#[must_use]
pub fn active_service_working_dir_or_cloud_mount_reason(
    path: &Path,
    service_working_dirs: &[PathBuf],
) -> Option<String> {
    let prepared = PreparedServiceWorkingDirs::new(service_working_dirs);
    active_service_working_dir_or_cloud_mount_reason_prepared(path, &prepared)
}

/// Returns `true` if `path` is protected by an active service `WorkingDirectory` or resides on
/// an active cloud-sync mount (`OneDrive`, `Dropbox`, `Google Drive`, `iCloud Drive`).
#[must_use]
pub fn is_active_service_working_dir_or_cloud_mount(
    path: &Path,
    service_working_dirs: &[PathBuf],
) -> bool {
    active_service_working_dir_or_cloud_mount_reason(path, service_working_dirs).is_some()
}

const MAX_EXCLUDE_CACHE_ENTRIES: usize = 64;

struct PlainExclude {
    raw_path: PathBuf,
    cmp_norm: String,
    segs: Vec<String>,
    is_anchored: bool,
}

struct CompiledExcludes {
    all_globs: GlobSet,
    has_all_globs: bool,
    segment_globs: GlobSet,
    has_segment_globs: bool,
    plain: Vec<PlainExclude>,
    has_unanchored_plain: bool,
}

const MAX_RECURSIVE_GLOB_CACHE_ENTRIES: usize = 256;

static RECURSIVE_GLOB_CACHE: OnceLock<RwLock<HashMap<String, GlobMatcher>>> = OnceLock::new();

fn cached_recursive_glob_matcher(pattern: &str) -> Result<GlobMatcher, CleanerError> {
    let cache = RECURSIVE_GLOB_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Some(hit) = cache
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(pattern)
        .cloned()
    {
        return Ok(hit);
    }
    let compiled = Glob::new(pattern)?.compile_matcher();
    let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_RECURSIVE_GLOB_CACHE_ENTRIES {
        guard.clear();
    }
    guard.insert(pattern.to_string(), compiled.clone());
    Ok(compiled)
}

impl CompiledExcludes {
    fn compile(excludes: &[String]) -> Self {
        let case_insensitive = cfg!(any(target_os = "windows", target_os = "macos"));
        let mut all_builder = GlobSetBuilder::new();
        let mut has_all_globs = false;
        let mut seg_builder = GlobSetBuilder::new();
        let mut has_segment_globs = false;
        let mut plain = Vec::new();

        for raw in excludes {
            let pat = raw.trim();
            if pat.is_empty() {
                continue;
            }
            let pat_norm = strip_windows_verbatim_prefix(pat).replace('\\', "/");
            if has_glob_meta(&pat_norm) {
                if let Ok(glob) = GlobBuilder::new(&pat_norm)
                    .case_insensitive(case_insensitive)
                    .build()
                {
                    all_builder.add(glob.clone());
                    has_all_globs = true;
                    if !pat_norm.contains('/') {
                        seg_builder.add(glob);
                        has_segment_globs = true;
                    } else {
                        let is_anchored = pat_norm.starts_with('/')
                            || pat_norm.starts_with("**/")
                            || (pat_norm.len() >= 2
                                && pat_norm.as_bytes()[0].is_ascii_alphabetic()
                                && pat_norm.as_bytes()[1] == b':');
                        if !is_anchored
                            && let Ok(sub_glob) = GlobBuilder::new(&format!("**/{pat_norm}"))
                                .case_insensitive(case_insensitive)
                                .build()
                        {
                            all_builder.add(sub_glob);
                        }
                    }
                }
            } else {
                let is_anchored = pat_norm.starts_with('/')
                    || (pat_norm.len() >= 2
                        && pat_norm.as_bytes()[0].is_ascii_alphabetic()
                        && pat_norm.as_bytes()[1] == b':');
                let push_plain = |plain: &mut Vec<PlainExclude>, candidate: &str| {
                    let trimmed_norm = if candidate.len() > 1 {
                        candidate.trim_end_matches('/')
                    } else {
                        candidate
                    };
                    if trimmed_norm.is_empty() {
                        return;
                    }
                    let cmp_norm = if case_insensitive {
                        trimmed_norm.to_ascii_lowercase()
                    } else {
                        trimmed_norm.to_string()
                    };
                    if plain
                        .iter()
                        .any(|e| e.is_anchored == is_anchored && e.cmp_norm == cmp_norm)
                    {
                        return;
                    }
                    let segs: Vec<String> = cmp_norm
                        .split('/')
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect();
                    plain.push(PlainExclude {
                        raw_path: PathBuf::from(candidate),
                        cmp_norm,
                        segs,
                        is_anchored,
                    });
                };

                push_plain(&mut plain, &pat_norm);
                if is_anchored && !pat_norm.split('/').any(|s| s == "..") {
                    let canon = canonicalize_with_existing_prefix(Path::new(&pat_norm));
                    let canon_norm =
                        strip_windows_verbatim_prefix(&canon.to_string_lossy()).replace('\\', "/");
                    push_plain(&mut plain, &canon_norm);
                    #[cfg(target_os = "macos")]
                    for prefix in ["/private/var/", "/private/tmp/", "/private/etc/"] {
                        if let Some(rest) = canon_norm.strip_prefix("/private")
                            && canon_norm.starts_with(prefix)
                        {
                            push_plain(&mut plain, rest);
                        }
                    }
                }
            }
        }

        let all_globs = if has_all_globs {
            all_builder.build().unwrap_or_else(|_| GlobSet::empty())
        } else {
            GlobSet::empty()
        };
        let segment_globs = if has_segment_globs {
            seg_builder.build().unwrap_or_else(|_| GlobSet::empty())
        } else {
            GlobSet::empty()
        };

        let has_unanchored_plain = plain.iter().any(|e| !e.is_anchored && !e.segs.is_empty());
        Self {
            all_globs,
            has_all_globs,
            segment_globs,
            has_segment_globs,
            plain,
            has_unanchored_plain,
        }
    }
}

static EXCLUDE_CACHE: OnceLock<RwLock<HashMap<Vec<String>, Arc<CompiledExcludes>>>> =
    OnceLock::new();

thread_local! {
    static TLS_EXCLUDE_CACHE: std::cell::RefCell<Option<(Vec<String>, Arc<CompiledExcludes>)>> =
        const { std::cell::RefCell::new(None) };
}

fn compiled_excludes_for(excludes: &[String]) -> Arc<CompiledExcludes> {
    if let Some(hit) = TLS_EXCLUDE_CACHE.with(|cell| {
        let borrow = cell.borrow();
        if let Some((cached_key, compiled)) = borrow.as_ref()
            && cached_key.as_slice() == excludes
        {
            return Some(Arc::clone(compiled));
        }
        None
    }) {
        return hit;
    }

    let cache = EXCLUDE_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Some(hit) = cache
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(excludes)
        .cloned()
    {
        TLS_EXCLUDE_CACHE.with(|cell| {
            *cell.borrow_mut() = Some((excludes.to_vec(), Arc::clone(&hit)));
        });
        return hit;
    }

    let compiled = Arc::new(CompiledExcludes::compile(excludes));
    let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
    if let Some(hit) = guard.get(excludes).cloned() {
        drop(guard);
        TLS_EXCLUDE_CACHE.with(|cell| {
            *cell.borrow_mut() = Some((excludes.to_vec(), Arc::clone(&hit)));
        });
        return hit;
    }
    if guard.len() >= MAX_EXCLUDE_CACHE_ENTRIES {
        guard.clear();
    }
    guard.insert(excludes.to_vec(), Arc::clone(&compiled));
    drop(guard);
    TLS_EXCLUDE_CACHE.with(|cell| {
        *cell.borrow_mut() = Some((excludes.to_vec(), Arc::clone(&compiled)));
    });
    compiled
}

/// Returns `true` if `path` matches any user-configured exclude pattern or path prefix.
pub fn is_excluded(path: &Path, excludes: &[String]) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let compiled = compiled_excludes_for(excludes);
    if !compiled.has_all_globs && !compiled.has_segment_globs && compiled.plain.is_empty() {
        return false;
    }

    let case_insensitive = cfg!(any(target_os = "windows", target_os = "macos"));
    let path_lossy = path.to_string_lossy();
    let stripped = strip_windows_verbatim_prefix(&path_lossy);
    let path_norm: Cow<'_, str> = if stripped.contains('\\') {
        Cow::Owned(stripped.replace('\\', "/"))
    } else {
        stripped
    };

    if compiled.has_all_globs {
        if compiled.all_globs.is_match(path_norm.as_ref()) {
            return true;
        }
        if let Some(name) = path.file_name()
            && compiled.all_globs.is_match(name.to_string_lossy().as_ref())
        {
            return true;
        }
    }

    if compiled.has_segment_globs
        && path.components().any(|c| {
            matches!(
                c,
                Component::Normal(seg) if compiled.segment_globs.is_match(seg.to_string_lossy().as_ref())
            )
        })
    {
        return true;
    }

    if !compiled.plain.is_empty() {
        let path_cmp: Cow<'_, str> = if case_insensitive {
            Cow::Owned(path_norm.to_ascii_lowercase())
        } else {
            Cow::Borrowed(path_norm.as_ref())
        };
        let path_trimmed = if path_cmp.len() > 1 {
            path_cmp.trim_end_matches('/')
        } else {
            path_cmp.as_ref()
        };
        let path_segs: Vec<&str> = if compiled.has_unanchored_plain {
            path_trimmed.split('/').filter(|s| !s.is_empty()).collect()
        } else {
            Vec::new()
        };

        for ex in &compiled.plain {
            if path == ex.raw_path || path.starts_with(&ex.raw_path) {
                return true;
            }
            if !ex.cmp_norm.is_empty()
                && (path_trimmed == ex.cmp_norm
                    || (ex.cmp_norm == "/" && path_trimmed.starts_with('/'))
                    || path_trimmed
                        .strip_prefix(ex.cmp_norm.as_str())
                        .is_some_and(|rest| rest.starts_with('/')))
            {
                return true;
            }
            if !ex.is_anchored
                && !ex.segs.is_empty()
                && path_segs.len() >= ex.segs.len()
                && path_segs
                    .windows(ex.segs.len())
                    .any(|w| w.iter().zip(&ex.segs).all(|(a, b)| *a == b.as_str()))
            {
                return true;
            }
        }
    }

    false
}

/// Returns PIDs of running processes matching any name in `process_names`.
pub fn matching_process_pids(processes: &[ProcessInfo], process_names: &[String]) -> Vec<u32> {
    if process_names.is_empty() {
        return Vec::new();
    }

    let targets: Vec<String> = process_names
        .iter()
        .map(|n| normalize_proc_token(n))
        .filter(|n| !n.is_empty())
        .collect();

    let mut pids = Vec::new();
    for proc_info in processes {
        if proc_matches_any(proc_info, &targets) {
            pids.push(proc_info.pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn proc_matches_any(proc_info: &ProcessInfo, targets: &[String]) -> bool {
    let name_norm = normalize_proc_token(&proc_info.name);
    if targets.iter().any(|t| t == &name_norm) {
        return true;
    }

    if let Some(exe_name) = proc_info
        .exe
        .as_deref()
        .and_then(|p| p.file_name())
        .map(|n| normalize_proc_token(&n.to_string_lossy()))
        && targets.iter().any(|t| t == &exe_name)
    {
        return true;
    }

    if let Some(cmd0) = proc_info.cmd.first() {
        let cmd_base = Path::new(cmd0)
            .file_name()
            .map(|n| normalize_proc_token(&n.to_string_lossy()))
            .unwrap_or_else(|| normalize_proc_token(cmd0));
        if targets.iter().any(|t| t == &cmd_base) {
            return true;
        }
    }

    false
}

pub fn normalize_proc_token(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// Sends an incremental progress update if a channel sender was provided.
///
/// Uses non-blocking `try_send` against a bounded channel so scanners never deadlock on a slow
/// consumer or accumulate unbounded progress messages in RAM.
pub fn emit_progress(ctx: &ScanContext<'_>, module_id: &str, scanned_files: u64, found_bytes: u64) {
    if let Some(tx) = &ctx.progress_tx {
        match tx.try_send(CleanerProgress {
            module_id: module_id.to_string(),
            scanned_files,
            found_bytes,
        }) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                tracing::trace!(module_id, "dropped cleaner progress update: queue full");
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                tracing::trace!(module_id, "progress receiver dropped");
            }
        }
    }
}

/// Lists running processes without starving Tokio worker threads on multi-threaded runtimes,
/// using the lightweight snapshot (no listening-port/fd scans).
pub(crate) fn list_processes_blocking_safe(
    inspector: &dyn broomie_platform::ProcessInspector,
) -> Result<Vec<ProcessInfo>, CleanerError> {
    let is_multi_thread = tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == RuntimeFlavor::MultiThread);
    if is_multi_thread {
        Ok(tokio::task::block_in_place(|| {
            inspector.list_processes_light()
        })?)
    } else {
        Ok(inspector.list_processes_light()?)
    }
}

/// Runs a blocking scan closure on Tokio's blocking pool (`spawn_blocking`).
pub(crate) async fn run_blocking_scan<F, T>(f: F) -> Result<T, CleanerError>
where
    F: FnOnce() -> Result<T, CleanerError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| CleanerError::Io(std::io::Error::other(err.to_string())))?
}

/// Builds a deterministic, collision-resistant item ID from cleaner ID and target path.
pub fn make_item_id(cleaner_id: &str, suffix: &str) -> String {
    let mut needs_hash = false;
    let sanitized: String = suffix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                needs_hash = true;
                '_'
            }
        })
        .collect();
    if needs_hash {
        let hash = fnv1a_64(suffix.as_bytes());
        format!("{cleaner_id}:{sanitized}_{hash:016x}")
    } else {
        format!("{cleaner_id}:{sanitized}")
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn longest_matching_prefix_len(segments: &[String], prefixes: &[Vec<String>]) -> Option<usize> {
    let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
    prefixes
        .iter()
        .filter(|prefix| !prefix.is_empty() && segments.len() >= prefix.len())
        .filter(|prefix| {
            prefix.iter().zip(segments.iter()).all(|(p, s)| {
                if case_insensitive {
                    p.eq_ignore_ascii_case(s)
                } else {
                    p == s
                }
            })
        })
        .map(Vec::len)
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn antigravity_presence_probe_reports_held_and_free_locks() {
        let tmp = TempDir::new().expect("tempdir");
        let store = tmp.path().join(".gemini/antigravity-cli");
        let presence = store.join("presence");
        std::fs::create_dir_all(&presence).expect("mkdir presence");

        // No presence stubs at all -> nothing is open.
        assert!(!antigravity_cli_presence_held(&store));
        assert!(
            antigravity_cli_active_conversation_ids(&store)
                .expect("readable empty store")
                .is_empty()
        );

        let held_conv = "11111111-1111-1111-1111-111111111111";
        let free_conv = "22222222-2222-2222-2222-222222222222";
        let held_path = presence.join(format!("{held_conv}.lock"));
        let free_path = presence.join(format!("{free_conv}.lock"));
        std::fs::write(&held_path, b"").expect("write held stub");
        std::fs::write(&free_path, b"").expect("write free stub");

        // Unlocked stubs must not count as open (a stale stub alone is not an active session).
        assert!(!antigravity_cli_presence_held(&store));
        assert!(
            antigravity_cli_active_conversation_ids(&store)
                .expect("readable unlocked store")
                .is_empty()
        );

        // An exclusive flock, mirroring `agy`'s live per-conversation hold, must be detected.
        let holder = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&held_path)
            .expect("open held stub");
        holder.lock().expect("acquire exclusive lock");
        assert!(antigravity_cli_presence_held(&store));
        let active = antigravity_cli_active_conversation_ids(&store).expect("readable held store");
        assert_eq!(active.len(), 1);
        assert!(active.contains(held_conv));

        holder.unlock().expect("release exclusive lock");
        drop(holder);
        assert!(!antigravity_cli_presence_held(&store));
    }

    #[test]
    fn antigravity_presence_probe_fails_closed_on_non_not_found_dir_error() {
        let tmp = TempDir::new().expect("tempdir");
        let store = tmp.path().join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&store).expect("mkdir store");

        // Missing `presence/` directory -> NotFound -> empty active set (not an error).
        assert!(!antigravity_cli_presence_held(&store));
        assert_eq!(
            antigravity_cli_active_conversation_ids(&store),
            Some(HashSet::new())
        );

        // Making `presence` a regular file triggers NotADirectory (non-NotFound error) -> fail closed.
        std::fs::write(store.join("presence"), b"not a directory").expect("write file");
        assert!(antigravity_cli_presence_held(&store));
        assert_eq!(antigravity_cli_active_conversation_ids(&store), None);
    }

    #[test]
    fn antigravity_conversations_dir_matcher_is_strict() {
        let store = Path::new("/home/u/.gemini/antigravity-cli/conversations");
        assert!(is_antigravity_cli_conversations_dir(store));
        assert!(is_antigravity_cli_conversations_dir(Path::new(
            r"C:\Users\u\.gemini\antigravity-cli\conversations"
        )));
        assert!(!is_antigravity_cli_conversations_dir(Path::new(
            "/home/u/.gemini/antigravity-cli/conversations/x.db"
        )));
        assert!(!is_antigravity_cli_conversations_dir(Path::new(
            "/home/u/.gemini/antigravity-cli/brain/conv/scratch"
        )));
        assert!(!is_antigravity_cli_conversations_dir(Path::new(
            "/home/u/.gemini/antigravity/conversations"
        )));
    }

    #[test]
    fn expand_glob_supports_wildcards_and_recursive_globs() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        std::fs::create_dir_all(root.join("profiles/p1/cache2")).expect("mkdir");
        std::fs::create_dir_all(root.join("profiles/p2/cache2")).expect("mkdir");
        std::fs::create_dir_all(root.join("deep/a/b/cache")).expect("mkdir");

        let single = expand_glob_path(&root.join("profiles/*/cache2")).expect("single glob");
        assert_eq!(single.len(), 2);

        let rec = expand_glob_path(&root.join("deep/**/cache")).expect("recursive glob");
        assert_eq!(rec, vec![root.join("deep/a/b/cache")]);

        let missing = expand_glob_path(&root.join("nonexistent/*/cache")).expect("missing glob");
        assert!(missing.is_empty());
    }

    #[test]
    fn is_excluded_matches_prefix_substring_and_glob() {
        let excludes = vec![
            "/tmp/skip-me".to_string(),
            "*.bak".to_string(),
            "secret-proj".to_string(),
        ];
        assert!(is_excluded(Path::new("/tmp/skip-me"), &excludes));
        assert!(is_excluded(Path::new("/tmp/skip-me/sub"), &excludes));
        assert!(!is_excluded(Path::new("/tmp/skip-me-too/sub"), &excludes));
        assert!(!is_excluded(
            Path::new("/home/user/tmp/skip-me/sub"),
            &excludes
        ));
        assert!(!is_excluded(
            Path::new("/home/user/var/cache/foo"),
            &["/var/cache".to_string()]
        ));
        assert!(!is_excluded(
            Path::new(r"D:\home\var\cache\foo"),
            &[r"C:\var\cache".to_string()]
        ));
        assert!(is_excluded(Path::new("/var/data/file.bak"), &excludes));
        assert!(is_excluded(
            Path::new("/home/u/secret-proj/target"),
            &excludes
        ));
        assert!(!is_excluded(
            Path::new("/home/u/my-secret-proj-2/target"),
            &excludes
        ));
        assert!(!is_excluded(
            Path::new("/home/u/normal-proj/target"),
            &excludes
        ));
        assert!(is_excluded(
            Path::new("/home/u/secret-proj/target"),
            &["secret-*".to_string()]
        ));
        assert!(!is_excluded(Path::new("/home/u/anything"), &[]));
        // Repeated calls with same and updated exclude lists hit and refresh cache cleanly.
        assert!(is_excluded(Path::new("/var/data/file.bak"), &excludes));
        assert!(!is_excluded(
            Path::new("/var/data/file.bak"),
            &["*.tmp".to_string()]
        ));
    }

    #[test]
    fn expand_glob_strips_windows_verbatim_prefix_before_glob_new() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\foo\*").as_ref(),
            r"C:\foo\*"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\.\C:\foo\**").as_ref(),
            r"C:\foo\**"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\server\share\keep").as_ref(),
            r"\\server\share\keep"
        );
        assert!(is_excluded(
            Path::new(r"\\?\UNC\server\share\keep"),
            &[r"\\server\share\keep".to_string()]
        ));
        assert!(is_excluded(
            Path::new(r"\\?\UNC\server\share\dir\file.tmp"),
            &[r"\\server\share\**".to_string()]
        ));
        let tmp = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join("a/b")).expect("mkdir");
        let verbatim_style = PathBuf::from(format!(r"\\?\{}\*\b", tmp.path().display()));
        // On Unix this won't match a real dir, but on all OSes strip_windows_verbatim_prefix
        // prevents invalid-glob errors when invoked on Windows verbatim paths.
        assert!(expand_glob_path(&verbatim_style).is_ok());
    }

    #[test]
    fn make_item_id_avoids_collisions_while_preserving_plain_ids() {
        assert_eq!(
            make_item_id("dev.docker", "docker_system_prune"),
            "dev.docker:docker_system_prune"
        );
        let id_space = make_item_id("dev.projects", "/home/u/my app/target");
        let id_under = make_item_id("dev.projects", "/home/u/my_app/target");
        let id_uni1 = make_item_id("dev.projects", "/home/u/dự_án/target");
        let id_uni2 = make_item_id("dev.projects", "/home/u/dữ_án/target");
        assert_ne!(id_space, id_under);
        assert_ne!(id_uni1, id_uni2);
    }

    #[test]
    fn expand_glob_respects_cancellation() {
        let tmp = TempDir::new().expect("tempdir");
        let cancel = CancellationToken::new();
        cancel.cancel();
        let res = expand_glob_path_with_cancel(&tmp.path().join("**/*"), &cancel);
        assert!(matches!(res, Err(CleanerError::Cancelled)));
    }

    #[test]
    fn root_scoped_ephemeral_git_and_env_exemptions_match_only_valid_cache_roots() {
        let tmp = TempDir::new().expect("tempdir");
        let cancel = CancellationToken::new();
        let xdg_cache = tmp.path().join("xdg_cache");
        let home = tmp.path().join("home");
        let ctx = ProtectedScanContext::new_with_roots(Some(&home), vec![xdg_cache.clone()]);

        // 1. Nx cache with nested dist/.../.env is safe when measured at `.nx/cache`,
        //    but unsafe when measured from parent project root!
        let monorepo = tmp.path().join("Projects/vtalent-nestjs-monorepo");
        let nx_cache = monorepo.join(".nx/cache");
        let nx_env = nx_cache.join("123456789/dist/apps/vtalent-api/.env");
        std::fs::create_dir_all(nx_env.parent().expect("parent")).expect("mkdir nx");
        std::fs::write(&nx_env, b"PORT=3000\n").expect("write nx env");
        assert!(
            measure_dir_if_safe_for_clean(&nx_cache, &ctx, &cancel)
                .expect("measure nx")
                .is_some(),
            ".nx/cache with nested compiled .env must be safely cleanable"
        );
        assert!(
            measure_dir_if_safe_for_clean(&monorepo, &ctx, &cancel)
                .expect("measure monorepo")
                .is_none(),
            "whole monorepo root must NOT inherit .nx/cache .env exemption"
        );

        // 2. `.moon/cache`, `.next/standalone`, `<proj>/.next` (containing `.next/standalone/.env`),
        //    `.turbo/cache`, and `<xdg_cache>/nx` exempt build `.env*`, while `.next/.env` directly fails.
        for cache_root in [
            tmp.path().join("moon-app/.moon/cache"),
            tmp.path().join("next-app/.next/standalone"),
            tmp.path().join("next-whole-root/.next"),
            tmp.path().join("turbo-app/.turbo/cache"),
            xdg_cache.join("nx"),
        ] {
            let env_file = if cache_root.file_name().is_some_and(|n| n == ".next") {
                cache_root.join("standalone/apps/web/.env.production")
            } else {
                cache_root.join("entry/app/.env.production")
            };
            std::fs::create_dir_all(env_file.parent().expect("parent")).expect("mkdir cache");
            std::fs::write(&env_file, b"K=V\n").expect("write env");
            assert!(
                measure_dir_if_safe_for_clean(&cache_root, &ctx, &cancel)
                    .expect("measure")
                    .is_some(),
                "cache root {} must exempt nested build .env",
                cache_root.display()
            );
        }
        let next_shallow_env = tmp.path().join("next-shallow/.next/.env");
        std::fs::create_dir_all(next_shallow_env.parent().expect("parent")).expect("mkdir .next");
        std::fs::write(&next_shallow_env, b"SECRET=keep\n").expect("write shallow .env");
        assert!(
            measure_dir_if_safe_for_clean(&tmp.path().join("next-shallow/.next"), &ctx, &cancel)
                .expect("measure shallow .next")
                .is_none(),
            "<proj>/.next/.env directly outside standalone must remain rejected"
        );

        // 3. SwiftPM `.build/index-build/checkouts/Alamofire/.git` and triple checkouts pass,
        //    while `.build/.git`, `.build/checkouts/.git`, `.build/index-build/checkouts/.git`,
        //    and `.build/checkouts/Alamofire/.env` stay rejected.
        let spm_build = tmp.path().join("bino-api-client/.build");
        let spm_git = spm_build.join("index-build/checkouts/Alamofire/.git/HEAD");
        std::fs::create_dir_all(spm_git.parent().expect("parent")).expect("mkdir spm git");
        std::fs::write(&spm_git, b"ref: refs/heads/main\n").expect("write HEAD");
        assert!(
            measure_dir_if_safe_for_clean(&spm_build, &ctx, &cancel)
                .expect("measure spm build")
                .is_some(),
            ".build/index-build/checkouts/Alamofire/.git must be allowed"
        );

        let spm_env_bad = tmp
            .path()
            .join("spm-bad-env/.build/checkouts/Alamofire/.env");
        std::fs::create_dir_all(spm_env_bad.parent().expect("parent")).expect("mkdir spm bad env");
        std::fs::write(&spm_env_bad, b"SECRET=1\n").expect("write spm bad env");
        assert!(
            measure_dir_if_safe_for_clean(&tmp.path().join("spm-bad-env/.build"), &ctx, &cancel)
                .expect("measure spm bad env")
                .is_none(),
            ".build/checkouts/.../.env must remain rejected"
        );

        // 4. `.ssh` inside `.nx/cache` must ALWAYS fail closed.
        let nx_ssh = tmp.path().join("nx-ssh/.nx/cache/abc/.ssh/id_rsa");
        std::fs::create_dir_all(nx_ssh.parent().expect("parent")).expect("mkdir nx ssh");
        std::fs::write(&nx_ssh, b"KEY\n").expect("write ssh");
        assert!(
            measure_dir_if_safe_for_clean(&tmp.path().join("nx-ssh/.nx/cache"), &ctx, &cancel)
                .expect("measure nx ssh")
                .is_none(),
            ".ssh inside .nx/cache must always be rejected"
        );

        // 5. Direct negative checks for helper boundaries.
        assert!(is_ephemeral_cache_git_path(Path::new(
            "/u/proj/.build/index-build/checkouts/Alamofire/.git"
        )));
        assert!(is_ephemeral_cache_git_path(Path::new(
            "/u/proj/.build/arm64-apple-macosx/checkouts/Foo/.git"
        )));
        assert!(!is_ephemeral_cache_git_path(Path::new(
            "/u/proj/.build/.git"
        )));
        assert!(!is_ephemeral_cache_git_path(Path::new(
            "/u/proj/.build/index-build/checkouts/.git"
        )));
        assert!(!is_ephemeral_cache_git_path(Path::new(
            "/u/proj/.build/user-repo/.git"
        )));
        assert!(!is_ephemeral_build_cache_env_path_with_roots(
            Path::new("/u/proj/.nx/.env"),
            &[]
        ));
        assert!(!is_ephemeral_build_cache_env_path_with_roots(
            Path::new("/u/proj/.next/.env"),
            &[]
        ));
        assert!(!is_ephemeral_build_cache_env_path_with_roots(
            Path::new("/u/proj/node_modules/pkg/.env"),
            &[]
        ));
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn cln19_bplist00_decoding_unc_verbatim_and_unreadable_dir_fail_closed() {
        // 1. Verbatim UNC prefix preserved safely (`\\?\UNC\host\share\keep` -> `\\host\share\keep`)
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\nas\backups\keep.tar").as_ref(),
            r"\\nas\backups\keep.tar"
        );
        assert!(is_excluded(
            Path::new("//nas/backups/keep.tar"),
            &[r"\\nas\backups\*".to_string()]
        ));

        // 2. Binary plist (`bplist00`) decoding extracts WorkingDirectory for LaunchAgent protection
        let mut bplist = Vec::new();
        bplist.extend_from_slice(b"bplist00"); // off 0..8
        bplist.extend_from_slice(&[0xd1, 0x01, 0x02]); // obj 0 (off 8): dict(1) k=1, v=2
        bplist.extend_from_slice(&[0x5f, 0x10, 0x10]); // obj 1 (off 11): ascii len 16
        bplist.extend_from_slice(b"WorkingDirectory");
        bplist.push(0x58); // obj 2 (off 30): ascii len 8
        bplist.extend_from_slice(b"/srv/app");
        bplist.extend_from_slice(&[8, 11, 30]); // offset table (off 39)
        bplist.extend_from_slice(&[0u8; 6]);
        bplist.push(1); // offset_int_size
        bplist.push(1); // object_ref_size
        bplist.extend_from_slice(&3u64.to_be_bytes());
        bplist.extend_from_slice(&0u64.to_be_bytes());
        bplist.extend_from_slice(&39u64.to_be_bytes());

        let xml = decode_bplist00_to_xml(&bplist).expect("decode bplist00");
        let dirs = parse_launchd_working_dirs(&xml);
        assert_eq!(dirs, vec![PathBuf::from("/srv/app")]);

        // 3. `measure_dir_if_safe_for_clean` fails closed (Ok(None)) when a subdir cannot be read (`chmod 000`)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if !nix::unistd::geteuid().is_root() {
                let tmp = TempDir::new().expect("tempdir");
                let target_root = tmp.path().join("cache-root");
                let unreadable = target_root.join("locked-subdir");
                std::fs::create_dir_all(&unreadable).expect("mkdir");
                std::fs::write(unreadable.join("secret.env"), b"KEY=1").expect("write");
                std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000))
                    .expect("chmod 000");

                let ctx = ProtectedScanContext::new_with_roots(Some(tmp.path()), Vec::new());
                let cancel = CancellationToken::new();
                let res = measure_dir_if_safe_for_clean(&target_root, &ctx, &cancel)
                    .expect("measure_dir_if_safe_for_clean result");
                std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o755))
                    .expect("restore perms");
                assert!(
                    res.is_none(),
                    "unreadable directory must fail closed instead of returning partial/0 size"
                );
            }
        }
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn protected_scan_context_ignores_dot_cache_in_ancestors_above_home() {
        let tmp = TempDir::new().expect("tempdir");
        let fake_home = tmp.path().join(".cache/sandbox-tmp/user-home");
        let unowned_git = fake_home.join(".cache/unowned-repo");
        let helm_git = fake_home.join(".cache/helm/plugins/diff");
        std::fs::create_dir_all(unowned_git.join(".git")).expect("mkdir unowned .git");
        std::fs::write(unowned_git.join(".git/HEAD"), b"ref: refs/heads/main\n")
            .expect("write unowned HEAD");
        std::fs::create_dir_all(helm_git.join(".git")).expect("mkdir helm .git");
        std::fs::write(helm_git.join(".git/HEAD"), b"ref: refs/heads/main\n")
            .expect("write helm HEAD");

        let paths = StandardPaths::for_home(fake_home);
        let ctx = ProtectedScanContext::for_paths(&paths);
        let cancel = CancellationToken::new();

        assert!(
            measure_dir_if_safe_for_clean(&unowned_git, &ctx, &cancel)
                .expect("measure unowned_git")
                .is_none(),
            "ancestor `.cache` above home_dir must never exempt top-level `<home>/.cache/<repo>/.git`"
        );
        assert!(
            measure_dir_if_safe_for_clean(&paths.home.join(".cache/helm"), &ctx, &cancel)
                .expect("measure helm")
                .is_some(),
            "nested `<home>/.cache/helm/plugins/.../.git` must remain cleanable"
        );
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn allocated_measurement_dedups_hardlinks_excludes_symlinks_and_counts_sparse_blocks() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).expect("mkdir cache");

        let real_file = cache.join("payload.bin");
        std::fs::write(&real_file, vec![0x5Au8; 8192]).expect("write payload");
        let expected_alloc = allocated_regular_file_bytes(
            &real_file,
            &std::fs::symlink_metadata(&real_file).expect("meta"),
        );

        #[cfg(unix)]
        {
            std::fs::hard_link(&real_file, cache.join("payload_hardlink.bin")).expect("hardlink");
            std::os::unix::fs::symlink(&real_file, cache.join("payload_symlink.bin"))
                .expect("symlink");
            nix::unistd::mkfifo(
                &cache.join("pipe.fifo"),
                nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
            )
            .expect("mkfifo");
        }

        // Sparse-zeroed file: 1 MiB apparent size, 0 allocated blocks.
        let sparse_path = cache.join("sparse.img");
        let sparse_file = std::fs::File::create(&sparse_path).expect("create sparse");
        sparse_file.set_len(1024 * 1024).expect("set_len sparse");
        drop(sparse_file);
        let sparse_alloc = allocated_regular_file_bytes(
            &sparse_path,
            &std::fs::symlink_metadata(&sparse_path).expect("sparse meta"),
        );

        let ctx = ProtectedScanContext::new_with_roots(Some(root), Vec::new());
        let cancel = CancellationToken::new();

        // Notice: `measure_path` skips Unix FIFOs while `measure_dir_if_safe_for_clean` rejects any
        // directory containing special files, so verify `measure_path` with FIFO present first, then
        // remove the FIFO and verify `measure_dir_if_safe_for_clean` excludes the symlink & hardlink.
        let (m_bytes, m_files) = measure_path(&cache, &cancel).expect("measure_path");
        assert_eq!(
            m_files, 2,
            "only regular file (deduped hardlink) + sparse file counted"
        );
        assert_eq!(m_bytes, expected_alloc.saturating_add(sparse_alloc));

        #[cfg(unix)]
        {
            std::fs::remove_file(cache.join("pipe.fifo")).expect("remove fifo");
            assert_eq!(
                measure_path(&cache.join("payload_symlink.bin"), &cancel).expect("symlink direct"),
                (0, 0)
            );
            assert_eq!(
                measure_dir_if_safe_for_clean(&cache.join("payload_symlink.bin"), &ctx, &cancel)
                    .expect("symlink safe"),
                None
            );
        }

        let (safe_bytes, safe_files) = measure_dir_if_safe_for_clean(&cache, &ctx, &cancel)
            .expect("safe dir")
            .expect("some");
        assert_eq!(safe_files, 2);
        assert_eq!(safe_bytes, expected_alloc.saturating_add(sparse_alloc));
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn nested_rayon_and_saturated_global_pool_jwalk_stress_never_times_out() {
        use rayon::prelude::*;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};

        struct BusyTimeoutDetector(Arc<AtomicBool>);

        impl tracing::Subscriber for BusyTimeoutDetector {
            fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }
            fn event(&self, event: &tracing::Event<'_>) {
                struct MsgVisitor(bool);
                impl tracing::field::Visit for MsgVisitor {
                    fn record_debug(
                        &mut self,
                        field: &tracing::field::Field,
                        value: &dyn std::fmt::Debug,
                    ) {
                        if field.name() == "message"
                            && format!("{value:?}")
                                .to_ascii_lowercase()
                                .contains("busy timeout")
                        {
                            self.0 = true;
                        }
                    }
                }
                let mut v = MsgVisitor(false);
                event.record(&mut v);
                if v.0 || *event.metadata().level() <= tracing::Level::WARN {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();

        let mut target_dirs = Vec::new();
        let mut expected_bytes = 0u64;
        for dir_idx in 0..16 {
            let dir = root.join(format!("cache_{dir_idx:02}"));
            let sub = dir.join("nested/level1/level2");
            std::fs::create_dir_all(&sub).expect("mkdir nested cache");
            let blob = sub.join("blob.bin");
            let index = dir.join("index.dat");
            std::fs::write(&blob, vec![0x5Au8; 4096]).expect("write blob");
            std::fs::write(&index, vec![0xA5u8; 4096]).expect("write index");
            if dir_idx == 0 {
                expected_bytes = allocated_regular_file_bytes(
                    &blob,
                    &std::fs::symlink_metadata(&blob).expect("blob meta"),
                )
                .saturating_add(allocated_regular_file_bytes(
                    &index,
                    &std::fs::symlink_metadata(&index).expect("index meta"),
                ));
            }
            target_dirs.push(dir);
        }

        let ctx = Arc::new(ProtectedScanContext::new_with_roots(Some(root), Vec::new()));
        let cancel = CancellationToken::new();
        let saw_timeout_or_warn = Arc::new(AtomicBool::new(false));
        let subscriber = BusyTimeoutDetector(Arc::clone(&saw_timeout_or_warn));

        tracing::subscriber::with_default(subscriber, || {
            // 1. Nested inside Rayon (`par_iter`) calling all `fs_util` jwalk entrypoints concurrently.
            let nested_results: Vec<(u64, u64)> = target_dirs
                .par_iter()
                .map(|dir| {
                    let (b1, f1) = measure_path(dir, &cancel).expect("measure_path inside rayon");
                    let (b2, f2) = measure_path_dedup_inodes(dir, &cancel)
                        .expect("measure_path_dedup_inodes inside rayon");
                    let (b3, f3) = measure_dir_if_safe_for_clean(dir, &ctx, &cancel)
                        .expect("measure_dir_if_safe_for_clean inside rayon")
                        .expect("safe dir under load");
                    let glob_matches =
                        expand_glob_path_with_cancel(&dir.join("**/blob.bin"), &cancel)
                            .expect("recursive glob inside rayon");
                    assert_eq!((b1, f1), (expected_bytes, 2));
                    assert_eq!((b2, f2), (expected_bytes, 2));
                    assert_eq!((b3, f3), (expected_bytes, 2));
                    assert_eq!(glob_matches.len(), 1);
                    (b1, f1)
                })
                .collect();
            assert_eq!(nested_results.len(), 16);

            // 2. Deliberately saturate 100% of the global Rayon thread pool while 16 external threads
            //    concurrently invoke `fs_util` jwalk traversals (`16 * 4 = 64` walks). Because
            //    `fs_util` uses an isolated bounded pool with `busy_timeout: None` + serial
            //    fallback, ZERO busy timeouts or deadlocks occur even while global Rayon is blocked.
            let global_threads = rayon::current_num_threads().max(1);
            let pool_ready = Arc::new(Barrier::new(global_threads + 1));
            let pool_release = Arc::new(Barrier::new(global_threads + 1));
            let mut saturators = Vec::with_capacity(global_threads);
            for _ in 0..global_threads {
                let ready = Arc::clone(&pool_ready);
                let release = Arc::clone(&pool_release);
                let (tx, rx) = std::sync::mpsc::channel();
                rayon::spawn(move || {
                    ready.wait();
                    release.wait();
                    tx.send(()).expect("send saturator done");
                });
                saturators.push(rx);
            }
            pool_ready.wait();

            let worker_handles: Vec<_> = target_dirs
                .iter()
                .cloned()
                .map(|dir| {
                    let ctx_c = Arc::clone(&ctx);
                    let cancel_c = cancel.clone();
                    std::thread::spawn(move || {
                        for _ in 0..4 {
                            let m1 =
                                measure_path(&dir, &cancel_c).expect("measure_path under load");
                            let m2 = measure_path_dedup_inodes(&dir, &cancel_c)
                                .expect("measure_path_dedup_inodes under load");
                            let m3 = measure_dir_if_safe_for_clean(&dir, &ctx_c, &cancel_c)
                                .expect("measure_dir_if_safe_for_clean under load")
                                .expect("safe dir under load");
                            let g =
                                expand_glob_path_with_cancel(&dir.join("**/blob.bin"), &cancel_c)
                                    .expect("recursive glob under load");
                            assert_eq!(m1, (expected_bytes, 2));
                            assert_eq!(m2, (expected_bytes, 2));
                            assert_eq!(m3, (expected_bytes, 2));
                            assert_eq!(g.len(), 1);
                        }
                    })
                })
                .collect();

            for h in worker_handles {
                h.join().expect("worker thread join");
            }
            pool_release.wait();
            for rx in saturators {
                rx.recv().expect("global rayon saturator released");
            }
        });

        assert!(
            !saw_timeout_or_warn.load(Ordering::SeqCst),
            "jwalk must never emit busy timeout or warn/error events under global rayon saturation"
        );
    }

    #[cfg(unix)]
    #[test]
    fn measure_dir_if_safe_for_clean_inner_flags_foreign_uid_and_unwritable_parent() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        let writable_dir = home.join("Library/Caches/NormalApp");
        let locked_parent = home.join("Library/Caches/LockedParent");
        let child_cache = locked_parent.join("TeamViewer Host");
        std::fs::create_dir_all(&writable_dir).expect("mkdir writable");
        std::fs::create_dir_all(&child_cache).expect("mkdir child_cache");
        std::fs::write(writable_dir.join("ok.bin"), vec![1u8; 512]).expect("write ok.bin");
        std::fs::write(child_cache.join("tv.bin"), vec![2u8; 1024]).expect("write tv.bin");

        let paths = broomie_platform::StandardPaths::for_home(home);
        let ctx = ProtectedScanContext::for_paths(&paths);
        let cancel = CancellationToken::new();
        let uid = nix::unistd::geteuid().as_raw();
        if uid == 0 {
            return;
        }

        let writable_same =
            measure_dir_if_safe_for_clean_inner(&writable_dir, &ctx, &cancel, Some(uid), |_, _| {})
                .expect("measure writable same uid")
                .expect("safe dir");
        assert!(!writable_same.requires_elevation);
        assert_eq!(writable_same.files, 1);

        let foreign_uid = uid.wrapping_add(1);
        let foreign_owned = measure_dir_if_safe_for_clean_inner(
            &writable_dir,
            &ctx,
            &cancel,
            Some(foreign_uid),
            |_, _| {},
        )
        .expect("measure foreign uid")
        .expect("safe dir");
        assert!(
            foreign_owned.requires_elevation,
            "foreign UID target must set requires_elevation=true"
        );

        std::fs::set_permissions(&locked_parent, std::fs::Permissions::from_mode(0o555))
            .expect("chmod 0o555");
        let unwritable_parent =
            measure_dir_if_safe_for_clean_inner(&child_cache, &ctx, &cancel, Some(uid), |_, _| {})
                .expect("measure unwritable parent");
        std::fs::set_permissions(&locked_parent, std::fs::Permissions::from_mode(0o755))
            .expect("restore chmod 0o755");

        let unwritable_parent = unwritable_parent.expect("safe dir under unwritable parent");
        assert!(
            unwritable_parent.requires_elevation,
            "entry inside 0o555 parent must set requires_elevation=true"
        );
    }

    #[test]
    fn shared_jwalk_pool_runs_concurrent_walks_and_lexical_protection_without_single_slot_drop() {
        use std::sync::{Arc, Barrier};

        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        let mut dirs = Vec::new();
        for idx in 0..6usize {
            let d = home.join(format!(".cache/concurrent-{idx}/nested"));
            std::fs::create_dir_all(&d).expect("mkdir concurrent");
            std::fs::write(d.join("payload.bin"), vec![3u8; 4096]).expect("write payload");
            dirs.push(home.join(format!(".cache/concurrent-{idx}")));
        }
        let paths = Arc::new(broomie_platform::StandardPaths::for_home(home.clone()));
        let ctx = Arc::new(ProtectedScanContext::for_paths(&paths));
        let cancel = CancellationToken::new();

        // Lexical guard blocks .git/.env/.ssh without needing per-file canonicalize().
        assert!(ctx.is_protected_lexical_with_exemptions(
            &home.join(".cache/concurrent-0/.git"),
            false,
            false
        ));
        assert!(ctx.is_protected_lexical_with_exemptions(
            &home.join(".cache/concurrent-0/.env"),
            false,
            false
        ));
        assert!(!ctx.is_protected_lexical_with_exemptions(
            &home.join(".cache/concurrent-0/nested/payload.bin"),
            false,
            false
        ));

        let barrier = Arc::new(Barrier::new(dirs.len()));
        let handles: Vec<_> = dirs
            .into_iter()
            .map(|dir| {
                let b = Arc::clone(&barrier);
                let c = Arc::clone(&ctx);
                let tok = cancel.clone();
                std::thread::spawn(move || {
                    b.wait();
                    measure_dir_if_safe_for_clean(&dir, &c, &tok)
                        .expect("measure safe")
                        .expect("dir measure")
                })
            })
            .collect();
        for h in handles {
            let (bytes, files) = h.join().expect("join thread");
            assert_eq!(files, 1);
            assert!(bytes > 0);
        }
    }

    #[test]
    fn protected_cleaner_target_handles_windows_paths_and_scoped_exceptions() {
        // Windows-style paths (backslashes, mixed case, verbatim prefix) must still be protected.
        assert!(is_protected_cleaner_target(Path::new(
            r"C:\Users\Alice\.claude\projects\repo\memory.md"
        )));
        assert!(is_protected_cleaner_target(Path::new(
            r"C:\Users\Alice\.GEMINI\config\mcp_config.json"
        )));
        assert!(is_protected_cleaner_target(Path::new(
            r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Service Worker\ScriptCache\abc"
        )));
        assert!(is_protected_cleaner_target(Path::new(
            r"C:\ProgramData\CrowdStrike\Sensor\log.bin"
        )));
        assert!(!is_protected_cleaner_target(Path::new(
            r"C:\Users\Alice\AppData\Local\Temp\safe_cache.tmp"
        )));

        // Scoped exceptions must exempt only their exact matching subpaths.
        let stale_transcript = Path::new("/home/u/.claude/projects/repo-hash/session.jsonl");
        assert!(is_protected_cleaner_target(stale_transcript));
        assert!(!is_protected_cleaner_target_with_exception(
            stale_transcript,
            ProtectedTargetException::ClaudeStaleTranscript
        ));
        assert!(is_protected_cleaner_target_with_exception(
            Path::new("/home/u/.claude/projects/repo-hash/memory.md"),
            ProtectedTargetException::ClaudeStaleTranscript
        ));

        let agy_scratch = Path::new("/home/u/.gemini/antigravity-cli/brain/conv-1/scratch");
        assert!(is_protected_cleaner_target(agy_scratch));
        assert!(!is_protected_cleaner_target_with_exception(
            agy_scratch,
            ProtectedTargetException::AntigravityCliScratch
        ));
        assert!(is_protected_cleaner_target_with_exception(
            Path::new("/home/u/.gemini/antigravity-cli/brain/conv-1/notes.md"),
            ProtectedTargetException::AntigravityCliScratch
        ));

        let devin_old = Path::new("/home/u/.local/share/devin/cli/_versions/0.9.1");
        assert!(is_protected_cleaner_target(devin_old));
        assert!(!is_protected_cleaner_target_with_exception(
            devin_old,
            ProtectedTargetException::DevinCliOldVersion
        ));
        assert!(is_protected_cleaner_target_with_exception(
            Path::new("/home/u/.local/share/devin/cli/_versions/current"),
            ProtectedTargetException::DevinCliOldVersion
        ));
    }

    #[test]
    fn strip_strict_child_mount_prefix_handles_verbatim_and_case_insensitive_paths() {
        let stripped = strip_windows_verbatim_prefix(r"\\?\C:\Users\Alice\Cache");
        assert_eq!(stripped.as_ref(), r"C:\Users\Alice\Cache");

        let rel = strip_strict_child_mount_prefix(
            Path::new("/var/cache/mount_point"),
            Path::new("/var/cache"),
            false,
        );
        assert_eq!(rel, Some(PathBuf::from("mount_point")));
        assert_eq!(
            strip_strict_child_mount_prefix(
                Path::new("/var/cache"),
                Path::new("/var/cache"),
                false
            ),
            None
        );

        let ci_rel = strip_strict_child_mount_prefix(
            Path::new("c:/Users/Alice/DataDrive"),
            Path::new("C:/users/alice"),
            true,
        );
        assert_eq!(ci_rel, Some(PathBuf::from("DataDrive")));
    }

    #[test]
    fn child_mounts_under_queries_canonical_anchor_for_cross_volume_windows_junction() {
        assert_eq!(
            windows_mount_query_anchor(Path::new(r"C:\Users\Alice\cache")),
            PathBuf::from(r"c:\")
        );
        assert_eq!(
            windows_mount_query_anchor(Path::new(r"\\?\D:\Alice\cache")),
            PathBuf::from(r"d:\")
        );
        assert_eq!(
            windows_mount_query_anchor(Path::new(r"\\?\UNC\FileSrv\Share\cache")),
            PathBuf::from(r"\\filesrv\share\")
        );

        let ctx = ProtectedScanContext::new_with_roots(None, Vec::new());
        let lex_path = Path::new("C:/Users/Alice/cache");
        let mut queried_anchors = Vec::new();
        let found = ctx.child_mounts_under_with(
            lex_path,
            true,
            windows_mount_query_anchor,
            |_| Some(PathBuf::from("//?/D:/Alice/cache")),
            |anchor| {
                queried_anchors.push(anchor.to_path_buf());
                if anchor == Path::new(r"d:\") {
                    [
                        PathBuf::from("D:/Alice/cache/subvol"),
                        PathBuf::from("D:/Unrelated/vol"),
                    ]
                    .into_iter()
                    .collect()
                } else {
                    HashSet::new()
                }
            },
        );

        assert_eq!(
            queried_anchors,
            vec![PathBuf::from(r"c:\"), PathBuf::from(r"d:\")]
        );
        assert!(
            found.contains(Path::new("C:/Users/Alice/cache/subvol")),
            "expected lexical junction child mount in {found:?}"
        );
        assert!(
            found.contains(Path::new("D:/Alice/cache/subvol")),
            "expected canonical child mount in {found:?}"
        );
        assert!(
            !found.contains(Path::new("D:/Unrelated/vol")),
            "unrelated volume mount must not be returned"
        );
    }
}
