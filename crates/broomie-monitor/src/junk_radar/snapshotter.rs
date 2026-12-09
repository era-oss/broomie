use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use broomie_platform::{
    OsKind, PlatformProfile, StandardPaths, is_cloud_placeholder_metadata,
    is_cloud_placeholder_metadata_at,
};
use broomie_storage::DirSnapshot;

const DEFAULT_MAX_SAFE_DEPTH: usize = 256;
const DEFAULT_MAX_TRACKED_HARDLINKS: usize = 100_000;
const DEFAULT_MAX_TRACKED_DIRS: usize = 50_000;
const DEFAULT_PER_DIR_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_CONCURRENT_DIR_SCANS: usize = 4;

/// Controls bounded-memory streaming behavior for [`capture_hot_dir_snapshots_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotOptions {
    /// Optional explicit per-directory entry cap; when `Some(limit)` is reached, that
    /// directory is omitted cleanly. `None` (the default) streams arbitrarily large trees.
    pub entry_limit: Option<usize>,
    /// Cycle-prevention depth ceiling (default `256`).
    pub max_depth: usize,
    /// Hard memory bound on deduplicated hardlink inode pairs retained per candidate root.
    pub max_tracked_hardlinks: usize,
    /// Optional wall-clock safety budget per candidate root so hung network/FUSE mounts
    /// cannot stall snapshot capture indefinitely.
    pub per_dir_timeout: Option<Duration>,
    /// Whether host-wide system roots (e.g. `/var/log`, `/var/lib/docker`) and process
    /// model env overrides (`$OLLAMA_MODELS`, `$HF_HOME`) are included. `None` auto-detects
    /// via `paths.is_real_home()`.
    pub include_system_roots: Option<bool>,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            entry_limit: None,
            max_depth: DEFAULT_MAX_SAFE_DEPTH,
            max_tracked_hardlinks: DEFAULT_MAX_TRACKED_HARDLINKS,
            per_dir_timeout: Some(DEFAULT_PER_DIR_TIMEOUT),
            include_system_roots: None,
        }
    }
}

/// Returns candidate watch `(directory, category)` pairs for [`capture_hot_dir_snapshots`],
/// including caches, temp dirs, dev toolchains, AI agents/models (Ollama, HuggingFace),
/// containers/WSL roots, `/var/log`, and trash directories.
#[must_use]
pub fn collect_watch_candidates(
    paths: &StandardPaths,
    profile: &PlatformProfile,
    include_system_roots: bool,
) -> Vec<(PathBuf, &'static str)> {
    let mut candidates: Vec<(PathBuf, &'static str)> = Vec::new();

    if let Some(user_cache) = paths.cache_dir.parent()
        && user_cache != paths.home
    {
        candidates.push((user_cache.to_path_buf(), "Cache"));
        candidates.push((user_cache.join("huggingface"), "AiModel"));
    }
    candidates.push((paths.cache_dir.clone(), "Cache"));
    candidates.push((paths.temp_dir.clone(), "Temp"));

    // Dev toolchains
    candidates.push((paths.home.join(".cargo").join("registry"), "DevCache"));
    candidates.push((paths.home.join(".npm"), "DevCache"));
    candidates.push((paths.home.join(".pnpm-store"), "DevCache"));
    candidates.push((paths.home.join(".cache").join("pip"), "DevCache"));
    candidates.push((paths.home.join(".cache").join("uv"), "DevCache"));
    candidates.push((paths.home.join(".gradle").join("caches"), "DevCache"));

    // AI / coding agent data & logs
    candidates.push((paths.home.join(".claude"), "AiAgent"));
    candidates.push((paths.home.join(".codex"), "AiAgent"));
    candidates.push((paths.home.join(".cursor"), "AiAgent"));
    candidates.push((paths.home.join(".gemini"), "AiAgent"));
    candidates.push((
        paths.home.join(".local").join("share").join("opencode"),
        "AiAgent",
    ));

    // AI local model & hub caches (Ollama + HuggingFace)
    candidates.push((paths.home.join(".ollama"), "AiModel"));
    candidates.push((paths.home.join(".cache").join("huggingface"), "AiModel"));
    if include_system_roots {
        for var in ["OLLAMA_MODELS", "HF_HOME", "HUGGINGFACE_HUB_CACHE"] {
            if let Some(dir) = std::env::var_os(var)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
            {
                candidates.push((dir, "AiModel"));
            }
        }
    }

    // Containers & platform-specific caches, logs, and WSL data roots
    candidates.push((paths.home.join(".docker"), "Container"));

    match &profile.os {
        OsKind::MacOs { .. } => {
            candidates.push((paths.home.join("Library").join("Caches"), "Cache"));
            candidates.push((paths.home.join("Library").join("Logs"), "Logs"));
            candidates.push((
                paths
                    .home
                    .join("Library")
                    .join("Containers")
                    .join("com.docker.docker")
                    .join("Data"),
                "Container",
            ));
            if include_system_roots {
                candidates.push((PathBuf::from("/var/log"), "Logs"));
            }
        }
        OsKind::Windows { .. } => {
            candidates.push((
                paths.home.join("AppData").join("Local").join("Temp"),
                "Temp",
            ));
            candidates.push((
                paths.home.join("AppData").join("Local").join("Ollama"),
                "AiModel",
            ));
            candidates.push((
                paths.home.join("AppData").join("Local").join("Docker"),
                "Container",
            ));
            candidates.push((
                paths.home.join("AppData").join("Local").join("wsl"),
                "Container",
            ));
            candidates.push((
                paths.home.join("AppData").join("Local").join("lxss"),
                "Container",
            ));
            collect_windows_wsl_distro_roots(&paths.home, &mut candidates);
        }
        OsKind::Linux(_) => {
            candidates.push((paths.home.join(".local").join("state"), "Logs"));
            candidates.push((
                paths.home.join(".local").join("share").join("docker"),
                "Container",
            ));
            candidates.push((
                paths.home.join(".local").join("share").join("containers"),
                "Container",
            ));
            if include_system_roots {
                candidates.push((PathBuf::from("/var/log"), "Logs"));
                candidates.push((PathBuf::from("/var/lib/docker"), "Container"));
            }
        }
    }

    // Trash directories
    for trash_dir in &paths.trash_dirs {
        candidates.push((trash_dir.clone(), "Trash"));
    }

    candidates
}

fn collect_windows_wsl_distro_roots(home: &Path, candidates: &mut Vec<(PathBuf, &'static str)>) {
    let packages_dir = home.join("AppData").join("Local").join("Packages");
    let Ok(entries) = std::fs::read_dir(&packages_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let local_state = entry.path().join("LocalState");
        if local_state.join("ext4.vhdx").is_file() {
            candidates.push((local_state, "Container"));
        }
    }
}

/// Captures directory physical-size and file-count snapshots for hot cache, temp, container,
/// WSL, log (`/var/log`), trash, and AI agent/model directories using bounded-memory streaming
/// aggregation without symlinks or cloud-placeholder rehydration.
pub fn capture_hot_dir_snapshots(
    paths: &StandardPaths,
    profile: &PlatformProfile,
) -> Vec<DirSnapshot> {
    capture_hot_dir_snapshots_with_options(paths, profile, &SnapshotOptions::default())
}

/// Captures directory snapshots with a configurable explicit per-directory entry cap.
///
/// Directories that hit `max_entries_per_dir` are omitted cleanly when an explicit caller
/// cap is supplied. Note that [`capture_hot_dir_snapshots`] uses unbounded streaming
/// aggregation instead so huge developer caches (e.g. `.cargo/registry`, `.gradle/caches`)
/// are never silently dropped.
pub fn capture_hot_dir_snapshots_with_entry_limit(
    paths: &StandardPaths,
    profile: &PlatformProfile,
    max_entries_per_dir: usize,
) -> Vec<DirSnapshot> {
    let options = SnapshotOptions {
        entry_limit: Some(max_entries_per_dir),
        ..SnapshotOptions::default()
    };
    capture_hot_dir_snapshots_with_options(paths, profile, &options)
}

/// Captures hot-directory snapshots controlled by explicit [`SnapshotOptions`].
pub fn capture_hot_dir_snapshots_with_options(
    paths: &StandardPaths,
    profile: &PlatformProfile,
    options: &SnapshotOptions,
) -> Vec<DirSnapshot> {
    let include_system_roots = options
        .include_system_roots
        .unwrap_or_else(|| paths.is_real_home());
    let candidates = collect_watch_candidates(paths, profile, include_system_roots);

    let mut seen = HashSet::new();
    let mut resolved: Vec<(PathBuf, PathBuf, &str)> = Vec::new();

    for (dir, category) in candidates {
        if !dir.is_dir() {
            continue;
        }
        if let Ok(meta) = std::fs::metadata(&dir)
            && (is_cloud_placeholder_metadata(&meta) || is_windows_reparse_point_metadata(&meta))
        {
            continue;
        }
        let canonical = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !seen.insert(canonical.clone()) {
            continue;
        }
        resolved.push((dir, canonical, category));
    }

    if resolved.is_empty() {
        return Vec::new();
    }

    let all_canonicals: Vec<PathBuf> = resolved.iter().map(|(_, c, _)| c.clone()).collect();
    let results: Vec<Mutex<Option<DirSnapshot>>> =
        (0..resolved.len()).map(|_| Mutex::new(None)).collect();
    let next_idx = AtomicUsize::new(0);
    let worker_count = resolved.len().min(MAX_CONCURRENT_DIR_SCANS);

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((dir, canonical, category)) = resolved.get(idx) else {
                        break;
                    };
                    // Exclude nested candidate directories inside a broader parent (e.g.
                    // `~/.cache/pip` and `~/.cache/huggingface` inside `~/.cache`) so growth
                    // totals never double-count overlapping roots.
                    let excluded: HashSet<PathBuf> = all_canonicals
                        .iter()
                        .filter(|other| *other != canonical && other.starts_with(canonical))
                        .cloned()
                        .collect();

                    let snap = measure_dir_streaming(dir, canonical, category, &excluded, options);
                    if let Ok(mut slot) = results[idx].lock() {
                        *slot = snap;
                    }
                }
            });
        }
    });

    results
        .into_iter()
        .filter_map(|slot| slot.into_inner().ok().flatten())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReason {
    Completed,
    HitEntryCap,
    TimedOut,
}

fn measure_dir_streaming(
    root: &Path,
    canonical_root: &Path,
    category: &str,
    excluded_subdirs: &HashSet<PathBuf>,
    options: &SnapshotOptions,
) -> Option<DirSnapshot> {
    let Ok(root_entries) = std::fs::read_dir(root) else {
        return None;
    };

    #[cfg(windows)]
    let cluster_size = query_windows_volume_cluster_size(root);
    #[cfg(not(windows))]
    let cluster_size = 4096_u64;

    let track_canon = !excluded_subdirs.is_empty();
    let start = Instant::now();
    let deadline = options.per_dir_timeout.map(|d| start + d);

    let mut total_bytes = 0_u64;
    let mut total_files = 0_u64;
    let mut visited_entries = 0_usize;
    let mut stop_reason = StopReason::Completed;

    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    let mut seen_dirs: HashSet<(u64, u64)> = HashSet::new();
    if let Ok(root_meta) = std::fs::metadata(root)
        && let Some(dir_id) = dir_device_inode(root, &root_meta)
    {
        seen_dirs.insert(dir_id);
    }

    let mut stack: Vec<(PathBuf, PathBuf, usize)> = Vec::new();

    process_dir_entries(
        root_entries,
        canonical_root,
        0,
        track_canon,
        excluded_subdirs,
        cluster_size,
        options,
        deadline,
        &mut visited_entries,
        &mut total_bytes,
        &mut total_files,
        &mut seen_hardlinks,
        &mut seen_dirs,
        &mut stack,
        &mut stop_reason,
    );

    while stop_reason == StopReason::Completed {
        let Some((dir, canon_dir, depth)) = stack.pop() else {
            break;
        };
        if depth > options.max_depth {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        process_dir_entries(
            entries,
            &canon_dir,
            depth,
            track_canon,
            excluded_subdirs,
            cluster_size,
            options,
            deadline,
            &mut visited_entries,
            &mut total_bytes,
            &mut total_files,
            &mut seen_hardlinks,
            &mut seen_dirs,
            &mut stack,
            &mut stop_reason,
        );
    }

    match stop_reason {
        StopReason::Completed => Some(DirSnapshot {
            dir_path: root.to_string_lossy().into_owned(),
            category: category.to_string(),
            size_bytes: total_bytes,
            file_count: total_files,
        }),
        StopReason::HitEntryCap => {
            tracing::warn!(
                dir = %root.display(),
                max_entries = options.entry_limit.unwrap_or(0),
                "directory hit explicit snapshot entry cap; omitting incomplete snapshot"
            );
            None
        }
        StopReason::TimedOut => {
            tracing::warn!(
                dir = %root.display(),
                elapsed_ms = start.elapsed().as_millis() as u64,
                "directory snapshot exceeded per-dir budget; omitting incomplete snapshot"
            );
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_dir_entries(
    entries: std::fs::ReadDir,
    canon_dir: &Path,
    depth: usize,
    track_canon: bool,
    excluded_subdirs: &HashSet<PathBuf>,
    cluster_size: u64,
    options: &SnapshotOptions,
    deadline: Option<Instant>,
    visited_entries: &mut usize,
    total_bytes: &mut u64,
    total_files: &mut u64,
    seen_hardlinks: &mut HashSet<(u64, u64)>,
    seen_dirs: &mut HashSet<(u64, u64)>,
    stack: &mut Vec<(PathBuf, PathBuf, usize)>,
    stop_reason: &mut StopReason,
) {
    for entry in entries.flatten() {
        if let Some(cap) = options.entry_limit
            && *visited_entries >= cap
        {
            *stop_reason = StopReason::HitEntryCap;
            return;
        }
        if let Some(limit) = deadline
            && (*visited_entries & 4095) == 0
            && Instant::now() >= limit
        {
            *stop_reason = StopReason::TimedOut;
            return;
        }
        *visited_entries = visited_entries.saturating_add(1);

        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }

        let entry_path = entry.path();
        if ft.is_dir() {
            if depth >= options.max_depth {
                continue;
            }
            let child_canon = if track_canon {
                let canon = canon_dir.join(entry.file_name());
                if excluded_subdirs.contains(&canon) {
                    continue;
                }
                canon
            } else {
                PathBuf::new()
            };
            let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if meta.file_type().is_symlink()
                || is_cloud_placeholder_metadata(&meta)
                || is_windows_reparse_point_metadata(&meta)
            {
                continue;
            }
            if let Some(dir_id) = dir_device_inode(&entry_path, &meta)
                && !track_bounded_id(seen_dirs, dir_id, DEFAULT_MAX_TRACKED_DIRS)
            {
                continue;
            }
            stack.push((entry_path, child_canon, depth + 1));
        } else if ft.is_file() {
            let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if !meta.is_file()
                || meta.file_type().is_symlink()
                || is_windows_reparse_point_metadata(&meta)
                || is_cloud_placeholder_metadata_at(&entry_path, &meta)
            {
                continue;
            }

            let Some(phys_bytes) = measure_non_placeholder_file_bytes(
                &entry_path,
                &meta,
                cluster_size,
                seen_hardlinks,
                options.max_tracked_hardlinks,
            ) else {
                continue;
            };
            *total_files = total_files.saturating_add(1);
            *total_bytes = total_bytes.saturating_add(phys_bytes);
        }
    }
}

/// Inserts `id` into a memory-bounded set. Returns `false` only when `id` was ALREADY seen
/// before; once `cap` is reached, new IDs are not stored (keeping RAM strictly bounded)
/// and are treated as unseen (`true`).
fn track_bounded_id(set: &mut HashSet<(u64, u64)>, id: (u64, u64), cap: usize) -> bool {
    if set.contains(&id) {
        return false;
    }
    if cap > 0 && set.len() < cap {
        set.insert(id);
    }
    true
}

fn dir_device_inode(_path: &Path, meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// Measures allocated physical bytes for a non-placeholder file, returning `None` if it is a
/// previously-counted hardlink so hardlinked storage trees never inflate totals.
fn measure_non_placeholder_file_bytes(
    path: &Path,
    meta: &std::fs::Metadata,
    cluster_size: u64,
    seen_hardlinks: &mut HashSet<(u64, u64)>,
    max_tracked_hardlinks: usize,
) -> Option<u64> {
    #[cfg(unix)]
    {
        let _ = (path, cluster_size);
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1
            && !track_bounded_id(
                seen_hardlinks,
                (meta.dev(), meta.ino()),
                max_tracked_hardlinks,
            )
        {
            return None;
        }
        Some(meta.blocks().saturating_mul(512))
    }

    #[cfg(windows)]
    {
        let (dev, ino, is_hardlink, alloc_bytes) =
            probe_windows_file_identity_and_alloc(path, meta, cluster_size);
        if is_hardlink
            && (dev != 0 || ino != 0)
            && !track_bounded_id(seen_hardlinks, (dev, ino), max_tracked_hardlinks)
        {
            return None;
        }
        Some(alloc_bytes)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, cluster_size, seen_hardlinks, max_tracked_hardlinks);
        Some(meta.len())
    }
}

fn is_windows_reparse_point_metadata(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

#[cfg(windows)]
struct WinHandleGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for WinHandleGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            // SAFETY: `self.0` was returned by `CreateFileW` and has not yet been closed.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn encode_wide_nul(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

#[cfg(windows)]
fn query_windows_volume_cluster_size(path: &Path) -> u64 {
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceW, GetVolumePathNameW};

    const DEFAULT_CLUSTER_BYTES: u64 = 4096;
    let wide = encode_wide_nul(path);
    let mut vol_buf = vec![0u16; wide.len().saturating_add(32).max(260)];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `vol_buf` has writable space for `vol_buf.len()`.
    let vol_ok =
        unsafe { GetVolumePathNameW(wide.as_ptr(), vol_buf.as_mut_ptr(), vol_buf.len() as u32) };
    let root_ptr = if vol_ok != 0 {
        vol_buf.as_ptr()
    } else {
        wide.as_ptr()
    };

    let mut sectors_per_cluster: u32 = 0;
    let mut bytes_per_sector: u32 = 0;
    // SAFETY: `root_ptr` is NUL-terminated UTF-16 and outputs point to valid stack integers.
    let ok = unsafe {
        GetDiskFreeSpaceW(
            root_ptr,
            &raw mut sectors_per_cluster,
            &raw mut bytes_per_sector,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok != 0 && sectors_per_cluster > 0 && bytes_per_sector > 0 {
        u64::from(sectors_per_cluster).saturating_mul(u64::from(bytes_per_sector))
    } else {
        DEFAULT_CLUSTER_BYTES
    }
}

#[cfg(windows)]
fn open_windows_attributes_handle(wide: &[u16]) -> Option<WinHandleGuard> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    // SAFETY: `wide` is NUL-terminated UTF-16 and only attribute queries are requested.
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
        None
    } else {
        Some(WinHandleGuard(raw_handle))
    }
}

#[cfg(windows)]
fn query_windows_compressed_file_size_wide(wide: &[u16]) -> Option<u64> {
    use windows_sys::Win32::Foundation::{GetLastError, NO_ERROR, SetLastError};
    use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};

    // SAFETY: Clear last-error before calling `GetCompressedFileSizeW` to disambiguate `INVALID_FILE_SIZE`.
    unsafe {
        SetLastError(NO_ERROR);
    }
    let mut high: u32 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `high` is valid writable stack storage.
    let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &raw mut high) };
    if low == INVALID_FILE_SIZE {
        // SAFETY: Reads the calling thread's last error set by `GetCompressedFileSizeW`.
        let err = unsafe { GetLastError() };
        if err != NO_ERROR {
            return None;
        }
    }
    Some((u64::from(high) << 32) | u64::from(low))
}

#[cfg(windows)]
fn round_up_to_cluster(bytes: u64, cluster_size: u64) -> u64 {
    if bytes == 0 {
        return 0;
    }
    let unit = cluster_size.max(512);
    bytes.div_ceil(unit).saturating_mul(unit)
}

#[cfg(windows)]
fn probe_windows_file_identity_and_alloc(
    path: &Path,
    meta: &std::fs::Metadata,
    cluster_size: u64,
) -> (u64, u64, bool, u64) {
    use std::ffi::c_void;
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_SPARSE_FILE,
        FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx,
    };

    let attrs = meta.file_attributes();
    let is_sparse_or_compressed =
        (attrs & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED)) != 0;
    let wide = encode_wide_nul(path);
    let handle_guard = open_windows_attributes_handle(&wide);

    let (dev, ino, is_hardlink) = if let Some(ref guard) = handle_guard {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `guard.0` is a valid open handle and `info` is valid writable stack storage.
        let ok = unsafe { GetFileInformationByHandle(guard.0, &raw mut info) };
        if ok != 0 {
            let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
            (
                u64::from(info.dwVolumeSerialNumber),
                file_index,
                info.nNumberOfLinks > 1,
            )
        } else {
            (0, 0, false)
        }
    } else {
        (0, 0, false)
    };

    if is_sparse_or_compressed
        && let Some(compressed) = query_windows_compressed_file_size_wide(&wide)
    {
        return (
            dev,
            ino,
            is_hardlink,
            round_up_to_cluster(compressed, cluster_size),
        );
    }

    if let Some(ref guard) = handle_guard {
        let mut std_info = FILE_STANDARD_INFO::default();
        // SAFETY: `guard.0` is valid and `std_info` matches `FileStandardInfo`.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                guard.0,
                FileStandardInfo,
                (&raw mut std_info).cast::<c_void>(),
                std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
            )
        };
        if ok != 0 && std_info.AllocationSize >= 0 {
            let raw_alloc = std_info.AllocationSize as u64;
            if raw_alloc == 0 && meta.len() > 0 && !is_sparse_or_compressed {
                return (
                    dev,
                    ino,
                    is_hardlink,
                    round_up_to_cluster(meta.len(), cluster_size),
                );
            }
            return (dev, ino, is_hardlink, raw_alloc);
        }
    }

    (
        dev,
        ino,
        is_hardlink,
        round_up_to_cluster(meta.len(), cluster_size),
    )
}
