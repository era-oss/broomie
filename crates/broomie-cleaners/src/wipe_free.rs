//! Bounded, cancellable, symlink-safe Free Space Wipe with mandatory SSD/NVMe TRIM & wear warning.
//!
//! Creates a temporary `.broomie-wipe-<pid>.tmp` file via `OpenOptions::create_new(true)` inside
//! a [`TempWipeFileGuard`] whose `Drop` implementation guarantees removal on completion, error,
//! cancellation, or panic. Respects `reserve_free_bytes` (default 512 MiB) and `max_bytes` caps,
//! checks [`CancellationToken`] every 1 MiB chunk, and never touches existing user files.

use std::fs::File;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use broomie_platform::{
    VolumeSanitizationProfile, is_read_only_filesystem, probe_volume_sanitization_profile,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::traits::CleanerProgress;

/// Default headroom reserved on the target filesystem during free-space wiping (`512 MiB`).
pub const DEFAULT_WIPE_RESERVE_FREE_BYTES: u64 = 512 * 1024 * 1024;

const WIPE_CHUNK_BYTES: usize = 1024 * 1024;
const SPACE_RECHECK_INTERVAL_BYTES: u64 = 64 * 1024 * 1024;
static WIPE_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration options for [`wipe_free_space`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipeFreeSpaceOptions {
    pub target_dir: PathBuf,
    pub max_bytes: Option<u64>,
    pub reserve_free_bytes: u64,
    pub zero_fill: bool,
    pub dry_run: bool,
}

impl Default for WipeFreeSpaceOptions {
    fn default() -> Self {
        Self {
            target_dir: PathBuf::new(),
            max_bytes: None,
            reserve_free_bytes: DEFAULT_WIPE_RESERVE_FREE_BYTES,
            zero_fill: true,
            dry_run: true,
        }
    }
}

/// Summary report returned by [`wipe_free_space`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipeFreeSpaceReport {
    pub target_dir: PathBuf,
    pub filesystem: String,
    pub is_solid_state_or_trim: bool,
    pub ssd_wear_warning: Option<String>,
    pub bytes_written: u64,
    pub aborted_or_cancelled: bool,
    pub dry_run: bool,
    pub cleaned_up_temp_file: bool,
}

struct TempWipeFileGuard {
    path: PathBuf,
    file: Option<File>,
    cleaned_up: bool,
}

impl TempWipeFileGuard {
    fn create(target_dir: &Path) -> Result<Self, CleanerError> {
        let pid = std::process::id();

        #[cfg(unix)]
        {
            use nix::fcntl::{OFlag, open, openat};
            use nix::sys::stat::Mode;
            use nix::unistd::{UnlinkatFlags, unlinkat};

            let dir_fd = open(
                target_dir,
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|err| CleanerError::Io(std::io::Error::from(err)))?;

            for _ in 0..8 {
                let seq = WIPE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let rand_token = seed_prng() ^ (seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
                let file_name = format!(".broomie-wipe-{pid}-{seq:04x}-{rand_token:08x}.tmp");
                let tmp_path = target_dir.join(&file_name);

                match openat(
                    &dir_fd,
                    file_name.as_str(),
                    OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW,
                    Mode::from_bits_truncate(0o600),
                ) {
                    Ok(fd) => {
                        let file = File::from(fd);
                        let unlinked =
                            unlinkat(&dir_fd, file_name.as_str(), UnlinkatFlags::NoRemoveDir)
                                .is_ok();
                        return Ok(Self {
                            path: tmp_path,
                            file: Some(file),
                            cleaned_up: unlinked,
                        });
                    }
                    Err(nix::errno::Errno::EEXIST) => continue,
                    Err(err) => return Err(CleanerError::Io(std::io::Error::from(err))),
                }
            }
            Err(CleanerError::Io(std::io::Error::new(
                ErrorKind::AlreadyExists,
                "failed allocating unique wipe temporary file",
            )))
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE,
            };

            let dir_meta = std::fs::symlink_metadata(target_dir).map_err(|err| {
                CleanerError::InvalidTarget(format!(
                    "cannot inspect wipe target '{}': {err}",
                    target_dir.display()
                ))
            })?;
            if crate::fs_util::is_symlink_or_reparse_point(&dir_meta) || !dir_meta.is_dir() {
                return Err(CleanerError::InvalidTarget(format!(
                    "wipe target '{}' must be an existing non-reparse directory",
                    target_dir.display()
                )));
            }

            for _ in 0..8 {
                let seq = WIPE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let rand_token = seed_prng() ^ (seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
                let file_name = format!(".broomie-wipe-{pid}-{seq:04x}-{rand_token:08x}.tmp");
                let tmp_path = target_dir.join(&file_name);

                let mut opts = OpenOptions::new();
                opts.write(true)
                    .create_new(true)
                    .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_ATTRIBUTE_TEMPORARY);
                match opts.open(&tmp_path) {
                    Ok(file) => {
                        return Ok(Self {
                            path: tmp_path,
                            file: Some(file),
                            cleaned_up: false,
                        });
                    }
                    Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(CleanerError::Io(err)),
                }
            }
            Err(CleanerError::Io(std::io::Error::new(
                ErrorKind::AlreadyExists,
                "failed allocating unique wipe temporary file",
            )))
        }

        #[cfg(not(any(unix, windows)))]
        {
            let seq = WIPE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let rand_token = seed_prng() ^ (seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let tmp_path = target_dir.join(format!(
                ".broomie-wipe-{pid}-{seq:04x}-{rand_token:08x}.tmp"
            ));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            let file = opts.open(&tmp_path)?;
            Ok(Self {
                path: tmp_path,
                file: Some(file),
                cleaned_up: false,
            })
        }
    }

    fn file_mut(&mut self) -> Result<&mut File, CleanerError> {
        self.file
            .as_mut()
            .ok_or_else(|| CleanerError::Io(std::io::Error::other("wipe temp file handle closed")))
    }

    fn cleanup(mut self) -> bool {
        drop(self.file.take());
        if self.cleaned_up {
            return true;
        }
        match std::fs::remove_file(&self.path) {
            Ok(()) => {
                self.cleaned_up = true;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                self.cleaned_up = true;
            }
            Err(err) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %err,
                    "failed removing wipe temporary file"
                );
                self.cleaned_up = false;
            }
        }
        self.cleaned_up
    }
}

impl Drop for TempWipeFileGuard {
    fn drop(&mut self) {
        if !self.cleaned_up {
            drop(self.file.take());
            if let Err(err) = std::fs::remove_file(&self.path)
                && err.kind() != ErrorKind::NotFound
            {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %err,
                    "Drop failed removing wipe temporary file"
                );
            } else {
                self.cleaned_up = true;
            }
        }
    }
}

/// Builds the mandatory SSD/NVMe TRIM & wear warning when the backing volume is non-rotational
/// (or uses Copy-on-Write extents).
#[must_use]
pub fn build_ssd_wear_warning(profile: &VolumeSanitizationProfile) -> Option<String> {
    if profile.is_ssd == Some(true) {
        let cow_note = if profile.is_cow_fs {
            " This volume also uses a Copy-on-Write filesystem, so historical extents/snapshots may persist."
        } else {
            ""
        };
        Some(format!(
            "SSD / NVMe TRIM & Wear Warning: Target volume is non-rotational solid-state media. \
             Wiping free space causes unnecessary flash write wear and does not guarantee physical \
             block erasure due to controller wear-leveling and TRIM.{cow_note}"
        ))
    } else if profile.is_cow_fs {
        Some(
            "Copy-on-Write Volume Advisory: CoW filesystems (APFS/Btrfs/ZFS/ReFS) allocate new \
             extents and retain snapshots outside sequential free-space overwrites."
                .to_string(),
        )
    } else {
        None
    }
}

/// Overwrites unallocated disk space inside `options.target_dir` using a temporary file that is
/// strictly bounded by `available_bytes - reserve_free_bytes` and `options.max_bytes`, checks
/// `cancel` every 1 MiB chunk, and guarantees cleanup via [`TempWipeFileGuard`].
pub fn wipe_free_space(
    options: &WipeFreeSpaceOptions,
    cancel: &CancellationToken,
) -> Result<WipeFreeSpaceReport, CleanerError> {
    let profile = probe_volume_sanitization_profile(&options.target_dir);
    wipe_free_space_with_profile(options, &profile, None, cancel)
}

/// Variant of [`wipe_free_space`] emitting incremental [`CleanerProgress`] updates every 1 MiB.
pub fn wipe_free_space_with_progress(
    options: &WipeFreeSpaceOptions,
    progress_tx: Option<&Sender<CleanerProgress>>,
    cancel: &CancellationToken,
) -> Result<WipeFreeSpaceReport, CleanerError> {
    let profile = probe_volume_sanitization_profile(&options.target_dir);
    wipe_free_space_with_profile(options, &profile, progress_tx, cancel)
}

/// Variant of [`wipe_free_space`] invoking `on_progress` synchronously after each 1 MiB chunk.
pub fn wipe_free_space_with_observer<F>(
    options: &WipeFreeSpaceOptions,
    on_progress: F,
    cancel: &CancellationToken,
) -> Result<WipeFreeSpaceReport, CleanerError>
where
    F: FnMut(CleanerProgress),
{
    let profile = probe_volume_sanitization_profile(&options.target_dir);
    wipe_free_space_with_profile_observer(options, &profile, on_progress, cancel)
}

/// Executes [`wipe_free_space`] against an explicit [`VolumeSanitizationProfile`] (useful for
/// deterministic testing of SSD/NVMe TRIM & wear warnings across storage backends).
pub fn wipe_free_space_with_profile(
    options: &WipeFreeSpaceOptions,
    volume_profile: &VolumeSanitizationProfile,
    progress_tx: Option<&Sender<CleanerProgress>>,
    cancel: &CancellationToken,
) -> Result<WipeFreeSpaceReport, CleanerError> {
    wipe_free_space_with_profile_observer(
        options,
        volume_profile,
        |progress| {
            if let Some(tx) = progress_tx {
                match tx.try_send(progress) {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        tracing::trace!("dropped wipe progress update: queue full");
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        tracing::trace!("wipe progress receiver dropped");
                    }
                }
            }
        },
        cancel,
    )
}

/// Executes [`wipe_free_space`] against an explicit [`VolumeSanitizationProfile`] and synchronous
/// per-chunk progress callback.
pub fn wipe_free_space_with_profile_observer<F>(
    options: &WipeFreeSpaceOptions,
    volume_profile: &VolumeSanitizationProfile,
    mut on_progress: F,
    cancel: &CancellationToken,
) -> Result<WipeFreeSpaceReport, CleanerError>
where
    F: FnMut(CleanerProgress),
{
    if options.target_dir.as_os_str().is_empty() {
        return Err(CleanerError::InvalidTarget(
            "wipe_free_space target_dir cannot be empty".to_string(),
        ));
    }

    let meta = std::fs::symlink_metadata(&options.target_dir).map_err(|err| {
        CleanerError::InvalidTarget(format!(
            "cannot inspect wipe target '{}': {err}",
            options.target_dir.display()
        ))
    })?;
    if crate::fs_util::is_symlink_or_reparse_point(&meta) || !meta.is_dir() {
        return Err(CleanerError::InvalidTarget(format!(
            "wipe target '{}' must be an existing non-symlink directory",
            options.target_dir.display()
        )));
    }
    if is_read_only_filesystem(&options.target_dir) {
        return Err(CleanerError::InvalidTarget(format!(
            "wipe target '{}' resides on a read-only filesystem",
            options.target_dir.display()
        )));
    }

    let filesystem = volume_profile
        .filesystem
        .clone()
        .unwrap_or_else(|| "unknown".to_string());
    let is_solid_state_or_trim = volume_profile.is_ssd == Some(true);
    let ssd_wear_warning = build_ssd_wear_warning(volume_profile);

    let available_bytes = query_available_bytes(&options.target_dir)?;
    let headroom_budget = available_bytes.saturating_sub(options.reserve_free_bytes);
    let budget = match options.max_bytes {
        Some(cap) => headroom_budget.min(cap),
        None => headroom_budget,
    };

    if options.dry_run {
        return Ok(WipeFreeSpaceReport {
            target_dir: options.target_dir.clone(),
            filesystem,
            is_solid_state_or_trim,
            ssd_wear_warning,
            bytes_written: 0,
            aborted_or_cancelled: cancel.is_cancelled(),
            dry_run: true,
            cleaned_up_temp_file: true,
        });
    }

    if cancel.is_cancelled() {
        return Ok(WipeFreeSpaceReport {
            target_dir: options.target_dir.clone(),
            filesystem,
            is_solid_state_or_trim,
            ssd_wear_warning,
            bytes_written: 0,
            aborted_or_cancelled: true,
            dry_run: false,
            cleaned_up_temp_file: true,
        });
    }

    if budget == 0 {
        return Ok(WipeFreeSpaceReport {
            target_dir: options.target_dir.clone(),
            filesystem,
            is_solid_state_or_trim,
            ssd_wear_warning,
            bytes_written: 0,
            aborted_or_cancelled: false,
            dry_run: false,
            cleaned_up_temp_file: true,
        });
    }

    let mut guard = TempWipeFileGuard::create(&options.target_dir)?;
    let mut chunk_buf = vec![0u8; WIPE_CHUNK_BYTES];
    let mut prng_state = seed_prng();

    let mut bytes_written: u64 = 0;
    let mut bytes_since_space_check: u64 = 0;
    let mut live_headroom = headroom_budget;
    let mut aborted_or_cancelled = false;

    while bytes_written < budget {
        if cancel.is_cancelled() {
            aborted_or_cancelled = true;
            break;
        }

        if bytes_since_space_check >= SPACE_RECHECK_INTERVAL_BYTES {
            bytes_since_space_check = 0;
            let live_avail = query_available_bytes(&options.target_dir)?;
            live_headroom = live_avail.saturating_sub(options.reserve_free_bytes);
            if live_headroom == 0 {
                aborted_or_cancelled = true;
                break;
            }
        }

        let remaining = (budget - bytes_written).min(live_headroom);
        if remaining == 0 {
            aborted_or_cancelled = true;
            break;
        }
        let to_write =
            usize::try_from(remaining.min(WIPE_CHUNK_BYTES as u64)).unwrap_or(WIPE_CHUNK_BYTES);

        if !options.zero_fill {
            fill_pseudorandom(&mut chunk_buf[..to_write], &mut prng_state);
        }

        let file = guard.file_mut()?;
        match file.write_all(&chunk_buf[..to_write]) {
            Ok(()) => {
                bytes_written = bytes_written.saturating_add(to_write as u64);
                bytes_since_space_check = bytes_since_space_check.saturating_add(to_write as u64);
                live_headroom = live_headroom.saturating_sub(to_write as u64);
                on_progress(CleanerProgress {
                    module_id: "system.wipe_free".to_string(),
                    scanned_files: 1,
                    found_bytes: bytes_written,
                });
            }
            Err(err) if is_disk_full_error(&err) => {
                aborted_or_cancelled = true;
                break;
            }
            Err(err) => {
                drop(guard);
                return Err(CleanerError::Io(err));
            }
        }
    }

    if bytes_written > 0
        && !cancel.is_cancelled()
        && let Ok(file) = guard.file_mut()
        && let Err(err) = file.sync_all()
    {
        if is_disk_full_error(&err) {
            aborted_or_cancelled = true;
        } else {
            drop(guard);
            return Err(CleanerError::Io(err));
        }
    }

    let cleaned_up_temp_file = guard.cleanup();

    Ok(WipeFreeSpaceReport {
        target_dir: options.target_dir.clone(),
        filesystem,
        is_solid_state_or_trim,
        ssd_wear_warning,
        bytes_written,
        aborted_or_cancelled,
        dry_run: false,
        cleaned_up_temp_file,
    })
}

fn is_disk_full_error(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::StorageFull {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(code)
            if code == nix::errno::Errno::ENOSPC as i32
                || code == nix::errno::Errno::EDQUOT as i32
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(39 | 112)) {
        return true;
    }
    false
}

fn query_available_bytes(dir: &Path) -> Result<u64, CleanerError> {
    #[cfg(unix)]
    {
        use nix::sys::statvfs::statvfs;
        let stat = statvfs(dir).map_err(|err| CleanerError::Io(std::io::Error::from(err)))?;
        let unit = if stat.fragment_size() > 0 {
            stat.fragment_size()
        } else {
            stat.block_size()
        };
        #[allow(clippy::unnecessary_cast)]
        Ok((stat.blocks_available() as u64).saturating_mul(unit as u64))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut avail: u64 = 0;
        let mut total: u64 = 0;
        let mut free: u64 = 0;
        // SAFETY: `wide` is NUL-terminated UTF-16 and output pointers are valid u64 locations.
        let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) };
        if ok == 0 {
            return Err(CleanerError::Io(std::io::Error::last_os_error()));
        }
        Ok(avail)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        Ok(0)
    }
}

fn seed_prng() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    let pid = u64::from(std::process::id());
    let s = nanos ^ (pid.rotate_left(17)) ^ 0xa076_1d64_78bd_642f;
    if s == 0 { 0x5555_5555_5555_5555 } else { s }
}

fn fill_pseudorandom(buf: &mut [u8], state: &mut u64) {
    let mut x = *state;
    let (chunks, rem) = buf.as_chunks_mut::<8>();
    for chunk in chunks {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    if !rem.is_empty() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.to_le_bytes();
        rem.copy_from_slice(&bytes[..rem.len()]);
    }
    *state = x;
}
