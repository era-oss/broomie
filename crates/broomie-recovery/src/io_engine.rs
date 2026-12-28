//! Sector-aligned resilient I/O engine and pause/resume byte-to-byte disk imager.
//!
//! Adapted from `sudo-py-dev/reclaim` (`source.rs`, `resilient.rs`) under the MIT License;
//! `DiskImager` (`.img` + `.map`) is clean-room Broomie design.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio_util::sync::CancellationToken;

use crate::drives::{check_destination, is_raw_block_device_path, open_source_readonly};
use crate::fs_meta::{FreeExtentMap, scan_filesystem_metadata};
use crate::model::{
    BadSectorHeatmap, DdrescueMapRange, DdrescueMapfile, DdrescueOptions, DdrescuePhase,
    DdrescueProgress, DdrescueRangeStatus, DdrescueSummary, DestinationCheck, DiskImageMap,
    DiskImageMapRange, DiskImageProgress, DiskImageRangeState, DiskImageSummary, Extent,
    FileCorruptionReport, FillModeReport, HeatmapBin, RecoveryCandidate, RecoveryError,
};
use crate::safety::{
    canonicalize_safe_restore_prefix, create_dir_all_nofollow, lexical_normalize,
    open_readonly_nofollow, validate_safe_restore_target, write_state_file_atomic,
};

/// Maximum accepted size for `.map`/`.mapfile` JSON or GNU ddrescue mapfiles before reading.
const MAX_MAP_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Minimum interval between temperature probes during ddrescue imaging passes.
const THERMAL_PROBE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// Returns `true` only when `err` indicates the filesystem or descriptor does not support direct /
/// unbuffered I/O (`EINVAL`, `ENOSYS`, `EOPNOTSUPP`, `ENOTSUP`), never on transient/media `EIO`.
fn is_direct_io_unsupported_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        if let Some(code) = err.raw_os_error() {
            return code == libc::EINVAL
                || code == libc::ENOSYS
                || code == libc::EOPNOTSUPP
                || code == libc::ENOTSUP;
        }
    }
    #[cfg(windows)]
    {
        if let Some(code) = err.raw_os_error() {
            // ERROR_NOT_SUPPORTED (50), ERROR_INVALID_PARAMETER (87)
            return code == 50 || code == 87;
        }
    }
    err.kind() == std::io::ErrorKind::Unsupported
}

/// Opens a destination disk image file without following symlinks/reparse points and verifies
/// that the opened descriptor refers to a regular file.
fn open_image_output_nofollow(image_path: &Path) -> Result<File, RecoveryError> {
    match std::fs::symlink_metadata(image_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(RecoveryError::UnsafeTargetPath {
                    path: image_path.to_path_buf(),
                    reason: "image destination must be a regular non-symlink file".to_string(),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(image_path)?;
    if !file.metadata()?.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: image_path.to_path_buf(),
            reason: "opened image destination descriptor is not a regular file".to_string(),
        });
    }
    Ok(file)
}

/// Reads a `.map` / `.mapfile` without following symlinks and enforces [`MAX_MAP_FILE_BYTES`].
fn read_map_file_bounded(path: &Path) -> Result<String, RecoveryError> {
    let mut file = open_readonly_nofollow(path)?;
    let len = file.metadata()?.len();
    if len > MAX_MAP_FILE_BYTES {
        return Err(RecoveryError::InvalidImageMap(format!(
            "map file '{}' exceeds {MAX_MAP_FILE_BYTES} byte safety cap ({len} bytes)",
            path.display()
        )));
    }
    let mut raw = String::new();
    std::io::Read::by_ref(&mut file)
        .take(MAX_MAP_FILE_BYTES.saturating_add(1))
        .read_to_string(&mut raw)?;
    if (raw.len() as u64) > MAX_MAP_FILE_BYTES {
        return Err(RecoveryError::InvalidImageMap(format!(
            "map file '{}' grew past {MAX_MAP_FILE_BYTES} byte safety cap while reading",
            path.display()
        )));
    }
    Ok(raw)
}

/// Maximum tracked bad-sector ranges in [`ResilientReader`].
const MAX_BAD_RANGES: usize = 1_000_000;

/// Default sector cache window size (1 MiB).
const CACHE_WINDOW_BYTES: usize = 1024 * 1024;

/// Maximum supported sector size (64 KiB).
const MAX_SECTOR_SIZE: u32 = 64 * 1024;

/// Default block size for [`DiskImager`] chunks (1 MiB).
const DEFAULT_IMAGE_BLOCK_SIZE: u64 = 1024 * 1024;

/// Maximum allowed block size loaded from a `.map` file (64 MiB) to prevent OOM on corrupt maps.
const MAX_IMAGE_BLOCK_SIZE: u64 = 64 * 1024 * 1024;

/// Minimum wall-clock interval between periodic `.map` checkpoint writes.
const MAP_CHECKPOINT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// Thread-safe, cursor-independent random-access reader used across Tier 3, Tier 4, and Preview.
pub trait ReadAt: Send + Sync {
    /// Reads up to `buf.len()` bytes starting at `offset` without mutating any shared cursor.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize>;

    /// Total byte length of the source.
    fn len(&self) -> std::io::Result<u64>;

    /// Returns `true` if the source has zero length.
    fn is_empty(&self) -> std::io::Result<bool> {
        Ok(self.len()? == 0)
    }

    /// Reads exactly `buf.len()` bytes at `offset` unless EOF is reached first (returns bytes read).
    fn read_exact_or_eof(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut total = 0usize;
        while total < buf.len() {
            let n = self.read_at(offset.saturating_add(total as u64), &mut buf[total..])?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok(total)
    }
}

/// Page/sector-aligned reusable bounce buffer for direct I/O (`O_DIRECT` /
/// `FILE_FLAG_NO_BUFFERING`) and double-buffered carving windows.
#[derive(Debug)]
pub struct AlignedBounceBuffer {
    backing: Vec<u8>,
    start: usize,
    len: usize,
    align: usize,
}

impl AlignedBounceBuffer {
    /// Allocates a buffer of `len` bytes whose slice pointer is aligned to `align.max(4096)`
    /// (rounded up to a power of two).
    #[must_use]
    pub fn new(len: usize, align: usize) -> Self {
        let pow2_align = align.max(4096).next_power_of_two();
        let mut buf = Self {
            backing: Vec::new(),
            start: 0,
            len: 0,
            align: pow2_align,
        };
        buf.resize(len);
        buf
    }

    /// Resizes the active aligned view to `new_len` bytes, reusing existing backing capacity
    /// whenever possible.
    pub fn resize(&mut self, new_len: usize) {
        let needed = new_len.saturating_add(self.align);
        if self.backing.len() < needed {
            self.backing.resize(needed, 0);
        }
        let offset = self.backing.as_ptr().align_offset(self.align);
        debug_assert!(offset < self.align);
        self.start = offset;
        self.len = new_len;
    }

    /// Returns the active aligned slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.backing[self.start..self.start + self.len]
    }

    /// Returns the active aligned mutable slice.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let end = self.start + self.len;
        &mut self.backing[self.start..end]
    }

    /// Active slice length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the active slice is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Alignment in bytes of the active slice pointer.
    #[must_use]
    pub const fn align(&self) -> usize {
        self.align
    }
}

/// Read-only opened file, raw block device, or auto-detected virtual disk container
/// (`VHD`, `VHDX`, `QCOW2`, `VMDK`, `DMG`, `.sparsebundle`, split raw `.001+`, `E01`)
/// implementing [`ReadAt`].
#[derive(Debug)]
pub struct SourceFile {
    file: Option<File>,
    direct_file: Option<File>,
    direct_disabled: AtomicBool,
    bounce_buf: Mutex<AlignedBounceBuffer>,
    size_bytes: u64,
    sector_size: u32,
    is_raw_device: bool,
    vdisk: Option<Arc<crate::vdisk::VirtualDiskReader>>,
    backing_paths: Vec<std::path::PathBuf>,
}

impl SourceFile {
    /// Opens `path` strictly read-only, transparently adapting recognized virtual disk containers
    /// (`VHD`, `VHDX`, `QCOW2`, `VMDK`, `DMG`, `.sparsebundle`, split raw `.001+`, `E01`) into a
    /// flat logical [`ReadAt`] view.
    pub fn open(path: &Path) -> Result<Self, RecoveryError> {
        match crate::vdisk::VirtualDiskReader::open_if_virtual(path) {
            Ok(Some(vd)) => {
                let size_bytes = vd.len()?;
                let sector_size = vd.sector_size();
                let backing_paths = if vd.backing_paths().is_empty() {
                    vec![path.to_path_buf()]
                } else {
                    vd.backing_paths().to_vec()
                };
                Ok(Self {
                    file: None,
                    direct_file: None,
                    direct_disabled: AtomicBool::new(true),
                    bounce_buf: Mutex::new(AlignedBounceBuffer::new(
                        0,
                        usize::try_from(sector_size).unwrap_or(4096),
                    )),
                    size_bytes,
                    sector_size,
                    is_raw_device: false,
                    vdisk: Some(Arc::new(vd)),
                    backing_paths,
                })
            }
            Ok(None) => Self::open_raw(path),
            Err(
                err @ (RecoveryError::PathTraversal(_) | RecoveryError::EncryptedVolume { .. }),
            ) => Err(err),
            Err(_) => Self::open_raw(path),
        }
    }

    /// Opens `path` strictly read-only as a raw file or block device without virtual-disk
    /// container translation.
    pub fn open_raw(path: &Path) -> Result<Self, RecoveryError> {
        let file = open_source_readonly(path)?;

        #[cfg(unix)]
        let meta = file.metadata()?;
        #[cfg(unix)]
        let mut size_bytes = meta.len();

        #[cfg(unix)]
        let is_raw_device = {
            use std::os::unix::fs::FileTypeExt;
            let ft = meta.file_type();
            ft.is_block_device() || ft.is_char_device()
        };

        #[cfg(windows)]
        let (mut size_bytes, is_raw_device) = {
            let p_str = path.to_string_lossy();
            let raw_path_hint = is_raw_block_device_path(path)
                || p_str.starts_with(r"\\.\")
                || p_str.starts_with(r"\\?\GLOBALROOT\")
                || p_str.starts_with(r"\\?\Volume");
            match file.metadata() {
                Ok(meta) => (meta.len(), raw_path_hint || !meta.is_file()),
                Err(_) if raw_path_hint => (0u64, true),
                Err(err) => return Err(err.into()),
            }
        };

        #[cfg(not(any(unix, windows)))]
        let mut size_bytes = file.metadata()?.len();

        #[cfg(not(any(unix, windows)))]
        let is_raw_device = false;

        #[cfg(unix)]
        {
            if is_raw_device || size_bytes == 0 {
                let mut cloned = file.try_clone()?;
                if let Ok(end) = cloned.seek(SeekFrom::End(0))
                    && end > 0
                {
                    size_bytes = end;
                }
            }
        }

        #[cfg(target_os = "linux")]
        let sector_size = {
            use std::os::unix::fs::MetadataExt;
            if is_raw_device || size_bytes == 0 {
                let rdev = meta.rdev();
                let maj = nix::sys::stat::major(rdev);
                let min = nix::sys::stat::minor(rdev);
                let sys_base = Path::new("/sys/dev/block").join(format!("{maj}:{min}"));
                if size_bytes == 0
                    && let Ok(s) = std::fs::read_to_string(sys_base.join("size"))
                    && let Ok(sectors) = s.trim().parse::<u64>()
                {
                    size_bytes = sectors.saturating_mul(512);
                }
                detect_linux_sector_size(&sys_base)
            } else {
                512
            }
        };

        #[cfg(target_os = "macos")]
        let sector_size = {
            if is_raw_device || size_bytes == 0 {
                let (sec_opt, cnt_opt) = detect_macos_sector_size_and_blocks(&file);
                if size_bytes == 0
                    && let (Some(sec), Some(cnt)) = (sec_opt, cnt_opt)
                {
                    size_bytes = cnt.saturating_mul(u64::from(sec));
                }
                sec_opt.unwrap_or(512)
            } else {
                512
            }
        };

        #[cfg(windows)]
        let sector_size = {
            if is_raw_device || size_bytes == 0 {
                if let Some(disk_len) = detect_windows_disk_length(&file) {
                    size_bytes = disk_len;
                }
                detect_windows_sector_size(&file).unwrap_or(512)
            } else {
                512
            }
        };

        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        let sector_size = 512u32;

        let direct_file = if is_raw_device || size_bytes >= 64 * 1024 {
            open_direct_readonly(path)
        } else {
            None
        };

        Ok(Self {
            file: Some(file),
            direct_file,
            direct_disabled: AtomicBool::new(false),
            bounce_buf: Mutex::new(AlignedBounceBuffer::new(
                0,
                usize::try_from(sector_size).unwrap_or(4096),
            )),
            size_bytes,
            sector_size,
            is_raw_device,
            vdisk: None,
            backing_paths: vec![path.to_path_buf()],
        })
    }

    /// Returns logical sector size in bytes.
    #[must_use]
    pub const fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Returns the detected virtual disk container format, if `self` is backed by a virtual disk.
    #[must_use]
    pub fn virtual_disk_format(&self) -> Option<crate::vdisk::VirtualDiskFormat> {
        self.vdisk.as_ref().map(|v| v.format())
    }

    /// Returns all physical backing paths for this source (including multi-segment split raw /
    /// E01 / VMDK descriptor extents) for SameDrive destination safety validation.
    #[must_use]
    pub fn backing_paths(&self) -> &[std::path::PathBuf] {
        &self.backing_paths
    }
}

fn open_direct_readonly(path: &Path) -> Option<File> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = libc::O_NONBLOCK | libc::O_DIRECT;
        OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
            .ok()
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let file = open_source_readonly(path).ok()?;
        // SAFETY: `file` is a valid open file descriptor; `F_NOCACHE` takes an integer value `1`
        // to disable unified buffer cache for streaming reads without mutating the file.
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1) };
        if rc == -1 { None } else { Some(file) }
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_NO_BUFFERING, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        use windows_sys::Win32::System::IO::DeviceIoControl;
        use windows_sys::Win32::System::Ioctl::FSCTL_ALLOW_EXTENDED_DASD_IO;

        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide.push(0);
        // SAFETY: `wide` is null-terminated UTF-16; read-only shareable open with unbuffered flag.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut bytes_ret = 0u32;
        // SAFETY: `handle` is a valid Win32 handle; `FSCTL_ALLOW_EXTENDED_DASD_IO` requires no buffers.
        unsafe {
            let _ = DeviceIoControl(
                handle,
                FSCTL_ALLOW_EXTENDED_DASD_IO,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut bytes_ret,
                std::ptr::null_mut(),
            );
        }
        // SAFETY: `handle` was just created by `CreateFileW` and transfers ownership to `File`.
        Some(unsafe { File::from_raw_handle(handle as std::os::windows::io::RawHandle) })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = path;
        None
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_sector_size(sys_base: &Path) -> u32 {
    fn read_lbs(dir: &Path) -> Option<u32> {
        std::fs::read_to_string(dir.join("queue/logical_block_size"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&bs| bs >= 512 && bs.is_power_of_two())
            .map(|bs| bs.min(MAX_SECTOR_SIZE))
    }

    if let Some(bs) = read_lbs(sys_base) {
        return bs;
    }
    if let Ok(canon) = std::fs::canonicalize(sys_base) {
        if let Some(bs) = read_lbs(&canon) {
            return bs;
        }
        // Partitions (e.g. `/sys/devices/.../nvme0n1/nvme0n1p1`) inherit queue geometry from parent disk.
        if let Some(parent) = canon.parent()
            && let Some(bs) = read_lbs(parent)
        {
            return bs;
        }
        // Device-mapper / RAID targets expose underlying devices under `slaves/`.
        if let Ok(slaves) = std::fs::read_dir(canon.join("slaves")) {
            let mut max_lbs = None;
            for ent in slaves.flatten() {
                let sp = ent.path();
                let lbs = read_lbs(&sp).or_else(|| {
                    std::fs::canonicalize(&sp)
                        .ok()
                        .and_then(|c| read_lbs(&c).or_else(|| c.parent().and_then(read_lbs)))
                });
                if let Some(bs) = lbs {
                    max_lbs = Some(max_lbs.map_or(bs, |m: u32| m.max(bs)));
                }
            }
            if let Some(bs) = max_lbs {
                return bs;
            }
        }
    }
    512
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn normalize_probed_sector_size(raw: u32) -> Option<u32> {
    if raw >= 512 && raw.is_power_of_two() {
        Some(raw.min(MAX_SECTOR_SIZE))
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_sector_size_and_blocks(file: &File) -> (Option<u32>, Option<u64>) {
    use std::os::fd::AsRawFd;

    const DKIOCGETBLOCKSIZE: libc::c_ulong = 0x4004_6418;
    const DKIOCGETBLOCKCOUNT: libc::c_ulong = 0x4008_6419;

    let fd = file.as_raw_fd();
    let mut blk_size: u32 = 0;
    // SAFETY: `fd` is a valid open descriptor and `blk_size` is a `u32` out-buffer for `DKIOCGETBLOCKSIZE`.
    let sector_size = if unsafe { libc::ioctl(fd, DKIOCGETBLOCKSIZE, &mut blk_size) } == 0 {
        normalize_probed_sector_size(blk_size)
    } else {
        None
    };

    let mut blk_count: u64 = 0;
    // SAFETY: `fd` is a valid open descriptor and `blk_count` is a `u64` out-buffer for `DKIOCGETBLOCKCOUNT`.
    let block_count =
        if unsafe { libc::ioctl(fd, DKIOCGETBLOCKCOUNT, &mut blk_count) } == 0 && blk_count > 0 {
            Some(blk_count)
        } else {
            None
        };

    (sector_size, block_count)
}

#[cfg(windows)]
fn detect_windows_sector_size(file: &File) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{DISK_GEOMETRY, IOCTL_DISK_GET_DRIVE_GEOMETRY};

    // SAFETY: `DISK_GEOMETRY` is a plain-old-data Win32 C struct where all-zero bytes are valid.
    let mut geom: DISK_GEOMETRY = unsafe { std::mem::zeroed() };
    let mut bytes_ret = 0u32;
    // SAFETY: `file` is a valid open handle and `geom` is a properly sized `DISK_GEOMETRY` out struct.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle() as _,
            IOCTL_DISK_GET_DRIVE_GEOMETRY,
            std::ptr::null(),
            0,
            std::ptr::addr_of_mut!(geom).cast(),
            u32::try_from(std::mem::size_of::<DISK_GEOMETRY>()).unwrap_or(0),
            &mut bytes_ret,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 && geom.BytesPerSector >= 512 && geom.BytesPerSector.is_power_of_two() {
        Some(geom.BytesPerSector.min(MAX_SECTOR_SIZE))
    } else {
        None
    }
}

#[cfg(windows)]
fn detect_windows_disk_length(file: &File) -> Option<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{GET_LENGTH_INFORMATION, IOCTL_DISK_GET_LENGTH_INFO};

    // SAFETY: `GET_LENGTH_INFORMATION` is a plain-old-data Win32 C struct where all-zero bytes are valid.
    let mut info: GET_LENGTH_INFORMATION = unsafe { std::mem::zeroed() };
    let mut bytes_ret = 0u32;
    // SAFETY: `file` is a valid open handle and `info` is a properly sized `GET_LENGTH_INFORMATION` out struct.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle() as _,
            IOCTL_DISK_GET_LENGTH_INFO,
            std::ptr::null(),
            0,
            std::ptr::addr_of_mut!(info).cast(),
            u32::try_from(std::mem::size_of::<GET_LENGTH_INFORMATION>()).unwrap_or(0),
            &mut bytes_ret,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 && info.Length > 0 {
        u64::try_from(info.Length).ok()
    } else {
        None
    }
}

/// Performs a sector-aligned read via a reusable [`AlignedBounceBuffer`] when `offset` or
/// `buf.len()` is not aligned to `sector_size` (required by raw block/char device nodes and
/// direct I/O on Windows/macOS/Linux).
pub fn read_at_sector_aligned_with_buf<F>(
    sector_size: u32,
    total_bytes: u64,
    offset: u64,
    buf: &mut [u8],
    bounce: &mut AlignedBounceBuffer,
    mut raw_read: F,
) -> std::io::Result<usize>
where
    F: FnMut(u64, &mut [u8]) -> std::io::Result<usize>,
{
    if offset >= total_bytes || buf.is_empty() {
        return Ok(0);
    }
    let max_len =
        usize::try_from((total_bytes - offset).min(buf.len() as u64)).unwrap_or(buf.len());
    let sec = u64::from(sector_size.max(512));
    let ptr_aligned = (buf.as_ptr() as usize).is_multiple_of(bounce.align());
    if offset.is_multiple_of(sec) && (max_len as u64).is_multiple_of(sec) && ptr_aligned {
        return raw_read(offset, &mut buf[..max_len]);
    }

    const MAX_BOUNCE_BYTES: u64 = 1024 * 1024;
    let aligned_start = (offset / sec) * sec;
    let head_skip = usize::try_from(offset - aligned_start).unwrap_or(0);
    let req_end = offset.saturating_add(max_len as u64);
    let aligned_end = req_end.div_ceil(sec).saturating_mul(sec);
    let raw_span = aligned_end.saturating_sub(aligned_start);
    let max_chunk = (MAX_BOUNCE_BYTES / sec).max(1).saturating_mul(sec);
    let bounce_len = usize::try_from(raw_span.min(max_chunk)).unwrap_or(max_chunk as usize);

    bounce.resize(bounce_len);
    let got = raw_read(aligned_start, bounce.as_mut_slice())?;
    if got <= head_skip {
        return Ok(0);
    }
    let copy_n = (got - head_skip).min(max_len);
    buf[..copy_n].copy_from_slice(&bounce.as_slice()[head_skip..head_skip + copy_n]);
    Ok(copy_n)
}

/// Performs a sector-aligned read via a bounce buffer when `offset` or `buf.len()` is not aligned
/// to `sector_size` (required by raw block/char device nodes on Windows/macOS/Linux).
pub fn read_at_sector_aligned<F>(
    sector_size: u32,
    total_bytes: u64,
    offset: u64,
    buf: &mut [u8],
    mut raw_read: F,
) -> std::io::Result<usize>
where
    F: FnMut(u64, &mut [u8]) -> std::io::Result<usize>,
{
    if offset >= total_bytes || buf.is_empty() {
        return Ok(0);
    }
    let max_len =
        usize::try_from((total_bytes - offset).min(buf.len() as u64)).unwrap_or(buf.len());
    let sec = u64::from(sector_size.max(512));
    if offset.is_multiple_of(sec) && (max_len as u64).is_multiple_of(sec) {
        return raw_read(offset, &mut buf[..max_len]);
    }
    let mut bounce = AlignedBounceBuffer::new(0, usize::try_from(sec).unwrap_or(4096));
    read_at_sector_aligned_with_buf(sector_size, total_bytes, offset, buf, &mut bounce, raw_read)
}

impl ReadAt for SourceFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(ref vd) = self.vdisk {
            return vd.read_at(offset, buf);
        }
        let Some(ref file) = self.file else {
            return Ok(0);
        };
        if offset >= self.size_bytes || buf.is_empty() {
            return Ok(0);
        }
        let max_len =
            usize::try_from((self.size_bytes - offset).min(buf.len() as u64)).unwrap_or(buf.len());

        let file_read = |f: &File, off: u64, slice: &mut [u8]| -> std::io::Result<usize> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileExt;
                f.read_at(slice, off)
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::FileExt;
                f.seek_read(slice, off)
            }
        };

        // Prefer direct/unbuffered I/O on large sector-aligned reads (such as 8 MiB carving
        // windows) with automatic fallback to buffered I/O when unsupported (e.g. tmpfs).
        if let Some(ref df) = self.direct_file
            && !self.direct_disabled.load(Ordering::Relaxed)
            && max_len >= 64 * 1024
        {
            let sec = u64::from(self.sector_size.max(512));
            let align = usize::try_from(sec.max(4096)).unwrap_or(4096);
            if offset.is_multiple_of(sec)
                && (max_len as u64).is_multiple_of(sec)
                && (buf.as_ptr() as usize).is_multiple_of(align)
            {
                match file_read(df, offset, &mut buf[..max_len]) {
                    Ok(n) => return Ok(n),
                    Err(err) => {
                        if is_direct_io_unsupported_error(&err) {
                            self.direct_disabled.store(true, Ordering::Relaxed);
                        } else {
                            return Err(err);
                        }
                    }
                }
            }
        }

        let raw_read = |off: u64, slice: &mut [u8]| file_read(file, off, slice);

        if self.is_raw_device {
            if let Ok(mut bounce) = self.bounce_buf.lock() {
                read_at_sector_aligned_with_buf(
                    self.sector_size,
                    self.size_bytes,
                    offset,
                    buf,
                    &mut bounce,
                    raw_read,
                )
            } else {
                read_at_sector_aligned(self.sector_size, self.size_bytes, offset, buf, raw_read)
            }
        } else {
            raw_read(offset, &mut buf[..max_len])
        }
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.size_bytes)
    }
}

/// In-memory byte buffer implementing [`ReadAt`] (ideal for unit & synthetic disk image tests).
#[derive(Debug, Clone)]
pub struct MemorySource {
    data: Arc<[u8]>,
}

impl MemorySource {
    /// Creates a [`MemorySource`] from a byte vector.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            data: Arc::from(bytes),
        }
    }
}

impl ReadAt for MemorySource {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let avail = self.data.len() - start;
        let to_copy = avail.min(buf.len());
        buf[..to_copy].copy_from_slice(&self.data[start..start + to_copy]);
        Ok(to_copy)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.data.len() as u64)
    }
}

/// Virtual read-only window over an underlying [`ReadAt`] source, strictly clamped to
/// `[offset, offset + length)` using checked arithmetic.
#[derive(Clone)]
pub struct SliceReadAt {
    inner: Arc<dyn ReadAt>,
    offset: u64,
    length: u64,
}

impl std::fmt::Debug for SliceReadAt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SliceReadAt")
            .field("offset", &self.offset)
            .field("length", &self.length)
            .finish()
    }
}

impl SliceReadAt {
    /// Creates a bounded [`SliceReadAt`] covering `[offset, offset + length)` of `inner`,
    /// returning [`std::io::ErrorKind::InvalidInput`] if the slice overflows or exceeds `inner.len()`.
    pub fn new(inner: Arc<dyn ReadAt>, offset: u64, length: u64) -> std::io::Result<Self> {
        let end = offset.checked_add(length).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "partition slice offset + length overflows u64",
            )
        })?;
        let inner_len = inner.len()?;
        if end > inner_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("partition slice [{offset}..{end}) exceeds source length {inner_len}"),
            ));
        }
        Ok(Self {
            inner,
            offset,
            length,
        })
    }

    /// Returns the starting byte offset of this slice within the underlying source.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }
}

impl ReadAt for SliceReadAt {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if pos >= self.length || buf.is_empty() {
            return Ok(0);
        }
        let avail = self.length - pos;
        let to_read = usize::try_from(avail.min(buf.len() as u64)).unwrap_or(buf.len());
        let abs_pos = self.offset.checked_add(pos).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "slice read position overflows u64",
            )
        })?;
        self.inner.read_at(abs_pos, &mut buf[..to_read])
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.length)
    }
}

/// Sector-aligned buffered reader over any [`ReadAt`] source.
pub struct SourceReader<'a> {
    source: &'a dyn ReadAt,
    sector_size: u64,
    total_bytes: u64,
    cache_start: u64,
    cache_data: Vec<u8>,
    /// Per-sector readability bitmap for the cached window; empty means all bytes in
    /// `cache_data` were read cleanly without errors.
    cache_sector_ok: Vec<bool>,
}

impl<'a> SourceReader<'a> {
    /// Creates a new [`SourceReader`] with sector alignment clamped to `512..=65536`.
    pub fn new(source: &'a dyn ReadAt, sector_size: u32) -> std::io::Result<Self> {
        let total_bytes = source.len()?;
        let aligned_sec = u64::from(sector_size.clamp(512, MAX_SECTOR_SIZE));
        Ok(Self {
            source,
            sector_size: aligned_sec,
            total_bytes,
            cache_start: 0,
            cache_data: Vec::new(),
            cache_sector_ok: Vec::new(),
        })
    }

    /// Total source length in bytes.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Sector size in bytes.
    #[must_use]
    pub const fn sector_size(&self) -> u64 {
        self.sector_size
    }

    /// Reads bytes at `offset` into `out`, using the 1 MiB sector-aligned cache when possible.
    pub fn read_at(&mut self, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
        self.read_at_bounded(offset, out, self.total_bytes)
    }

    fn sectors_all_ok(&self, offset: u64, len: usize) -> bool {
        if self.cache_sector_ok.is_empty() {
            return true;
        }
        if len == 0 {
            return true;
        }
        let sec = self.sector_size;
        let rel_start = offset.saturating_sub(self.cache_start);
        let rel_end = rel_start.saturating_add(len as u64);
        let first_sec = usize::try_from(rel_start / sec).unwrap_or(usize::MAX);
        let last_sec = usize::try_from((rel_end - 1) / sec).unwrap_or(usize::MAX);
        if last_sec >= self.cache_sector_ok.len() {
            return false;
        }
        self.cache_sector_ok[first_sec..=last_sec]
            .iter()
            .all(|&ok| ok)
    }

    fn cached_good_slice(&self, offset: u64, len: usize) -> Option<&[u8]> {
        if self.cache_data.is_empty() || len == 0 {
            return None;
        }
        let cache_end = self
            .cache_start
            .saturating_add(self.cache_data.len() as u64);
        if offset < self.cache_start || offset.saturating_add(len as u64) > cache_end {
            return None;
        }
        if !self.sectors_all_ok(offset, len) {
            return None;
        }
        let local_start = usize::try_from(offset - self.cache_start).ok()?;
        Some(&self.cache_data[local_start..local_start + len])
    }

    fn is_cached_bad_range(&self, offset: u64, len: usize) -> bool {
        if self.cache_data.is_empty() || self.cache_sector_ok.is_empty() || len == 0 {
            return false;
        }
        let cache_end = self
            .cache_start
            .saturating_add(self.cache_data.len() as u64);
        if offset < self.cache_start || offset.saturating_add(len as u64) > cache_end {
            return false;
        }
        !self.sectors_all_ok(offset, len)
    }

    fn fill_window_subdivided(&mut self, aligned_start: u64, window_len: usize) {
        let sec = usize::try_from(self.sector_size).unwrap_or(512).max(1);
        let num_sectors = window_len.div_ceil(sec);
        self.cache_start = aligned_start;
        self.cache_data.resize(window_len, 0);
        self.cache_sector_ok.clear();
        self.cache_sector_ok.resize(num_sectors, false);

        let mut work = vec![(0usize, window_len)];
        while let Some((rel, len)) = work.pop() {
            if len == 0 {
                continue;
            }
            let abs_off = aligned_start.saturating_add(rel as u64);
            match self
                .source
                .read_exact_or_eof(abs_off, &mut self.cache_data[rel..rel + len])
            {
                Ok(got) if got == len => {
                    let first = rel / sec;
                    let last_excl = (rel + len).div_ceil(sec).min(num_sectors);
                    for flag in &mut self.cache_sector_ok[first..last_excl] {
                        *flag = true;
                    }
                }
                Ok(got) => {
                    let first = rel / sec;
                    let full_secs_end = (rel + got) / sec;
                    if full_secs_end > first {
                        let clamped = full_secs_end.min(num_sectors);
                        for flag in &mut self.cache_sector_ok[first..clamped] {
                            *flag = true;
                        }
                    }
                    self.cache_data[rel + got..rel + len].fill(0);
                }
                Err(_) => {
                    if len <= sec {
                        self.cache_data[rel..rel + len].fill(0);
                    } else {
                        let mid_secs = (len / sec) / 2;
                        let split = (mid_secs.max(1)) * sec;
                        if split < len {
                            work.push((rel + split, len - split));
                            work.push((rel, split));
                        } else {
                            self.cache_data[rel..rel + len].fill(0);
                        }
                    }
                }
            }
        }
    }

    fn read_at_bounded(
        &mut self,
        offset: u64,
        out: &mut [u8],
        hard_end: u64,
    ) -> std::io::Result<usize> {
        let effective_end = hard_end.min(self.total_bytes);
        if offset >= effective_end || out.is_empty() {
            return Ok(0);
        }

        let target_len =
            usize::try_from((effective_end - offset).min(out.len() as u64)).unwrap_or(out.len());

        // Fast path: hit inside cached window.
        let cache_end = self
            .cache_start
            .saturating_add(self.cache_data.len() as u64);
        if !self.cache_data.is_empty()
            && offset >= self.cache_start
            && offset.saturating_add(target_len as u64) <= cache_end
        {
            if !self.sectors_all_ok(offset, target_len) {
                return Err(std::io::Error::other("cached unreadable sector in range"));
            }
            let local_start = usize::try_from(offset - self.cache_start).unwrap_or(0);
            out[..target_len]
                .copy_from_slice(&self.cache_data[local_start..local_start + target_len]);
            return Ok(target_len);
        }

        // Large uncached read bypasses cache window.
        if target_len > CACHE_WINDOW_BYTES {
            return self
                .source
                .read_exact_or_eof(offset, &mut out[..target_len]);
        }

        // Populate 1 MiB sector-aligned cache window starting at sector boundary <= offset.
        let aligned_start = (offset / self.sector_size) * self.sector_size;
        let window_len =
            usize::try_from((effective_end - aligned_start).min(CACHE_WINDOW_BYTES as u64))
                .unwrap_or(CACHE_WINDOW_BYTES);
        self.cache_data.clear();
        self.cache_sector_ok.clear();
        self.cache_data.resize(window_len, 0);

        match self
            .source
            .read_exact_or_eof(aligned_start, &mut self.cache_data)
        {
            Ok(filled) => {
                self.cache_data.truncate(filled);
                self.cache_start = aligned_start;
            }
            Err(_) => {
                self.fill_window_subdivided(aligned_start, window_len);
            }
        }

        let new_end = self
            .cache_start
            .saturating_add(self.cache_data.len() as u64);
        if offset >= self.cache_start && offset < new_end {
            let local_start = usize::try_from(offset - self.cache_start).unwrap_or(0);
            let avail = self.cache_data.len().saturating_sub(local_start);
            let copy_len = avail.min(target_len);
            if !self.sectors_all_ok(offset, copy_len) {
                return Err(std::io::Error::other("unreadable sector in range"));
            }
            out[..copy_len].copy_from_slice(&self.cache_data[local_start..local_start + copy_len]);
            Ok(copy_len)
        } else {
            Ok(0)
        }
    }
}

/// Resilient sector-subdividing reader that tracks unreadable bad byte ranges in a `BTreeMap`
/// and zero-fills damaged sectors instead of aborting scans or disk imaging.
pub struct ResilientReader<'a> {
    inner: SourceReader<'a>,
    bad_ranges: BTreeMap<u64, u64>,
}

impl<'a> ResilientReader<'a> {
    /// Creates a new [`ResilientReader`] over `source`.
    pub fn new(source: &'a dyn ReadAt, sector_size: u32) -> std::io::Result<Self> {
        Ok(Self {
            inner: SourceReader::new(source, sector_size)?,
            bad_ranges: BTreeMap::new(),
        })
    }

    /// Total source length in bytes.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.inner.total_bytes()
    }

    /// Sector size in bytes.
    #[must_use]
    pub const fn sector_size(&self) -> u64 {
        self.inner.sector_size()
    }

    /// Reads up to `buf.len()` bytes starting at `offset`, strictly bounded by `area_end` so
    /// sector-level error retries never cross into adjacent allocated areas.
    ///
    /// Returns `(bytes_processed, any_unreadable_sectors)`.
    pub fn read_span(
        &mut self,
        offset: u64,
        buf: &mut [u8],
        area_end: u64,
    ) -> Result<(usize, bool), RecoveryError> {
        let hard_end = area_end.min(self.inner.total_bytes());
        if offset >= hard_end || buf.is_empty() {
            return Ok((0, false));
        }

        let target_len =
            usize::try_from((hard_end - offset).min(buf.len() as u64)).unwrap_or(buf.len());
        let slice = &mut buf[..target_len];

        match self.inner.read_at_bounded(offset, slice, hard_end) {
            Ok(n) if n == target_len => Ok((n, false)),
            Ok(n) if n > 0 && offset.saturating_add(n as u64) >= hard_end => Ok((n, false)),
            Ok(n) => Ok((n, false)),
            Err(_) => {
                // Retry sector-by-sector within [offset..offset + target_len], zero-filling failures.
                let sec = self.inner.sector_size();
                let mut pos = 0usize;
                let mut had_error = false;
                while pos < target_len {
                    let cur_off = offset.saturating_add(pos as u64);
                    let next_sec_boundary = ((cur_off / sec) + 1).saturating_mul(sec);
                    let chunk_end_off =
                        next_sec_boundary.min(offset.saturating_add(target_len as u64));
                    let chunk_len = usize::try_from(chunk_end_off - cur_off).unwrap_or(1);
                    let chunk = &mut slice[pos..pos + chunk_len];

                    if let Some(cached) = self.inner.cached_good_slice(cur_off, chunk_len) {
                        chunk.copy_from_slice(cached);
                    } else if self.inner.is_cached_bad_range(cur_off, chunk_len) {
                        chunk.fill(0);
                        had_error = true;
                        self.record_bad_range(cur_off, chunk_len as u64);
                    } else {
                        match self.inner.source.read_exact_or_eof(cur_off, chunk) {
                            Ok(n) if n == chunk_len => {}
                            _ => {
                                chunk.fill(0);
                                had_error = true;
                                self.record_bad_range(cur_off, chunk_len as u64);
                            }
                        }
                    }
                    pos += chunk_len;
                }
                Ok((target_len, had_error))
            }
        }
    }

    fn record_bad_range(&mut self, start: u64, len: u64) {
        if len == 0 || self.bad_ranges.len() >= MAX_BAD_RANGES {
            return;
        }
        let mut new_start = start;
        let mut new_end = start.saturating_add(len);

        // Coalesce with preceding range if overlapping or contiguous.
        if let Some((&prev_start, &prev_len)) = self.bad_ranges.range(..=new_start).next_back() {
            let prev_end = prev_start.saturating_add(prev_len);
            if prev_end >= new_start {
                new_start = prev_start;
                new_end = new_end.max(prev_end);
                self.bad_ranges.remove(&prev_start);
            }
        }

        // Coalesce any following overlapping ranges.
        let to_merge: Vec<(u64, u64)> = self
            .bad_ranges
            .range(new_start..=new_end)
            .map(|(&s, &l)| (s, l))
            .collect();
        for (s, l) in to_merge {
            new_end = new_end.max(s.saturating_add(l));
            self.bad_ranges.remove(&s);
        }

        self.bad_ranges.insert(new_start, new_end - new_start);
    }

    /// Returns `true` if `[start, start + len)` intersects any recorded unreadable bad-sector range.
    #[must_use]
    pub fn overlaps_bad_range(&self, start: u64, len: u64) -> bool {
        if len == 0 || self.bad_ranges.is_empty() {
            return false;
        }
        let end = start.saturating_add(len);
        if let Some((&prev_s, &prev_l)) = self.bad_ranges.range(..end).next_back()
            && prev_s.saturating_add(prev_l) > start
        {
            return true;
        }
        false
    }

    /// Returns the number of coalesced bad-sector ranges currently recorded in O(1) time.
    #[must_use]
    pub fn bad_range_count(&self) -> usize {
        self.bad_ranges.len()
    }

    /// Returns only the coalesced unreadable extents intersecting `range` via `BTreeMap::range`.
    #[must_use]
    pub fn bad_ranges_in(&self, range: std::ops::Range<u64>) -> Vec<Extent> {
        if range.start >= range.end || self.bad_ranges.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some((&prev_s, &prev_l)) = self.bad_ranges.range(..range.start).next_back()
            && prev_s.saturating_add(prev_l) > range.start
        {
            out.push(Extent {
                offset: prev_s,
                length: prev_l,
            });
        }
        for (&offset, &length) in self.bad_ranges.range(range.start..range.end) {
            out.push(Extent { offset, length });
        }
        out
    }

    /// Returns all coalesced unreadable extents recorded so far.
    #[must_use]
    pub fn bad_extents(&self) -> Vec<Extent> {
        self.bad_ranges
            .iter()
            .map(|(&offset, &length)| Extent { offset, length })
            .collect()
    }
}

/// Creates or resumes a byte-to-byte raw `.img` disk image with a persistent JSON `.map` file.
///
/// Enforces the Different-Volume Destination Guard (`SameDrive` is rejected outright; `Unknown`
/// requires `allow_unknown_destination == true`), opens `source_path` strictly read-only,
/// supports cancellation via `CancellationToken`, and zero-fills unreadable bad sectors while
/// recording them as [`DiskImageRangeState::Unreadable`].
pub fn create_disk_image<F>(
    source_path: &Path,
    image_path: &Path,
    map_path: &Path,
    allow_unknown_destination: bool,
    cancel: &CancellationToken,
    on_progress: F,
) -> Result<DiskImageSummary, RecoveryError>
where
    F: FnMut(DiskImageProgress),
{
    let dest_dir = image_path
        .parent()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: image_path.to_path_buf(),
            reason: "image path has no parent directory".to_string(),
        })?;
    let _ = validate_safe_restore_target(image_path, &[])?;
    let _ = validate_safe_restore_target(map_path, &[])?;

    match check_destination(source_path, dest_dir) {
        DestinationCheck::Separate => {}
        DestinationCheck::SameDrive { reason } => {
            return Err(RecoveryError::SameDriveDestination {
                source_path: source_path.to_path_buf(),
                dest: dest_dir.to_path_buf(),
                reason,
            });
        }
        DestinationCheck::Unknown { reason } => {
            if !allow_unknown_destination {
                return Err(RecoveryError::UnknownDestination {
                    source_path: source_path.to_path_buf(),
                    dest: dest_dir.to_path_buf(),
                    reason,
                });
            }
        }
    }

    let source = SourceFile::open(source_path)?;
    let sector_size = source.sector_size();
    create_disk_image_from_reader(
        &source,
        sector_size,
        source_path,
        image_path,
        map_path,
        cancel,
        on_progress,
    )
}

/// Creates or resumes a byte-to-byte raw `.img` disk image from any [`ReadAt`] source
/// (assuming destination safety checks have already been performed).
pub fn create_disk_image_from_reader<F>(
    source: &dyn ReadAt,
    sector_size: u32,
    source_path: &Path,
    image_path: &Path,
    map_path: &Path,
    cancel: &CancellationToken,
    mut on_progress: F,
) -> Result<DiskImageSummary, RecoveryError>
where
    F: FnMut(DiskImageProgress),
{
    let dest_dir = image_path
        .parent()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: image_path.to_path_buf(),
            reason: "image path has no parent directory".to_string(),
        })?;
    let total_bytes = source.len()?;

    let mut map = if map_path.is_file() {
        let raw = read_map_file_bounded(map_path)?;
        let loaded: DiskImageMap = serde_json::from_str(&raw)?;
        if loaded.total_bytes != total_bytes {
            return Err(RecoveryError::InvalidImageMap(format!(
                "map total_bytes {} != source total_bytes {}",
                loaded.total_bytes, total_bytes
            )));
        }
        loaded
    } else {
        let initial_ranges = if total_bytes == 0 {
            Vec::new()
        } else {
            vec![DiskImageMapRange {
                offset: 0,
                length: total_bytes,
                state: DiskImageRangeState::Pending,
            }]
        };
        DiskImageMap {
            version: 1,
            source_path: source_path.to_path_buf(),
            image_path: image_path.to_path_buf(),
            total_bytes,
            sector_size,
            block_size: DEFAULT_IMAGE_BLOCK_SIZE,
            ranges: initial_ranges,
        }
    };

    let safe_dest_dir = canonicalize_safe_restore_prefix(dest_dir)?;
    create_dir_all_nofollow(&safe_dest_dir)?;
    let mut out_file = open_image_output_nofollow(image_path)?;
    if out_file.metadata()?.len() < total_bytes {
        out_file.set_len(total_bytes)?;
    }

    let mut resilient = ResilientReader::new(source, sector_size)?;
    let min_block_size = u64::from(sector_size.max(512));
    let block_size = map.block_size.clamp(min_block_size, MAX_IMAGE_BLOCK_SIZE);
    map.block_size = block_size;
    let mut buf = vec![0u8; block_size as usize];

    let mut new_ranges: Vec<DiskImageMapRange> = Vec::with_capacity(map.ranges.len() + 16);
    let mut bytes_done = map
        .ranges
        .iter()
        .filter(|r| r.state != DiskImageRangeState::Pending)
        .map(|r| r.length)
        .sum::<u64>();
    let mut bytes_unreadable = map
        .ranges
        .iter()
        .filter(|r| r.state == DiskImageRangeState::Unreadable)
        .map(|r| r.length)
        .sum::<u64>();

    let mut cancelled = false;
    let mut unexpected_eof = false;
    let mut last_checkpoint = std::time::Instant::now();

    for idx in 0..map.ranges.len() {
        let range = map.ranges[idx].clone();
        if range.state != DiskImageRangeState::Pending {
            push_coalesced_range(&mut new_ranges, range);
            continue;
        }

        let range_end = range.offset.saturating_add(range.length);
        let mut cursor = range.offset;

        while cursor < range_end {
            if cancel.is_cancelled() {
                cancelled = true;
                append_pending_tail(&mut new_ranges, cursor, range_end, &map.ranges[idx + 1..]);
                break;
            }

            let step = usize::try_from((range_end - cursor).min(block_size)).unwrap_or(buf.len());
            let (read_n, had_bad) = match resilient.read_span(cursor, &mut buf[..step], range_end) {
                Ok(res) => res,
                Err(err) => {
                    checkpoint_on_error(
                        &mut out_file,
                        map_path,
                        &map,
                        &new_ranges,
                        cursor,
                        range_end,
                        &map.ranges[idx + 1..],
                    );
                    return Err(err);
                }
            };
            if read_n == 0 {
                unexpected_eof = true;
                append_pending_tail(&mut new_ranges, cursor, range_end, &map.ranges[idx + 1..]);
                break;
            }

            if let Err(err) = out_file
                .seek(SeekFrom::Start(cursor))
                .and_then(|_| out_file.write_all(&buf[..read_n]))
            {
                checkpoint_on_error(
                    &mut out_file,
                    map_path,
                    &map,
                    &new_ranges,
                    cursor,
                    range_end,
                    &map.ranges[idx + 1..],
                );
                return Err(err.into());
            }

            if !had_bad {
                push_coalesced_range(
                    &mut new_ranges,
                    DiskImageMapRange {
                        offset: cursor,
                        length: read_n as u64,
                        state: DiskImageRangeState::Finished,
                    },
                );
                bytes_done = bytes_done.saturating_add(read_n as u64);
            } else {
                let local_bad =
                    resilient.bad_ranges_in(cursor..cursor.saturating_add(read_n as u64));
                append_split_ranges(
                    &mut new_ranges,
                    cursor,
                    read_n as u64,
                    &local_bad,
                    &mut bytes_done,
                    &mut bytes_unreadable,
                );
            }

            cursor = cursor.saturating_add(read_n as u64);

            on_progress(DiskImageProgress {
                bytes_done,
                bytes_unreadable,
                total_bytes,
                current_offset: cursor,
            });

            if last_checkpoint.elapsed() >= MAP_CHECKPOINT_INTERVAL {
                write_map_checkpoint(
                    map_path,
                    &map,
                    &new_ranges,
                    cursor,
                    range_end,
                    &map.ranges[idx + 1..],
                )?;
                last_checkpoint = std::time::Instant::now();
            }
        }

        if cancelled || unexpected_eof {
            break;
        }
    }

    out_file.flush()?;
    out_file.sync_all()?;
    map.ranges = new_ranges;
    let map_json = serde_json::to_vec(&map)?;
    write_state_file_atomic(map_path, &map_json)?;

    let bytes_written = map
        .ranges
        .iter()
        .filter(|r| r.state == DiskImageRangeState::Finished)
        .map(|r| r.length)
        .sum::<u64>();
    let bytes_unreadable_total = map
        .ranges
        .iter()
        .filter(|r| r.state == DiskImageRangeState::Unreadable)
        .map(|r| r.length)
        .sum::<u64>();
    let bad_ranges: Vec<Extent> = map
        .ranges
        .iter()
        .filter(|r| r.state == DiskImageRangeState::Unreadable)
        .map(|r| Extent {
            offset: r.offset,
            length: r.length,
        })
        .collect();
    let completed = !cancelled
        && !unexpected_eof
        && !map
            .ranges
            .iter()
            .any(|r| r.state == DiskImageRangeState::Pending);

    Ok(DiskImageSummary {
        source_path: source_path.to_path_buf(),
        image_path: image_path.to_path_buf(),
        map_path: map_path.to_path_buf(),
        total_bytes,
        bytes_written,
        bytes_unreadable: bytes_unreadable_total,
        bad_ranges,
        completed,
        cancelled,
    })
}

fn append_pending_tail(
    ranges: &mut Vec<DiskImageMapRange>,
    cursor: u64,
    range_end: u64,
    remaining_ranges: &[DiskImageMapRange],
) {
    if cursor < range_end {
        push_coalesced_range(
            ranges,
            DiskImageMapRange {
                offset: cursor,
                length: range_end - cursor,
                state: DiskImageRangeState::Pending,
            },
        );
    }
    for rem in remaining_ranges {
        push_coalesced_range(ranges, rem.clone());
    }
}

fn checkpoint_on_error(
    out_file: &mut File,
    map_path: &Path,
    map_template: &DiskImageMap,
    processed_ranges: &[DiskImageMapRange],
    cursor: u64,
    range_end: u64,
    remaining_ranges: &[DiskImageMapRange],
) {
    if let Err(flush_err) = out_file.flush() {
        tracing::warn!(error = %flush_err, "failed to flush image output before error exit");
    }
    if let Err(cp_err) = write_map_checkpoint(
        map_path,
        map_template,
        processed_ranges,
        cursor,
        range_end,
        remaining_ranges,
    ) {
        tracing::warn!(error = %cp_err, "failed to persist image map checkpoint on error");
    }
}

fn write_map_checkpoint(
    map_path: &Path,
    map_template: &DiskImageMap,
    processed_ranges: &[DiskImageMapRange],
    cursor: u64,
    range_end: u64,
    remaining_ranges: &[DiskImageMapRange],
) -> Result<(), RecoveryError> {
    let mut snapshot = map_template.clone();
    snapshot.ranges = processed_ranges.to_vec();
    append_pending_tail(&mut snapshot.ranges, cursor, range_end, remaining_ranges);
    let json = serde_json::to_vec(&snapshot)?;
    write_state_file_atomic(map_path, &json)
}

fn push_coalesced_range(ranges: &mut Vec<DiskImageMapRange>, next: DiskImageMapRange) {
    if next.length == 0 {
        return;
    }
    if let Some(last) = ranges.last_mut()
        && last.state == next.state
        && last.offset.saturating_add(last.length) == next.offset
    {
        last.length = last.length.saturating_add(next.length);
        return;
    }
    ranges.push(next);
}

fn append_split_ranges(
    ranges: &mut Vec<DiskImageMapRange>,
    start: u64,
    len: u64,
    bad_extents: &[Extent],
    bytes_done: &mut u64,
    bytes_unreadable: &mut u64,
) {
    let end = start.saturating_add(len);
    let mut pos = start;
    for bad in bad_extents {
        let bad_end = bad.offset.saturating_add(bad.length);
        if bad_end <= pos || bad.offset >= end {
            continue;
        }
        if bad.offset > pos {
            let good_len = bad.offset - pos;
            push_coalesced_range(
                ranges,
                DiskImageMapRange {
                    offset: pos,
                    length: good_len,
                    state: DiskImageRangeState::Finished,
                },
            );
            *bytes_done = bytes_done.saturating_add(good_len);
            pos = bad.offset;
        }
        let overlap_end = bad_end.min(end);
        let bad_len = overlap_end - pos;
        push_coalesced_range(
            ranges,
            DiskImageMapRange {
                offset: pos,
                length: bad_len,
                state: DiskImageRangeState::Unreadable,
            },
        );
        *bytes_done = bytes_done.saturating_add(bad_len);
        *bytes_unreadable = bytes_unreadable.saturating_add(bad_len);
        pos = overlap_end;
    }
    if pos < end {
        let good_len = end - pos;
        push_coalesced_range(
            ranges,
            DiskImageMapRange {
                offset: pos,
                length: good_len,
                state: DiskImageRangeState::Finished,
            },
        );
        *bytes_done = bytes_done.saturating_add(good_len);
    }
}

/// Reads an exact multi-extent byte stream (for previewing or exporting fragmented files).
pub fn read_extents_with_cap(
    source: &dyn ReadAt,
    extents: &[Extent],
    total_size: u64,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), RecoveryError> {
    let target = usize::try_from(total_size.min(max_bytes as u64)).unwrap_or(max_bytes);
    let truncated = total_size > max_bytes as u64;
    let mut out = Vec::with_capacity(target);
    let mut remaining = target;

    for ext in extents {
        if remaining == 0 {
            break;
        }
        let to_read = usize::try_from(ext.length.min(remaining as u64)).unwrap_or(remaining);
        let start_len = out.len();
        out.resize(start_len + to_read, 0);
        if ext.is_sparse() {
            remaining = remaining.saturating_sub(to_read);
            continue;
        }
        let got = source.read_exact_or_eof(ext.offset, &mut out[start_len..start_len + to_read])?;
        out.truncate(start_len + got);
        remaining = remaining.saturating_sub(got);
        if got < to_read {
            break;
        }
    }

    Ok((out, truncated))
}

/// Streams multi-extent file payload directly into `writer` (bounded to `total_size`).
/// Streams `total_size` bytes from `extents` in `source` into `writer` using a caller-owned
/// scratch buffer (`buf`) to avoid repeated per-file heap allocations.
pub fn stream_extents_to_writer_with_buf(
    source: &dyn ReadAt,
    extents: &[Extent],
    total_size: u64,
    writer: &mut dyn Write,
    buf: &mut [u8],
) -> Result<u64, RecoveryError> {
    let mut remaining = total_size;
    let mut written = 0u64;
    static ZEROS: [u8; 64 * 1024] = [0u8; 64 * 1024];
    let mut fallback = [0u8; 4096];
    let work_buf: &mut [u8] = if buf.is_empty() { &mut fallback } else { buf };

    for ext in extents {
        if remaining == 0 {
            break;
        }
        if ext.is_sparse() {
            let mut sparse_rem = ext.length.min(remaining);
            while sparse_rem > 0 {
                let step =
                    usize::try_from(sparse_rem.min(ZEROS.len() as u64)).unwrap_or(ZEROS.len());
                writer.write_all(&ZEROS[..step])?;
                sparse_rem = sparse_rem.saturating_sub(step as u64);
                remaining = remaining.saturating_sub(step as u64);
                written = written.saturating_add(step as u64);
            }
            continue;
        }
        let mut off = ext.offset;
        let mut ext_rem = ext.length.min(remaining);
        while ext_rem > 0 {
            let step =
                usize::try_from(ext_rem.min(work_buf.len() as u64)).unwrap_or(work_buf.len());
            let got = source.read_exact_or_eof(off, &mut work_buf[..step])?;
            if got == 0 {
                break;
            }
            writer.write_all(&work_buf[..got])?;
            off = off.saturating_add(got as u64);
            ext_rem = ext_rem.saturating_sub(got as u64);
            remaining = remaining.saturating_sub(got as u64);
            written = written.saturating_add(got as u64);
            if got < step {
                break;
            }
        }
    }

    Ok(written)
}

pub fn stream_extents_to_writer(
    source: &dyn ReadAt,
    extents: &[Extent],
    total_size: u64,
    writer: &mut dyn Write,
) -> Result<u64, RecoveryError> {
    let mut buf = vec![0u8; 64 * 1024];
    stream_extents_to_writer_with_buf(source, extents, total_size, writer, &mut buf)
}

#[allow(dead_code)]
fn _assert_read_impl(_: &dyn Read) {}

fn parse_gnu_u64(token: &str) -> Result<u64, RecoveryError> {
    let trimmed = token.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|err| {
            RecoveryError::InvalidImageMap(format!("invalid hex integer '{trimmed}': {err}"))
        })
    } else {
        trimmed.parse::<u64>().map_err(|err| {
            RecoveryError::InvalidImageMap(format!("invalid integer '{trimmed}': {err}"))
        })
    }
}

/// Parses a GNU `ddrescue` `.mapfile` into a [`DdrescueMapfile`].
///
/// Supports `#` comment lines, `0x`-prefixed hex or decimal offsets/lengths, optional `current_pass`,
/// and status characters (`?`, `*`, `/`, `-`, `+`). Rejects malformed, overlapping, unsorted, or
/// out-of-bounds ranges with [`RecoveryError::InvalidImageMap`].
pub fn parse_gnu_mapfile(
    raw: &str,
    total_bytes: u64,
    sector_size: u32,
) -> Result<DdrescueMapfile, RecoveryError> {
    let mut comments = Vec::new();
    let mut status_line: Option<(u64, DdrescuePhase, u32)> = None;
    let mut ranges: Vec<DdrescueMapRange> = Vec::new();
    let mut prev_end = 0u64;

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let line_no = line_idx + 1;
        let trimmed_start = raw_line.trim_start();
        if trimmed_start.is_empty() {
            continue;
        }
        if trimmed_start.starts_with('#') {
            comments.push(trimmed_start.trim_end().to_string());
            continue;
        }

        // Strip trailing inline comment if present.
        let code_part = match raw_line.find('#') {
            Some(idx) => &raw_line[..idx],
            None => raw_line,
        };
        let tokens: Vec<&str> = code_part.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        if status_line.is_none() {
            if tokens.len() < 2 || tokens.len() > 3 {
                return Err(RecoveryError::InvalidImageMap(format!(
                    "line {line_no}: expected '<current_pos> <current_status> [current_pass]'"
                )));
            }
            let current_pos = parse_gnu_u64(tokens[0])?;
            if current_pos > total_bytes {
                return Err(RecoveryError::InvalidImageMap(format!(
                    "line {line_no}: current_pos {current_pos} exceeds total_bytes {total_bytes}"
                )));
            }
            let mut status_chars = tokens[1].chars();
            let Some(status_ch) = status_chars.next() else {
                return Err(RecoveryError::InvalidImageMap(format!(
                    "line {line_no}: empty current_status"
                )));
            };
            if status_chars.next().is_some() {
                return Err(RecoveryError::InvalidImageMap(format!(
                    "line {line_no}: invalid current_status '{}'",
                    tokens[1]
                )));
            }
            let current_phase = DdrescuePhase::from_gnu_char(status_ch).ok_or_else(|| {
                RecoveryError::InvalidImageMap(format!(
                    "line {line_no}: unknown ddrescue status '{status_ch}'"
                ))
            })?;
            let current_pass = if tokens.len() == 3 {
                tokens[2].parse::<u32>().map_err(|err| {
                    RecoveryError::InvalidImageMap(format!(
                        "line {line_no}: invalid current_pass '{}': {err}",
                        tokens[2]
                    ))
                })?
            } else {
                1
            };
            status_line = Some((current_pos, current_phase, current_pass));
            continue;
        }

        if tokens.len() != 3 {
            return Err(RecoveryError::InvalidImageMap(format!(
                "line {line_no}: expected '<pos> <size> <status>'"
            )));
        }
        let offset = parse_gnu_u64(tokens[0])?;
        let length = parse_gnu_u64(tokens[1])?;
        if length == 0 {
            return Err(RecoveryError::InvalidImageMap(format!(
                "line {line_no}: zero-length mapfile range at {offset}"
            )));
        }
        let end = offset.checked_add(length).ok_or_else(|| {
            RecoveryError::InvalidImageMap(format!(
                "line {line_no}: range offset {offset} + length {length} overflows u64"
            ))
        })?;
        if end > total_bytes {
            return Err(RecoveryError::InvalidImageMap(format!(
                "line {line_no}: range [{offset}..{end}) exceeds total_bytes {total_bytes}"
            )));
        }
        if offset < prev_end {
            return Err(RecoveryError::InvalidImageMap(format!(
                "line {line_no}: overlapping or out-of-order range at {offset} (previous ended at {prev_end})"
            )));
        }
        prev_end = end;

        let mut st_chars = tokens[2].chars();
        let Some(st_ch) = st_chars.next() else {
            return Err(RecoveryError::InvalidImageMap(format!(
                "line {line_no}: empty range status"
            )));
        };
        if st_chars.next().is_some() {
            return Err(RecoveryError::InvalidImageMap(format!(
                "line {line_no}: invalid range status '{}'",
                tokens[2]
            )));
        }
        let status = DdrescueRangeStatus::from_gnu_char(st_ch).ok_or_else(|| {
            RecoveryError::InvalidImageMap(format!(
                "line {line_no}: unknown range status '{st_ch}'"
            ))
        })?;

        ranges.push(DdrescueMapRange {
            offset,
            length,
            status,
        });
    }

    let Some((current_pos, current_phase, current_pass)) = status_line else {
        return Err(RecoveryError::InvalidImageMap(
            "mapfile missing current_pos/status line".to_string(),
        ));
    };

    if total_bytes > 0 && ranges.is_empty() {
        return Err(RecoveryError::InvalidImageMap(
            "mapfile contains no domain ranges for non-empty source".to_string(),
        ));
    }

    Ok(DdrescueMapfile {
        current_pos,
        current_phase,
        current_pass,
        total_bytes,
        sector_size,
        ranges,
        comments,
    })
}

/// Formats a [`DdrescueMapfile`] into GNU `ddrescue`-compatible `.mapfile` text.
#[must_use]
pub fn format_gnu_mapfile(map: &DdrescueMapfile) -> String {
    let mut out = String::new();
    if map.comments.is_empty() {
        out.push_str("# Mapfile. Created by Broomie ddrescue engine.\n");
    } else {
        for comment in &map.comments {
            let trimmed = comment.trim_end();
            if trimmed.starts_with('#') {
                out.push_str(trimmed);
            } else {
                out.push_str("# ");
                out.push_str(trimmed);
            }
            out.push('\n');
        }
    }

    out.push_str(&format!(
        "0x{:08X}     {}        {}\n",
        map.current_pos,
        map.current_phase.to_gnu_char(),
        map.current_pass
    ));

    for r in &map.ranges {
        out.push_str(&format!(
            "0x{:08X}  0x{:08X}  {}\n",
            r.offset,
            r.length,
            r.status.to_gnu_char()
        ));
    }
    out
}

/// Projects [`DdrescueMapfile`] ranges proportionally into `num_bins.clamp(1, 256)` bins,
/// preserving exact byte sums per bin (`good + bad + non_trimmed + non_scraped + untried == bin.length`).
#[must_use]
pub fn build_bad_sector_heatmap(map: &DdrescueMapfile, num_bins: usize) -> BadSectorHeatmap {
    let bin_count = num_bins.clamp(1, 256);
    let total = map.total_bytes;
    let mut bins = Vec::with_capacity(bin_count);

    for i in 0..bin_count {
        let start_offset = ((u128::from(i as u64) * u128::from(total)) / bin_count as u128) as u64;
        let end_offset =
            ((u128::from((i + 1) as u64) * u128::from(total)) / bin_count as u128) as u64;
        bins.push(HeatmapBin {
            index: i,
            start_offset,
            length: end_offset.saturating_sub(start_offset),
            good_bytes: 0,
            bad_bytes: 0,
            non_trimmed_bytes: 0,
            non_scraped_bytes: 0,
            untried_bytes: 0,
        });
    }

    if total > 0 {
        let mut bin_idx = 0usize;
        for range in &map.ranges {
            let r_start = range.offset;
            let r_end = range.offset.saturating_add(range.length).min(total);
            if r_start >= r_end {
                continue;
            }
            while bin_idx < bins.len()
                && bins[bin_idx]
                    .start_offset
                    .saturating_add(bins[bin_idx].length)
                    <= r_start
            {
                bin_idx += 1;
            }
            let mut scan_idx = bin_idx;
            while scan_idx < bins.len() {
                let b = &mut bins[scan_idx];
                let b_start = b.start_offset;
                let b_end = b_start.saturating_add(b.length);
                if b_start >= r_end {
                    break;
                }
                let ov_start = b_start.max(r_start);
                let ov_end = b_end.min(r_end);
                if ov_end > ov_start {
                    let delta = ov_end - ov_start;
                    match range.status {
                        DdrescueRangeStatus::Finished => b.good_bytes += delta,
                        DdrescueRangeStatus::BadSector => b.bad_bytes += delta,
                        DdrescueRangeStatus::NonTrimmed => b.non_trimmed_bytes += delta,
                        DdrescueRangeStatus::NonScraped => b.non_scraped_bytes += delta,
                        DdrescueRangeStatus::NonTried => b.untried_bytes += delta,
                    }
                }
                if b_end <= r_end {
                    scan_idx += 1;
                } else {
                    break;
                }
            }
        }

        // Guarantee exact byte-sum accounting even if caller supplied a gapped mapfile.
        for b in &mut bins {
            let accounted = b
                .good_bytes
                .saturating_add(b.bad_bytes)
                .saturating_add(b.non_trimmed_bytes)
                .saturating_add(b.non_scraped_bytes)
                .saturating_add(b.untried_bytes);
            if accounted < b.length {
                b.untried_bytes = b.untried_bytes.saturating_add(b.length - accounted);
            }
        }
    }

    BadSectorHeatmap {
        total_bytes: total,
        bins,
    }
}

/// Internal range table backed by a coalesced `BTreeMap<start_offset, (length, status)>`.
struct DdrescueRangeTable {
    total_bytes: u64,
    ranges: BTreeMap<u64, (u64, DdrescueRangeStatus)>,
    rescued: u64,
    non_tried: u64,
    non_trimmed: u64,
    non_scraped: u64,
    bad: u64,
}

impl DdrescueRangeTable {
    fn from_mapfile(map: &DdrescueMapfile) -> Self {
        let mut table = Self {
            total_bytes: map.total_bytes,
            ranges: BTreeMap::new(),
            rescued: 0,
            non_tried: 0,
            non_trimmed: 0,
            non_scraped: 0,
            bad: 0,
        };
        let mut cursor = 0u64;
        for r in &map.ranges {
            if r.offset > cursor {
                table.insert_coalesced(cursor, r.offset - cursor, DdrescueRangeStatus::NonTried);
            }
            let r_end = r.offset.saturating_add(r.length).min(map.total_bytes);
            if r_end > r.offset {
                table.insert_coalesced(r.offset, r_end - r.offset, r.status);
                cursor = r_end;
            }
        }
        if cursor < map.total_bytes {
            table.insert_coalesced(
                cursor,
                map.total_bytes - cursor,
                DdrescueRangeStatus::NonTried,
            );
        }
        table
    }

    fn adjust_counter(&mut self, status: DdrescueRangeStatus, delta: i128) {
        let target = match status {
            DdrescueRangeStatus::Finished => &mut self.rescued,
            DdrescueRangeStatus::NonTried => &mut self.non_tried,
            DdrescueRangeStatus::NonTrimmed => &mut self.non_trimmed,
            DdrescueRangeStatus::NonScraped => &mut self.non_scraped,
            DdrescueRangeStatus::BadSector => &mut self.bad,
        };
        if delta >= 0 {
            *target = target.saturating_add(delta as u64);
        } else {
            *target = target.saturating_sub(delta.unsigned_abs() as u64);
        }
    }

    fn insert_coalesced(&mut self, mut offset: u64, mut length: u64, status: DdrescueRangeStatus) {
        if length == 0 {
            return;
        }
        self.adjust_counter(status, i128::from(length));

        if let Some((&prev_off, &(prev_len, prev_st))) = self.ranges.range(..offset).next_back()
            && prev_st == status
            && prev_off.saturating_add(prev_len) == offset
        {
            self.ranges.remove(&prev_off);
            offset = prev_off;
            length = length.saturating_add(prev_len);
        }

        let end = offset.saturating_add(length);
        if let Some((&next_off, &(next_len, next_st))) = self.ranges.range(end..).next()
            && next_st == status
            && next_off == end
        {
            self.ranges.remove(&next_off);
            length = length.saturating_add(next_len);
        }

        self.ranges.insert(offset, (length, status));
    }

    fn set_status(&mut self, offset: u64, length: u64, new_status: DdrescueRangeStatus) {
        if length == 0 || offset >= self.total_bytes {
            return;
        }
        let end = offset.saturating_add(length).min(self.total_bytes);
        let actual_len = end - offset;

        let mut affected: Vec<(u64, u64, DdrescueRangeStatus)> = Vec::new();
        if let Some((&prev_off, &(prev_len, prev_st))) = self.ranges.range(..offset).next_back()
            && prev_off.saturating_add(prev_len) > offset
        {
            affected.push((prev_off, prev_len, prev_st));
        }
        for (&s, &(l, st)) in self.ranges.range(offset..end) {
            affected.push((s, l, st));
        }

        let mut prefix: Option<(u64, u64, DdrescueRangeStatus)> = None;
        let mut suffix: Option<(u64, u64, DdrescueRangeStatus)> = None;

        for (s, l, st) in affected {
            self.ranges.remove(&s);
            self.adjust_counter(st, -i128::from(l));
            let s_end = s.saturating_add(l);
            if s < offset {
                prefix = Some((s, offset - s, st));
            }
            if s_end > end {
                suffix = Some((end, s_end - end, st));
            }
        }

        if let Some((p_off, p_len, p_st)) = prefix {
            self.insert_coalesced(p_off, p_len, p_st);
        }
        if let Some((s_off, s_len, s_st)) = suffix {
            self.insert_coalesced(s_off, s_len, s_st);
        }
        self.insert_coalesced(offset, actual_len, new_status);
    }

    fn collect_status(&self, status: DdrescueRangeStatus) -> Vec<(u64, u64)> {
        self.ranges
            .iter()
            .filter_map(|(&off, &(len, st))| {
                if st == status && len > 0 {
                    Some((off, off.saturating_add(len)))
                } else {
                    None
                }
            })
            .collect()
    }

    fn to_vec(&self) -> Vec<DdrescueMapRange> {
        self.ranges
            .iter()
            .map(|(&offset, &(length, status))| DdrescueMapRange {
                offset,
                length,
                status,
            })
            .collect()
    }

    fn progress(&self, phase: DdrescuePhase, pass: u32, current_offset: u64) -> DdrescueProgress {
        DdrescueProgress {
            phase,
            pass,
            bytes_rescued: self.rescued,
            bytes_non_tried: self.non_tried,
            bytes_non_trimmed: self.non_trimmed,
            bytes_non_scraped: self.non_scraped,
            bytes_bad: self.bad,
            total_bytes: self.total_bytes,
            current_offset,
            thermal_paused: false,
            temperature_c: None,
        }
    }
}

fn write_ddrescue_map_checkpoint(
    mapfile_path: &Path,
    template: &DdrescueMapfile,
    table: &DdrescueRangeTable,
    phase: DdrescuePhase,
    pass: u32,
    current_pos: u64,
) -> Result<(), RecoveryError> {
    let snapshot = DdrescueMapfile {
        current_pos,
        current_phase: phase,
        current_pass: pass,
        total_bytes: template.total_bytes,
        sector_size: template.sector_size,
        ranges: table.to_vec(),
        comments: template.comments.clone(),
    };
    let text = format_gnu_mapfile(&snapshot);
    write_state_file_atomic(mapfile_path, text.as_bytes())
}

fn zero_fill_image_range(
    out_file: &mut File,
    offset: u64,
    len: usize,
    zero_buf: &[u8],
) -> Result<(), RecoveryError> {
    out_file.seek(SeekFrom::Start(offset))?;
    let mut rem = len;
    while rem > 0 {
        let step = rem.min(zero_buf.len());
        out_file.write_all(&zero_buf[..step])?;
        rem -= step;
    }
    Ok(())
}

/// Runs or resumes the 4-phase GNU `ddrescue` disk imager (`Copy -> Trim -> Scrape -> Retry`)
/// from `source_path` to `image_path` + `mapfile_path`, enforcing the Different-Volume
/// Destination Guard, [`validate_safe_restore_target`], and strictly read-only source open.
pub fn create_ddrescue_image<F>(
    source_path: &Path,
    image_path: &Path,
    mapfile_path: &Path,
    options: &DdrescueOptions,
    cancel: &CancellationToken,
    on_progress: F,
) -> Result<DdrescueSummary, RecoveryError>
where
    F: FnMut(DdrescueProgress),
{
    let dest_dir = image_path
        .parent()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: image_path.to_path_buf(),
            reason: "image path has no parent directory".to_string(),
        })?;
    let _ = validate_safe_restore_target(image_path, &[])?;
    let _ = validate_safe_restore_target(mapfile_path, &[])?;

    match check_destination(source_path, dest_dir) {
        DestinationCheck::Separate => {}
        DestinationCheck::SameDrive { reason } => {
            return Err(RecoveryError::SameDriveDestination {
                source_path: source_path.to_path_buf(),
                dest: dest_dir.to_path_buf(),
                reason,
            });
        }
        DestinationCheck::Unknown { reason } => {
            if !options.allow_unknown_destination {
                return Err(RecoveryError::UnknownDestination {
                    source_path: source_path.to_path_buf(),
                    dest: dest_dir.to_path_buf(),
                    reason,
                });
            }
        }
    }

    let source = SourceFile::open(source_path)?;
    let sector_size = source.sector_size();
    create_ddrescue_image_from_reader(
        &source,
        sector_size,
        source_path,
        image_path,
        mapfile_path,
        options,
        cancel,
        on_progress,
    )
}

/// Generates a GNU `ddrescue -m` domain mapfile from a filesystem [`FreeExtentMap`].
///
/// Strict GNU `ddrescue` `-m` polarity:
/// - `DdrescueRangeStatus::Finished` (`'+'`) marks ranges **inside** the rescue domain (to copy).
/// - `DdrescueRangeStatus::NonTried` (`'?'`) marks ranges **outside** the rescue domain (to skip).
///
/// When `rescue_allocated_only == true`, allocated intervals (complement of `free_map.free_ranges`)
/// are marked `+` and unallocated intervals are marked `?`. When `false`, free ranges are marked
/// `+` and allocated intervals are marked `?`.
#[must_use]
pub fn generate_domain_mapfile_from_free_map(
    total_bytes: u64,
    sector_size: u32,
    free_map: &FreeExtentMap,
    rescue_allocated_only: bool,
) -> DdrescueMapfile {
    let sec = sector_size.clamp(512, MAX_SECTOR_SIZE);
    let mut ranges: Vec<DdrescueMapRange> = Vec::new();
    if total_bytes > 0 {
        let free_status = if rescue_allocated_only {
            DdrescueRangeStatus::NonTried
        } else {
            DdrescueRangeStatus::Finished
        };
        let alloc_status = if rescue_allocated_only {
            DdrescueRangeStatus::Finished
        } else {
            DdrescueRangeStatus::NonTried
        };

        let mut sorted_free: Vec<(u64, u64)> = free_map
            .free_ranges
            .iter()
            .filter_map(|e| {
                if e.is_sparse() || e.length == 0 || e.offset >= total_bytes {
                    return None;
                }
                let end = e.offset.saturating_add(e.length).min(total_bytes);
                (end > e.offset).then_some((e.offset, end))
            })
            .collect();
        sorted_free.sort_unstable_by_key(|&(s, _)| s);

        let push_coalesced =
            |out: &mut Vec<DdrescueMapRange>, off: u64, len: u64, status: DdrescueRangeStatus| {
                if len == 0 {
                    return;
                }
                if let Some(last) = out.last_mut()
                    && last.status == status
                    && last.offset.saturating_add(last.length) == off
                {
                    last.length = last.length.saturating_add(len);
                } else {
                    out.push(DdrescueMapRange {
                        offset: off,
                        length: len,
                        status,
                    });
                }
            };

        let mut cursor = 0u64;
        for (f_start, f_end) in sorted_free {
            if f_end <= cursor {
                continue;
            }
            let clamped_start = f_start.max(cursor);
            if clamped_start > cursor {
                push_coalesced(&mut ranges, cursor, clamped_start - cursor, alloc_status);
            }
            push_coalesced(
                &mut ranges,
                clamped_start,
                f_end - clamped_start,
                free_status,
            );
            cursor = f_end;
        }
        if cursor < total_bytes {
            push_coalesced(&mut ranges, cursor, total_bytes - cursor, alloc_status);
        }
    }

    DdrescueMapfile {
        current_pos: 0,
        current_phase: DdrescuePhase::Copy,
        current_pass: 1,
        total_bytes,
        sector_size: sec,
        ranges,
        comments: vec![
            "# Domain mapfile. Generated by Broomie ddrescue -m (+ = inside domain, ? = outside domain).".to_string(),
        ],
    }
}

/// Intersects `base` progress mapfile with GNU `ddrescue -m` `domain` mapfile.
///
/// Only ranges marked `Finished` (`'+'`) in `domain` remain active copy/trim/scrape/retry targets
/// in `base` (preserving `base`'s existing `NonTried`/`NonTrimmed`/`NonScraped`/`BadSector`/
/// `Finished` progress inside the domain); ranges outside `domain`'s `'+'` intervals are marked
/// `Finished` in the returned effective worklist so rescue passes skip them.
pub fn intersect_domain_mapfile(
    base: &DdrescueMapfile,
    domain: &DdrescueMapfile,
) -> Result<DdrescueMapfile, RecoveryError> {
    if base.total_bytes != domain.total_bytes {
        return Err(RecoveryError::InvalidImageMap(format!(
            "domain mapfile total_bytes ({}) does not match base total_bytes ({})",
            domain.total_bytes, base.total_bytes
        )));
    }
    if base.total_bytes == 0 {
        return Ok(base.clone());
    }

    let mut out_table = DdrescueRangeTable::from_mapfile(base);
    let dom_table = DdrescueRangeTable::from_mapfile(domain);
    for (off, len, st) in dom_table
        .ranges
        .iter()
        .map(|(&o, &(l, s))| (o, l, s))
        .collect::<Vec<_>>()
    {
        if st != DdrescueRangeStatus::Finished {
            out_table.set_status(off, len, DdrescueRangeStatus::Finished);
        }
    }

    Ok(DdrescueMapfile {
        current_pos: base.current_pos.min(base.total_bytes),
        current_phase: base.current_phase,
        current_pass: base.current_pass,
        total_bytes: base.total_bytes,
        sector_size: base.sector_size,
        ranges: out_table.to_vec(),
        comments: base.comments.clone(),
    })
}

/// Writes repeating `marker` bytes exclusively to destination `image_path` offsets marked
/// `DdrescueRangeStatus::BadSector` (`'-'`) in `mapfile` (`ddrescue --fill-mode`).
///
/// Refuses empty `marker` or `image_path` pointing to a raw block/char device or symlink.
pub fn fill_bad_sectors_in_image(
    image_path: &Path,
    mapfile: &DdrescueMapfile,
    marker: &[u8],
) -> Result<FillModeReport, RecoveryError> {
    if marker.is_empty() {
        return Err(RecoveryError::InvalidFormat(
            "ddrescue --fill-mode marker must not be empty".to_string(),
        ));
    }
    let abs_path = if image_path.is_absolute() {
        image_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(image_path)
    };
    let normalized = lexical_normalize(&abs_path)?;
    if is_raw_block_device_path(image_path) || is_raw_block_device_path(&normalized) {
        return Err(RecoveryError::UnsafeTargetPath {
            path: image_path.to_path_buf(),
            reason: "refused --fill-mode write to raw block device".to_string(),
        });
    }
    let validated = validate_safe_restore_target(&normalized, &[])?;

    let meta = std::fs::symlink_metadata(&validated)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: image_path.to_path_buf(),
            reason: "fill-mode target must be a regular non-symlink .img file".to_string(),
        });
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts.open(&validated)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: image_path.to_path_buf(),
            reason: "opened fill-mode target descriptor is not a regular file".to_string(),
        });
    }
    let file_len = opened_meta.len();

    const FILL_BUF_LEN: usize = 64 * 1024;
    let mut pattern_buf = vec![0u8; FILL_BUF_LEN];
    for (idx, byte) in pattern_buf.iter_mut().enumerate() {
        *byte = marker[idx % marker.len()];
    }

    let mut bad_ranges_filled = 0usize;
    let mut bytes_filled = 0u64;

    for range in &mapfile.ranges {
        if range.status != DdrescueRangeStatus::BadSector || range.length == 0 {
            continue;
        }
        let end = range.offset.saturating_add(range.length);
        if end > file_len {
            return Err(RecoveryError::InvalidImageMap(format!(
                "BadSector range [{}, {}) exceeds destination image length {file_len}",
                range.offset, end
            )));
        }
        file.seek(SeekFrom::Start(range.offset))?;
        let mut rem = range.length;
        let mut phase = 0usize;
        while rem > 0 {
            let step = usize::try_from(rem.min(FILL_BUF_LEN as u64)).unwrap_or(FILL_BUF_LEN);
            if phase == 0 {
                file.write_all(&pattern_buf[..step])?;
            } else {
                // Keep repeating pattern continuous across chunks if `FILL_BUF_LEN % marker.len() != 0`.
                let mut chunk = vec![0u8; step];
                for (i, b) in chunk.iter_mut().enumerate() {
                    *b = marker[(phase + i) % marker.len()];
                }
                file.write_all(&chunk)?;
            }
            phase = (phase + step) % marker.len();
            rem -= step as u64;
        }
        bad_ranges_filled += 1;
        bytes_filled = bytes_filled.saturating_add(range.length);
    }

    file.flush()?;
    file.sync_all()?;

    Ok(FillModeReport {
        image_path: image_path.to_path_buf(),
        bad_ranges_filled,
        bytes_filled,
        marker: marker.to_vec(),
    })
}

/// Evaluates which [`RecoveryCandidate`] extents intersect `BadSector` (`'-'`) ranges in `mapfile`,
/// returning a per-file corruption impact entry for every affected candidate.
#[must_use]
pub fn analyze_bad_sector_impact(
    mapfile: &DdrescueMapfile,
    candidates: &[RecoveryCandidate],
) -> Vec<FileCorruptionReport> {
    let mut bad_ranges: Vec<(u64, u64)> = mapfile
        .ranges
        .iter()
        .filter(|r| r.status == DdrescueRangeStatus::BadSector && r.length > 0)
        .map(|r| (r.offset, r.offset.saturating_add(r.length)))
        .collect();
    if bad_ranges.is_empty() {
        return Vec::new();
    }
    bad_ranges.sort_unstable_by_key(|&(s, _)| s);

    let mut reports = Vec::new();
    for cand in candidates {
        let mut affected: Vec<Extent> = Vec::new();
        let mut extent_sum = 0u64;

        for ext in &cand.extents {
            if ext.length == 0 {
                continue;
            }
            extent_sum = extent_sum.saturating_add(ext.length);
            if ext.is_sparse() {
                continue;
            }
            let ext_end = ext.offset.saturating_add(ext.length);
            let idx = bad_ranges.partition_point(|&(_, b_end)| b_end <= ext.offset);
            for &(b_start, b_end) in &bad_ranges[idx..] {
                if b_start >= ext_end {
                    break;
                }
                let ov_start = ext.offset.max(b_start);
                let ov_end = ext_end.min(b_end);
                if ov_end > ov_start {
                    let len = ov_end - ov_start;
                    if let Some(last) = affected.last_mut()
                        && last.offset.saturating_add(last.length) == ov_start
                    {
                        last.length = last.length.saturating_add(len);
                    } else {
                        affected.push(Extent {
                            offset: ov_start,
                            length: len,
                        });
                    }
                }
            }
        }

        let corrupted_bytes: u64 = affected.iter().map(|e| e.length).sum();
        if corrupted_bytes == 0 {
            continue;
        }
        let total_bytes = if cand.size_bytes > 0 {
            cand.size_bytes
        } else {
            extent_sum
        };
        let corrupted_percent = if total_bytes == 0 {
            0.0
        } else {
            ((corrupted_bytes as f64 / total_bytes as f64) * 100.0).min(100.0)
        };
        let label = cand
            .original_name
            .clone()
            .or_else(|| cand.virtual_path.clone())
            .unwrap_or_else(|| format!("candidate_{}", cand.id));

        reports.push(FileCorruptionReport {
            candidate_id: cand.id,
            label,
            virtual_path: cand.virtual_path.clone(),
            total_bytes,
            corrupted_bytes,
            corrupted_percent,
            affected_ranges: affected,
        });
    }

    reports
}

fn collect_in_domain_intervals(domain: &DdrescueMapfile) -> Vec<(u64, u64)> {
    let mut intervals: Vec<(u64, u64)> = Vec::new();
    for r in &domain.ranges {
        if r.status != DdrescueRangeStatus::Finished || r.length == 0 {
            continue;
        }
        let end = r.offset.saturating_add(r.length).min(domain.total_bytes);
        if end <= r.offset {
            continue;
        }
        if let Some(last) = intervals.last_mut()
            && last.1 >= r.offset
        {
            last.1 = last.1.max(end);
        } else {
            intervals.push((r.offset, end));
        }
    }
    intervals
}

fn filter_ranges_by_domain(
    ranges: Vec<(u64, u64)>,
    domain_intervals: Option<&[(u64, u64)]>,
) -> Vec<(u64, u64)> {
    let Some(dom) = domain_intervals else {
        return ranges;
    };
    let mut out = Vec::new();
    for (r_start, r_end) in ranges {
        let idx = dom.partition_point(|&(_, d_end)| d_end <= r_start);
        for &(d_start, d_end) in &dom[idx..] {
            if d_start >= r_end {
                break;
            }
            let s = r_start.max(d_start);
            let e = r_end.min(d_end);
            if e > s {
                out.push((s, e));
            }
        }
    }
    out
}

struct ThermalProbeState {
    last_probe: Option<std::time::Instant>,
    interval: std::time::Duration,
}

impl ThermalProbeState {
    const fn new(interval: std::time::Duration) -> Self {
        Self {
            last_probe: None,
            interval,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_thermal_pause<F, T>(
    options: &DdrescueOptions,
    cancel: &CancellationToken,
    out_file: &mut File,
    mapfile_path: &Path,
    map_template: &DdrescueMapfile,
    table: &DdrescueRangeTable,
    phase: DdrescuePhase,
    pass: u32,
    current_pos: u64,
    probe_state: &mut ThermalProbeState,
    temp_probe: &mut T,
    on_progress: &mut F,
) -> Result<bool, RecoveryError>
where
    F: FnMut(DdrescueProgress),
    T: FnMut() -> Option<i32>,
{
    let Some(pause_threshold) = options.thermal_pause_celsius else {
        return Ok(false);
    };
    let resume_threshold = options
        .thermal_resume_celsius
        .unwrap_or_else(|| pause_threshold.saturating_sub(7))
        .min(pause_threshold);

    let now = std::time::Instant::now();
    if let Some(prev) = probe_state.last_probe
        && now.saturating_duration_since(prev) < probe_state.interval
    {
        return Ok(false);
    }
    probe_state.last_probe = Some(now);

    let Some(temp_c) = temp_probe() else {
        return Ok(false);
    };
    if temp_c <= pause_threshold {
        return Ok(false);
    }

    // Flush image data and atomically checkpoint `.mapfile` before cooling pause.
    out_file.flush()?;
    out_file.sync_all()?;
    write_ddrescue_map_checkpoint(mapfile_path, map_template, table, phase, pass, current_pos)?;

    let mut prog = table.progress(phase, pass, current_pos);
    prog.thermal_paused = true;
    prog.temperature_c = Some(temp_c);
    on_progress(prog);

    loop {
        if cancel.is_cancelled() {
            return Ok(true);
        }
        // 250ms cancel-aware cooldown tick (5 x 50ms slices).
        for _ in 0..5 {
            if cancel.is_cancelled() {
                return Ok(true);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if cancel.is_cancelled() {
            return Ok(true);
        }
        let polled = temp_probe();
        probe_state.last_probe = Some(std::time::Instant::now());
        if let Some(t) = polled
            && t <= resume_threshold
        {
            let mut resumed = table.progress(phase, pass, current_pos);
            resumed.thermal_paused = false;
            resumed.temperature_c = Some(t);
            on_progress(resumed);
            return Ok(false);
        }
        let mut waiting = table.progress(phase, pass, current_pos);
        waiting.thermal_paused = true;
        waiting.temperature_c = polled;
        on_progress(waiting);
    }
}

/// Runs or resumes the 4-phase GNU `ddrescue` disk imager (`Copy -> Trim -> Scrape -> Retry`)
/// against any [`ReadAt`] source (assuming destination safety checks were already performed).
#[allow(clippy::too_many_arguments)]
pub fn create_ddrescue_image_from_reader<F>(
    source: &dyn ReadAt,
    sector_size: u32,
    source_path: &Path,
    image_path: &Path,
    mapfile_path: &Path,
    options: &DdrescueOptions,
    cancel: &CancellationToken,
    on_progress: F,
) -> Result<DdrescueSummary, RecoveryError>
where
    F: FnMut(DdrescueProgress),
{
    create_ddrescue_image_with_thermal(
        source,
        sector_size,
        source_path,
        image_path,
        mapfile_path,
        options,
        cancel,
        || None,
        on_progress,
    )
}

/// Runs or resumes the 4-phase GNU `ddrescue` disk imager with `-m` domain filtering,
/// post-rescue `--fill-mode` marking, and thermal pause (`> thermal_pause_celsius`) support.
///
/// Strictly read-only on `source`: never writes any byte to `source_path` / `source`.
#[allow(clippy::too_many_arguments)]
pub fn create_ddrescue_image_with_thermal<F, T>(
    source: &dyn ReadAt,
    sector_size: u32,
    source_path: &Path,
    image_path: &Path,
    mapfile_path: &Path,
    options: &DdrescueOptions,
    cancel: &CancellationToken,
    temp_probe: T,
    on_progress: F,
) -> Result<DdrescueSummary, RecoveryError>
where
    F: FnMut(DdrescueProgress),
    T: FnMut() -> Option<i32>,
{
    create_ddrescue_image_with_thermal_and_interval(
        source,
        sector_size,
        source_path,
        image_path,
        mapfile_path,
        options,
        cancel,
        THERMAL_PROBE_INTERVAL,
        temp_probe,
        on_progress,
    )
}

/// Like [`create_ddrescue_image_with_thermal`], with an explicit minimum interval between
/// successive `temp_probe` calls (intended for deterministic hysteresis tests).
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn create_ddrescue_image_with_thermal_and_interval<F, T>(
    source: &dyn ReadAt,
    sector_size: u32,
    source_path: &Path,
    image_path: &Path,
    mapfile_path: &Path,
    options: &DdrescueOptions,
    cancel: &CancellationToken,
    probe_interval: std::time::Duration,
    mut temp_probe: T,
    mut on_progress: F,
) -> Result<DdrescueSummary, RecoveryError>
where
    F: FnMut(DdrescueProgress),
    T: FnMut() -> Option<i32>,
{
    let dest_dir = image_path
        .parent()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: image_path.to_path_buf(),
            reason: "image path has no parent directory".to_string(),
        })?;
    let _ = validate_safe_restore_target(image_path, &[])?;
    let _ = validate_safe_restore_target(mapfile_path, &[])?;
    if let Some(map_parent) = mapfile_path.parent()
        && !map_parent.as_os_str().is_empty()
    {
        let safe_map_parent = canonicalize_safe_restore_prefix(map_parent)?;
        create_dir_all_nofollow(&safe_map_parent)?;
    }

    let total_bytes = source.len()?;
    let sec = u64::from(sector_size.clamp(512, MAX_SECTOR_SIZE));
    let block_size = options.block_size.max(sec).min(MAX_IMAGE_BLOCK_SIZE);
    let skip_size = options.skip_size.max(sec).min(MAX_IMAGE_BLOCK_SIZE);

    let domain_mapfile: Option<DdrescueMapfile> =
        if let Some(ref dom_path) = options.domain_mapfile_path {
            let raw = read_map_file_bounded(dom_path)?;
            Some(parse_gnu_mapfile(&raw, total_bytes, sector_size)?)
        } else if options.use_allocated_domain_from_fs {
            let mut next_id = 1u64;
            if let Ok(meta_scan) = scan_filesystem_metadata(source, &mut next_id, false, cancel)
                && let Some(free_map) = meta_scan.free_map
            {
                Some(generate_domain_mapfile_from_free_map(
                    total_bytes,
                    sector_size,
                    &free_map,
                    true,
                ))
            } else {
                None
            }
        } else {
            None
        };
    let domain_intervals: Option<Vec<(u64, u64)>> =
        domain_mapfile.as_ref().map(collect_in_domain_intervals);

    let map_template = if mapfile_path.is_file() {
        let raw = read_map_file_bounded(mapfile_path)?;
        parse_gnu_mapfile(&raw, total_bytes, sector_size)?
    } else {
        let ranges = if total_bytes == 0 {
            Vec::new()
        } else {
            vec![DdrescueMapRange {
                offset: 0,
                length: total_bytes,
                status: DdrescueRangeStatus::NonTried,
            }]
        };
        DdrescueMapfile {
            current_pos: 0,
            current_phase: DdrescuePhase::Copy,
            current_pass: 1,
            total_bytes,
            sector_size,
            ranges,
            comments: vec!["# Mapfile. Created by Broomie ddrescue engine.".to_string()],
        }
    };

    let safe_ddrescue_dest_dir = canonicalize_safe_restore_prefix(dest_dir)?;
    create_dir_all_nofollow(&safe_ddrescue_dest_dir)?;
    let mut out_file = open_image_output_nofollow(image_path)?;
    if out_file.metadata()?.len() < total_bytes {
        out_file.set_len(total_bytes)?;
    }

    let mut table = DdrescueRangeTable::from_mapfile(&map_template);
    let mut current_phase = map_template.current_phase;
    let mut current_pass = map_template.current_pass.max(1);
    let mut current_pos = map_template.current_pos.min(total_bytes);

    let mut phases_completed = Vec::new();
    let mut retries_performed = 0u32;
    let mut cancelled = false;
    let mut unexpected_eof = false;
    let mut last_checkpoint = std::time::Instant::now();
    let mut last_temp_probe = ThermalProbeState::new(probe_interval);

    let mut block_buf = vec![0u8; block_size as usize];
    let mut sec_buf = vec![0u8; sec as usize];
    let zero_buf = vec![0u8; sec as usize];

    // Phase 1: Copy (pass 1 with exponential skip, pass 2 sequential sweep of skipped NonTried).
    if current_phase == DdrescuePhase::Copy {
        if current_pass <= 1 {
            let mut cur_skip = skip_size;
            let pass1_ranges = filter_ranges_by_domain(
                table.collect_status(DdrescueRangeStatus::NonTried),
                domain_intervals.as_deref(),
            );
            for (r_start, r_end) in pass1_ranges {
                let mut cursor = r_start.max(current_pos);
                while cursor < r_end {
                    if cancel.is_cancelled() {
                        cancelled = true;
                        current_pos = cursor;
                        break;
                    }
                    if check_thermal_pause(
                        options,
                        cancel,
                        &mut out_file,
                        mapfile_path,
                        &map_template,
                        &table,
                        DdrescuePhase::Copy,
                        1,
                        cursor,
                        &mut last_temp_probe,
                        &mut temp_probe,
                        &mut on_progress,
                    )? {
                        cancelled = true;
                        current_pos = cursor;
                        break;
                    }
                    let step = usize::try_from((r_end - cursor).min(block_size))
                        .unwrap_or(block_buf.len());
                    match source.read_exact_or_eof(cursor, &mut block_buf[..step]) {
                        Ok(0) => {
                            unexpected_eof = true;
                            current_pos = cursor;
                            break;
                        }
                        Ok(got) => {
                            out_file.seek(SeekFrom::Start(cursor))?;
                            out_file.write_all(&block_buf[..got])?;
                            table.set_status(cursor, got as u64, DdrescueRangeStatus::Finished);
                            cur_skip = skip_size;
                            cursor = cursor.saturating_add(got as u64);
                            current_pos = cursor;
                            on_progress(table.progress(DdrescuePhase::Copy, 1, cursor));
                            if got < step && cursor < r_end {
                                unexpected_eof = true;
                                break;
                            }
                        }
                        Err(_) => {
                            table.set_status(cursor, step as u64, DdrescueRangeStatus::NonTrimmed);
                            cursor = cursor.saturating_add(step as u64).saturating_add(cur_skip);
                            cur_skip = cur_skip.saturating_mul(2).min(skip_size.saturating_mul(16));
                            current_pos = cursor.min(total_bytes);
                            on_progress(table.progress(DdrescuePhase::Copy, 1, current_pos));
                        }
                    }

                    if last_checkpoint.elapsed() >= MAP_CHECKPOINT_INTERVAL {
                        write_ddrescue_map_checkpoint(
                            mapfile_path,
                            &map_template,
                            &table,
                            DdrescuePhase::Copy,
                            1,
                            current_pos,
                        )?;
                        last_checkpoint = std::time::Instant::now();
                    }
                }
                if cancelled || unexpected_eof {
                    break;
                }
            }
            if !cancelled && !unexpected_eof {
                current_pass = 2;
                current_pos = 0;
            }
        }

        if !cancelled && !unexpected_eof {
            let pass2_ranges = filter_ranges_by_domain(
                table.collect_status(DdrescueRangeStatus::NonTried),
                domain_intervals.as_deref(),
            );
            for (r_start, r_end) in pass2_ranges {
                let mut cursor = r_start.max(current_pos);
                while cursor < r_end {
                    if cancel.is_cancelled() {
                        cancelled = true;
                        current_pos = cursor;
                        break;
                    }
                    if check_thermal_pause(
                        options,
                        cancel,
                        &mut out_file,
                        mapfile_path,
                        &map_template,
                        &table,
                        DdrescuePhase::Copy,
                        2,
                        cursor,
                        &mut last_temp_probe,
                        &mut temp_probe,
                        &mut on_progress,
                    )? {
                        cancelled = true;
                        current_pos = cursor;
                        break;
                    }
                    let step = usize::try_from((r_end - cursor).min(block_size))
                        .unwrap_or(block_buf.len());
                    match source.read_exact_or_eof(cursor, &mut block_buf[..step]) {
                        Ok(0) => {
                            unexpected_eof = true;
                            current_pos = cursor;
                            break;
                        }
                        Ok(got) => {
                            out_file.seek(SeekFrom::Start(cursor))?;
                            out_file.write_all(&block_buf[..got])?;
                            table.set_status(cursor, got as u64, DdrescueRangeStatus::Finished);
                            cursor = cursor.saturating_add(got as u64);
                            current_pos = cursor;
                            on_progress(table.progress(DdrescuePhase::Copy, 2, cursor));
                            if got < step && cursor < r_end {
                                unexpected_eof = true;
                                break;
                            }
                        }
                        Err(_) => {
                            table.set_status(cursor, step as u64, DdrescueRangeStatus::NonTrimmed);
                            cursor = cursor.saturating_add(step as u64);
                            current_pos = cursor;
                            on_progress(table.progress(DdrescuePhase::Copy, 2, cursor));
                        }
                    }

                    if last_checkpoint.elapsed() >= MAP_CHECKPOINT_INTERVAL {
                        write_ddrescue_map_checkpoint(
                            mapfile_path,
                            &map_template,
                            &table,
                            DdrescuePhase::Copy,
                            2,
                            current_pos,
                        )?;
                        last_checkpoint = std::time::Instant::now();
                    }
                }
                if cancelled || unexpected_eof {
                    break;
                }
            }
        }

        if !cancelled && !unexpected_eof {
            phases_completed.push(DdrescuePhase::Copy);
            current_phase = DdrescuePhase::Trim;
            current_pass = 1;
            current_pos = 0;
        }
    }

    // Phase 2: Trim (sector-by-sector from front & back of each NonTrimmed region).
    if !cancelled && !unexpected_eof && current_phase == DdrescuePhase::Trim {
        let trim_ranges = filter_ranges_by_domain(
            table.collect_status(DdrescueRangeStatus::NonTrimmed),
            domain_intervals.as_deref(),
        );
        for (r_start, r_end) in trim_ranges {
            let mut front = r_start;
            while front < r_end {
                if cancel.is_cancelled() {
                    cancelled = true;
                    current_pos = front;
                    break;
                }
                if check_thermal_pause(
                    options,
                    cancel,
                    &mut out_file,
                    mapfile_path,
                    &map_template,
                    &table,
                    DdrescuePhase::Trim,
                    1,
                    front,
                    &mut last_temp_probe,
                    &mut temp_probe,
                    &mut on_progress,
                )? {
                    cancelled = true;
                    current_pos = front;
                    break;
                }
                let next_boundary = ((front / sec) + 1).saturating_mul(sec).min(r_end);
                let step = usize::try_from(next_boundary - front).unwrap_or(sec_buf.len());
                match source.read_exact_or_eof(front, &mut sec_buf[..step]) {
                    Ok(got) if got == step => {
                        out_file.seek(SeekFrom::Start(front))?;
                        out_file.write_all(&sec_buf[..step])?;
                        table.set_status(front, step as u64, DdrescueRangeStatus::Finished);
                        front = front.saturating_add(step as u64);
                        current_pos = front;
                        on_progress(table.progress(DdrescuePhase::Trim, 1, front));
                    }
                    _ => {
                        zero_fill_image_range(&mut out_file, front, step, &zero_buf)?;
                        table.set_status(front, step as u64, DdrescueRangeStatus::BadSector);
                        front = front.saturating_add(step as u64);
                        current_pos = front;
                        on_progress(table.progress(DdrescuePhase::Trim, 1, front));
                        break;
                    }
                }
            }
            if cancelled {
                break;
            }

            let mut back = r_end;
            while back > front {
                if cancel.is_cancelled() {
                    cancelled = true;
                    current_pos = back;
                    break;
                }
                if check_thermal_pause(
                    options,
                    cancel,
                    &mut out_file,
                    mapfile_path,
                    &map_template,
                    &table,
                    DdrescuePhase::Trim,
                    1,
                    back,
                    &mut last_temp_probe,
                    &mut temp_probe,
                    &mut on_progress,
                )? {
                    cancelled = true;
                    current_pos = back;
                    break;
                }
                let rem = back % sec;
                let sector_start = if rem == 0 {
                    back.saturating_sub(sec)
                } else {
                    back.saturating_sub(rem)
                }
                .max(front);
                let step = usize::try_from(back - sector_start).unwrap_or(sec_buf.len());
                match source.read_exact_or_eof(sector_start, &mut sec_buf[..step]) {
                    Ok(got) if got == step => {
                        out_file.seek(SeekFrom::Start(sector_start))?;
                        out_file.write_all(&sec_buf[..step])?;
                        table.set_status(sector_start, step as u64, DdrescueRangeStatus::Finished);
                        back = sector_start;
                        current_pos = back;
                        on_progress(table.progress(DdrescuePhase::Trim, 1, back));
                    }
                    _ => {
                        zero_fill_image_range(&mut out_file, sector_start, step, &zero_buf)?;
                        table.set_status(sector_start, step as u64, DdrescueRangeStatus::BadSector);
                        back = sector_start;
                        current_pos = back;
                        on_progress(table.progress(DdrescuePhase::Trim, 1, back));
                        break;
                    }
                }
            }
            if cancelled {
                break;
            }

            if front < back {
                table.set_status(front, back - front, DdrescueRangeStatus::NonScraped);
            }

            if last_checkpoint.elapsed() >= MAP_CHECKPOINT_INTERVAL {
                write_ddrescue_map_checkpoint(
                    mapfile_path,
                    &map_template,
                    &table,
                    DdrescuePhase::Trim,
                    1,
                    current_pos,
                )?;
                last_checkpoint = std::time::Instant::now();
            }
        }

        if !cancelled {
            phases_completed.push(DdrescuePhase::Trim);
            current_phase = DdrescuePhase::Scrape;
            current_pass = 1;
            current_pos = 0;
        }
    }

    // Phase 3: Scrape (sector-by-sector read of every NonScraped region).
    if !cancelled && !unexpected_eof && current_phase == DdrescuePhase::Scrape {
        let scrape_ranges = filter_ranges_by_domain(
            table.collect_status(DdrescueRangeStatus::NonScraped),
            domain_intervals.as_deref(),
        );
        for (r_start, r_end) in scrape_ranges {
            let mut cur = r_start;
            while cur < r_end {
                if cancel.is_cancelled() {
                    cancelled = true;
                    current_pos = cur;
                    break;
                }
                if check_thermal_pause(
                    options,
                    cancel,
                    &mut out_file,
                    mapfile_path,
                    &map_template,
                    &table,
                    DdrescuePhase::Scrape,
                    1,
                    cur,
                    &mut last_temp_probe,
                    &mut temp_probe,
                    &mut on_progress,
                )? {
                    cancelled = true;
                    current_pos = cur;
                    break;
                }
                let next_boundary = ((cur / sec) + 1).saturating_mul(sec).min(r_end);
                let step = usize::try_from(next_boundary - cur).unwrap_or(sec_buf.len());
                match source.read_exact_or_eof(cur, &mut sec_buf[..step]) {
                    Ok(got) if got == step => {
                        out_file.seek(SeekFrom::Start(cur))?;
                        out_file.write_all(&sec_buf[..step])?;
                        table.set_status(cur, step as u64, DdrescueRangeStatus::Finished);
                    }
                    _ => {
                        zero_fill_image_range(&mut out_file, cur, step, &zero_buf)?;
                        table.set_status(cur, step as u64, DdrescueRangeStatus::BadSector);
                    }
                }
                cur = cur.saturating_add(step as u64);
                current_pos = cur;
                on_progress(table.progress(DdrescuePhase::Scrape, 1, cur));

                if last_checkpoint.elapsed() >= MAP_CHECKPOINT_INTERVAL {
                    write_ddrescue_map_checkpoint(
                        mapfile_path,
                        &map_template,
                        &table,
                        DdrescuePhase::Scrape,
                        1,
                        current_pos,
                    )?;
                    last_checkpoint = std::time::Instant::now();
                }
            }
            if cancelled {
                break;
            }
        }

        if !cancelled {
            phases_completed.push(DdrescuePhase::Scrape);
            current_phase = DdrescuePhase::Retry;
            current_pass = 1;
            current_pos = 0;
        }
    }

    // Phase 4: Retry (up to `options.max_retries` passes over BadSector sectors).
    if !cancelled && !unexpected_eof && current_phase == DdrescuePhase::Retry {
        let start_pass = current_pass.max(1);
        for pass in start_pass..=options.max_retries {
            let bad_ranges = filter_ranges_by_domain(
                table.collect_status(DdrescueRangeStatus::BadSector),
                domain_intervals.as_deref(),
            );
            if bad_ranges.is_empty() {
                break;
            }
            current_pass = pass;
            retries_performed = retries_performed.saturating_add(1);

            for (r_start, r_end) in bad_ranges {
                let mut cur = r_start.max(current_pos);
                while cur < r_end {
                    if cancel.is_cancelled() {
                        cancelled = true;
                        current_pos = cur;
                        break;
                    }
                    if check_thermal_pause(
                        options,
                        cancel,
                        &mut out_file,
                        mapfile_path,
                        &map_template,
                        &table,
                        DdrescuePhase::Retry,
                        pass,
                        cur,
                        &mut last_temp_probe,
                        &mut temp_probe,
                        &mut on_progress,
                    )? {
                        cancelled = true;
                        current_pos = cur;
                        break;
                    }
                    let next_boundary = ((cur / sec) + 1).saturating_mul(sec).min(r_end);
                    let step = usize::try_from(next_boundary - cur).unwrap_or(sec_buf.len());
                    if let Ok(got) = source.read_exact_or_eof(cur, &mut sec_buf[..step])
                        && got == step
                    {
                        out_file.seek(SeekFrom::Start(cur))?;
                        out_file.write_all(&sec_buf[..step])?;
                        table.set_status(cur, step as u64, DdrescueRangeStatus::Finished);
                    }
                    cur = cur.saturating_add(step as u64);
                    current_pos = cur;
                    on_progress(table.progress(DdrescuePhase::Retry, pass, cur));

                    if last_checkpoint.elapsed() >= MAP_CHECKPOINT_INTERVAL {
                        write_ddrescue_map_checkpoint(
                            mapfile_path,
                            &map_template,
                            &table,
                            DdrescuePhase::Retry,
                            pass,
                            current_pos,
                        )?;
                        last_checkpoint = std::time::Instant::now();
                    }
                }
                if cancelled {
                    break;
                }
            }
            if cancelled {
                break;
            }
            current_pos = 0;
        }

        if !cancelled {
            phases_completed.push(DdrescuePhase::Retry);
            current_phase = DdrescuePhase::Finished;
            current_pass = 1;
            current_pos = total_bytes;
            phases_completed.push(DdrescuePhase::Finished);
        }
    } else if !cancelled && !unexpected_eof && current_phase == DdrescuePhase::Finished {
        phases_completed.push(DdrescuePhase::Finished);
    }

    out_file.flush()?;
    out_file.sync_all()?;

    let final_map = DdrescueMapfile {
        current_pos,
        current_phase,
        current_pass,
        total_bytes,
        sector_size,
        ranges: table.to_vec(),
        comments: map_template.comments,
    };
    let formatted_map = format_gnu_mapfile(&final_map);
    write_state_file_atomic(mapfile_path, formatted_map.as_bytes())?;

    if !cancelled
        && let Some(ref marker_str) = options.fill_mode_marker
        && !marker_str.is_empty()
        && table.bad > 0
    {
        drop(out_file);
        let _ = fill_bad_sectors_in_image(image_path, &final_map, marker_str.as_bytes())?;
    }

    let bad_ranges: Vec<Extent> = final_map
        .ranges
        .iter()
        .filter(|r| r.status == DdrescueRangeStatus::BadSector)
        .map(|r| Extent {
            offset: r.offset,
            length: r.length,
        })
        .collect();
    let in_domain_unfinished = filter_ranges_by_domain(
        table.collect_status(DdrescueRangeStatus::NonTried),
        domain_intervals.as_deref(),
    )
    .is_empty()
        && filter_ranges_by_domain(
            table.collect_status(DdrescueRangeStatus::NonTrimmed),
            domain_intervals.as_deref(),
        )
        .is_empty()
        && filter_ranges_by_domain(
            table.collect_status(DdrescueRangeStatus::NonScraped),
            domain_intervals.as_deref(),
        )
        .is_empty();
    let completed = !cancelled
        && !unexpected_eof
        && current_phase == DdrescuePhase::Finished
        && in_domain_unfinished;

    let heatmap = build_bad_sector_heatmap(&final_map, 64);

    Ok(DdrescueSummary {
        source_path: source_path.to_path_buf(),
        image_path: image_path.to_path_buf(),
        mapfile_path: mapfile_path.to_path_buf(),
        total_bytes,
        bytes_rescued: table.rescued,
        bytes_bad: table.bad,
        bytes_non_trimmed: table.non_trimmed,
        bytes_non_scraped: table.non_scraped,
        bytes_non_tried: table.non_tried,
        phases_completed,
        retries_performed,
        bad_ranges,
        heatmap,
        completed,
        cancelled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_probed_sector_size_validates_power_of_two_and_bounds() {
        assert_eq!(normalize_probed_sector_size(0), None);
        assert_eq!(normalize_probed_sector_size(256), None);
        assert_eq!(normalize_probed_sector_size(1000), None);
        assert_eq!(normalize_probed_sector_size(512), Some(512));
        assert_eq!(normalize_probed_sector_size(4096), Some(4096));
        assert_eq!(
            normalize_probed_sector_size(128 * 1024),
            Some(MAX_SECTOR_SIZE)
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_io_unsupported_error_ignores_eio_bad_sectors() {
        let eio = std::io::Error::from_raw_os_error(libc::EIO);
        assert!(
            !is_direct_io_unsupported_error(&eio),
            "EIO bad sector must not disable direct I/O"
        );
        for code in [libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP, libc::ENOTSUP] {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(
                is_direct_io_unsupported_error(&err),
                "errno {code} should disable direct I/O"
            );
        }
    }

    #[test]
    fn thermal_probe_is_throttled_within_interval() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let img_path = tmp.path().join("out.img");
        let map_path = tmp.path().join("out.map");
        let mut out_file = open_image_output_nofollow(&img_path).expect("open img");
        let options = DdrescueOptions {
            thermal_pause_celsius: Some(60),
            thermal_resume_celsius: Some(50),
            ..DdrescueOptions::default()
        };
        let cancel = CancellationToken::new();
        let map_template = DdrescueMapfile {
            current_pos: 0,
            current_phase: DdrescuePhase::Trim,
            current_pass: 1,
            total_bytes: 512,
            sector_size: 512,
            ranges: vec![DdrescueMapRange {
                offset: 0,
                length: 512,
                status: DdrescueRangeStatus::NonTrimmed,
            }],
            comments: Vec::new(),
        };
        let table = DdrescueRangeTable::from_mapfile(&map_template);
        let mut last_probe = ThermalProbeState::new(THERMAL_PROBE_INTERVAL);
        let mut calls = 0usize;
        let mut probe = || {
            calls += 1;
            Some(40)
        };
        let mut on_progress = |_| {};

        for _ in 0..10 {
            let paused = check_thermal_pause(
                &options,
                &cancel,
                &mut out_file,
                &map_path,
                &map_template,
                &table,
                DdrescuePhase::Trim,
                1,
                0,
                &mut last_probe,
                &mut probe,
                &mut on_progress,
            )
            .expect("thermal check");
            assert!(!paused);
        }
        assert_eq!(
            calls, 1,
            "temp_probe should be throttled across rapid calls"
        );
    }

    #[cfg(unix)]
    #[test]
    fn source_file_read_at_propagates_non_unsupported_direct_io_errors() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("source.bin");
        let size = 128 * 1024usize;
        std::fs::write(&path, vec![0xABu8; size]).expect("write source");

        let buffered = std::fs::File::open(&path).expect("open read");
        // Write-only descriptor returns `EBADF` on `pread`, which is not a direct-I/O-unsupported errno.
        let bad_direct = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open write-only");

        let source = SourceFile {
            file: Some(buffered),
            direct_file: Some(bad_direct),
            direct_disabled: AtomicBool::new(false),
            bounce_buf: Mutex::new(AlignedBounceBuffer::new(0, 4096)),
            size_bytes: size as u64,
            sector_size: 512,
            is_raw_device: false,
            vdisk: None,
            backing_paths: vec![path],
        };

        let mut aligned = AlignedBounceBuffer::new(64 * 1024, 4096);
        let err = source
            .read_at(0, aligned.as_mut_slice())
            .expect_err("non-unsupported direct I/O error must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
        assert!(
            !source.direct_disabled.load(Ordering::Relaxed),
            "non-unsupported error must not disable direct I/O"
        );
    }
}
