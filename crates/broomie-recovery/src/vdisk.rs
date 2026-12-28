//! Pure-Rust strictly read-only (`O_RDONLY`) Virtual Disk `ReadAt` adapters.
//!
//! Transparently maps virtual disk containers into flat logical byte streams implementing
//! [`ReadAt`] so Tier 3/4 scanners, lost-partition search, Virtual RAID, in-RAM Unlock,
//! Preview, and Hex Inspector work seamlessly with zero writes to source media:
//! - **VHD** (fixed and dynamic `conectix` / `cxsparse`)
//! - **VHDX** (`vhdxfile`, active header selection, region/metadata/BAT resolution)
//! - **QCOW2** (`QFI\xFB` v2/v3, L1/L2 translation, uncompressed + raw deflate clusters)
//! - **VMDK** (`KDMV` monolithicSparse / streamOptimized + `# Disk DescriptorFile` extent chains)
//! - **macOS DMG** (`koly` UDIF XML `blkx`/`mish` raw/zero/zlib chunks) & **`.sparsebundle`**
//! - **Split Raw** (`.001`, `.002`, ... sequential segment chains)
//! - **E01** (Expert Witness Format `EVF\x09\x0D\x0A\xFF\x00`, multi-segment + zlib chunks)

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::read::{DeflateDecoder, ZlibDecoder};
use serde::{Deserialize, Serialize};

use crate::io_engine::{ReadAt, SourceFile};
use crate::model::RecoveryError;
use crate::safety::open_readonly_nofollow;

const MAX_VIRTUAL_DISK_BYTES: u64 = 64 * 1024 * 1024 * 1024 * 1024; // 64 TiB safety cap
const MAX_TABLE_ENTRIES: usize = 4 * 1024 * 1024;
const MAX_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const MAX_XML_BYTES: usize = 16 * 1024 * 1024;
const MAX_DESCRIPTOR_BYTES: usize = 64 * 1024;
const CACHE_SLOTS: usize = 64;
const CACHE_MAX_BYTES: usize = 128 * 1024 * 1024;
const EWF_MAGIC: [u8; 8] = [0x45, 0x56, 0x46, 0x09, 0x0D, 0x0A, 0xFF, 0x00];

/// Recognized virtual disk container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VirtualDiskFormat {
    /// Fixed-size Microsoft VHD (`conectix` footer, type 2).
    VhdFixed,
    /// Dynamic sparse Microsoft VHD (`conectix` + `cxsparse`, type 3).
    VhdDynamic,
    /// Microsoft VHDX (`vhdxfile`).
    Vhdx,
    /// QEMU Copy-On-Write v2/v3 (`QFI\xFB`).
    Qcow2,
    /// VMware VMDK (`KDMV` sparse/streamOptimized or descriptor extent chain).
    Vmdk,
    /// Apple UDIF disk image (`koly` trailer).
    Dmg,
    /// Apple `.sparsebundle` band directory.
    SparseBundle,
    /// Multi-part split raw image (`.001`, `.002`, ...).
    SplitRaw,
    /// Expert Witness Forensic image (`.E01`, `.E02`, ...).
    E01,
}

impl fmt::Display for VirtualDiskFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::VhdFixed => "VHD (Fixed)",
            Self::VhdDynamic => "VHD (Dynamic)",
            Self::Vhdx => "VHDX",
            Self::Qcow2 => "QCOW2",
            Self::Vmdk => "VMDK",
            Self::Dmg => "DMG (UDIF)",
            Self::SparseBundle => "SparseBundle",
            Self::SplitRaw => "Split Raw",
            Self::E01 => "E01 (EWF)",
        };
        f.write_str(s)
    }
}

/// Strictly read-only (`O_RDONLY`) virtual disk adapter implementing [`ReadAt`].
pub struct VirtualDiskReader {
    format: VirtualDiskFormat,
    virtual_size: u64,
    sector_size: u32,
    backing_paths: Vec<PathBuf>,
    backend: VirtualDiskBackend,
}

impl fmt::Debug for VirtualDiskReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualDiskReader")
            .field("format", &self.format)
            .field("virtual_size", &self.virtual_size)
            .field("sector_size", &self.sector_size)
            .field("backing_paths", &self.backing_paths)
            .finish()
    }
}

enum VirtualDiskBackend {
    FixedSlice {
        inner: Arc<dyn ReadAt>,
        base_offset: u64,
    },
    VhdDynamic(VhdDynamicState),
    Vhdx(VhdxState),
    Qcow2(Qcow2State),
    VmdkSparse(VmdkSparseState),
    ExtentChain(ExtentChainState),
    Dmg(DmgState),
    SparseBundle(SparseBundleState),
    E01(E01State),
}

struct ByteBoundedLru {
    entries: Vec<(u64, Arc<[u8]>)>,
    total_bytes: usize,
}

impl ByteBoundedLru {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            total_bytes: 0,
        }
    }

    fn get(&mut self, key: u64) -> Option<Arc<[u8]>> {
        let pos = self.entries.iter().position(|(k, _)| *k == key)?;
        // Promote hit to the MRU tail so random B-tree/FAT/MFT reads stay cached.
        let last = self.entries.len() - 1;
        if pos != last {
            let entry = self.entries.remove(pos);
            let arc = Arc::clone(&entry.1);
            self.entries.push(entry);
            Some(arc)
        } else {
            Some(Arc::clone(&self.entries[pos].1))
        }
    }

    fn put(&mut self, key: u64, val: Arc<[u8]>) {
        let val_len = val.len();
        if val_len > CACHE_MAX_BYTES {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|(k, _)| *k == key) {
            let (_, old) = self.entries.remove(pos);
            self.total_bytes = self.total_bytes.saturating_sub(old.len());
        }
        while self.entries.len() >= CACHE_SLOTS
            || self.total_bytes.saturating_add(val_len) > CACHE_MAX_BYTES
        {
            if let Some((_, evicted)) = self.entries.first().cloned() {
                self.entries.remove(0);
                self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
            } else {
                break;
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(val_len);
        self.entries.push((key, val));
    }
}

type SmallCache = Mutex<ByteBoundedLru>;

fn cache_get(cache: &SmallCache, key: u64) -> Option<Arc<[u8]>> {
    let mut guard = cache.lock().ok()?;
    guard.get(key)
}

fn cache_put(cache: &SmallCache, key: u64, val: Arc<[u8]>) {
    if let Ok(mut guard) = cache.lock() {
        guard.put(key, val);
    }
}

impl VirtualDiskReader {
    /// Auto-detects and opens a virtual disk container at `path` strictly read-only.
    ///
    /// Returns `Ok(None)` when `path` is a plain raw file or block device rather than a
    /// recognized virtual disk format.
    pub fn open_if_virtual(path: &Path) -> Result<Option<Self>, RecoveryError> {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return Ok(None),
        };

        // 1. Directory-backed Apple `.sparsebundle`
        if meta.is_dir() {
            return open_sparsebundle(path);
        }
        if !meta.is_file() {
            return Ok(None);
        }

        // 2. Check for Info.plist inside a `.sparsebundle` directory
        if path.file_name().and_then(|n| n.to_str()) == Some("Info.plist")
            && let Some(parent) = path.parent()
            && parent.join("bands").is_dir()
            && let Some(sb) = open_sparsebundle(parent)?
        {
            return Ok(Some(sb));
        }

        // 3. Split raw (`.001`, `.002`, ...) — only if multiple sequential segments exist
        if let Some(split) = try_open_split_raw(path)? {
            return Ok(Some(split));
        }

        // 4. Open primary file strictly read-only without recursive vdisk probing
        let raw_file = Arc::new(SourceFile::open_raw(path)?);
        let file_len = raw_file.len()?;

        // 5. E01 multi-segment (check magic before delegating so we can pick up .E02, .E03...)
        if file_len >= 13 {
            let mut magic = [0u8; 8];
            if raw_file.read_exact_or_eof(0, &mut magic)? == 8 && magic == EWF_MAGIC {
                return open_e01_from_path(path, raw_file).map(Some);
            }
        }

        // 6. VMDK descriptor text file (needs parent directory for extent resolution)
        if file_len > 0 && file_len <= MAX_DESCRIPTOR_BYTES as u64 {
            let mut probe = vec![0u8; usize::try_from(file_len).unwrap_or(0)];
            let n = raw_file.read_exact_or_eof(0, &mut probe)?;
            if let Ok(text) = std::str::from_utf8(&probe[..n])
                && text.contains("# Disk DescriptorFile")
            {
                return open_vmdk_descriptor(path, text).map(Some);
            }
        }

        let hint = path.file_name().and_then(|n| n.to_str());
        let Some(mut vdisk) = Self::open_from_reader(raw_file, hint)? else {
            return Ok(None);
        };
        vdisk.backing_paths = vec![path.to_path_buf()];
        Ok(Some(vdisk))
    }

    /// Auto-detects and wraps an in-memory or arbitrary [`ReadAt`] virtual disk container.
    ///
    /// Supports single-file VHD (fixed/dynamic), VHDX, QCOW2, VMDK sparse/streamOptimized,
    /// DMG (`koly` UDIF), and single-segment E01. Returns `Ok(None)` for plain raw streams.
    pub fn open_from_reader(
        reader: Arc<dyn ReadAt>,
        _hint_name: Option<&str>,
    ) -> Result<Option<Self>, RecoveryError> {
        let total = reader.len()?;
        if total < 64 {
            return Ok(None);
        }

        let mut head = [0u8; 512];
        let hn = reader.read_exact_or_eof(0, &mut head)?;
        if hn < 16 {
            return Ok(None);
        }

        // E01 (`EVF\x09\x0D\x0A\xFF\x00`)
        if head[..8] == EWF_MAGIC {
            return open_e01_segments(vec![(PathBuf::new(), reader)]).map(Some);
        }

        if total < 512 {
            return Ok(None);
        }

        // VHDX (`vhdxfile`)
        if &head[..8] == b"vhdxfile" {
            return open_vhdx(reader).map(Some);
        }

        // QCOW2 (`QFI\xFB`)
        if &head[..4] == b"QFI\xFB" {
            return open_qcow2(reader).map(Some);
        }

        // VMDK sparse / streamOptimized (`KDMV`)
        if &head[..4] == b"KDMV" {
            return open_vmdk_sparse(reader).map(Some);
        }

        // Trailer-based formats: VHD (`conectix`) and DMG (`koly`)
        let mut tail = [0u8; 512];
        let tn = reader.read_exact_or_eof(total - 512, &mut tail)?;
        if tn == 512 {
            if &tail[..8] == b"conectix" {
                return open_vhd(reader, &tail, total).map(Some);
            }
            if &tail[..4] == b"koly" {
                return open_dmg(reader, &tail, total).map(Some);
            }
        }

        // Some dynamic VHDs also place a copy of `conectix` at offset 0 even if truncated at tail.
        if hn == 512 && &head[..8] == b"conectix" {
            return open_vhd(reader, &head, total).map(Some);
        }

        Ok(None)
    }

    /// Detected container format.
    #[must_use]
    pub const fn format(&self) -> VirtualDiskFormat {
        self.format
    }

    /// Logical sector size exposed by the virtual disk.
    #[must_use]
    pub const fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Physical backing file/directory paths owned by this container (for SameDrive checks).
    #[must_use]
    pub fn backing_paths(&self) -> &[PathBuf] {
        &self.backing_paths
    }
}

impl ReadAt for VirtualDiskReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.virtual_size || buf.is_empty() {
            return Ok(0);
        }
        let avail = self.virtual_size - offset;
        let want = usize::try_from(avail.min(buf.len() as u64)).unwrap_or(buf.len());
        let out = &mut buf[..want];

        match &self.backend {
            VirtualDiskBackend::FixedSlice { inner, base_offset } => {
                let abs = base_offset
                    .checked_add(offset)
                    .ok_or_else(invalid_data_overflow)?;
                inner.read_exact_or_eof(abs, out)
            }
            VirtualDiskBackend::VhdDynamic(st) => st.read_at(offset, out),
            VirtualDiskBackend::Vhdx(st) => st.read_at(offset, out),
            VirtualDiskBackend::Qcow2(st) => st.read_at(offset, out),
            VirtualDiskBackend::VmdkSparse(st) => st.read_at(offset, out),
            VirtualDiskBackend::ExtentChain(st) => st.read_at(offset, out),
            VirtualDiskBackend::Dmg(st) => st.read_at(offset, out),
            VirtualDiskBackend::SparseBundle(st) => st.read_at(offset, out),
            VirtualDiskBackend::E01(st) => st.read_at(offset, out),
        }
    }

    fn len(&self) -> io::Result<u64> {
        Ok(self.virtual_size)
    }
}

fn invalid_data_overflow() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "virtual disk offset overflow")
}

fn fmt_err(msg: impl Into<String>) -> RecoveryError {
    RecoveryError::InvalidFormat(msg.into())
}

fn read_be_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
    ]))
}

fn read_be_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
        *b.get(off + 4)?,
        *b.get(off + 5)?,
        *b.get(off + 6)?,
        *b.get(off + 7)?,
    ]))
}

fn read_le_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

fn read_le_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
    ]))
}

fn read_le_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
        *b.get(off + 4)?,
        *b.get(off + 5)?,
        *b.get(off + 6)?,
        *b.get(off + 7)?,
    ]))
}

// ===========================================================================
// 1. VHD (Fixed & Dynamic)
// ===========================================================================

struct VhdDynamicState {
    inner: Arc<dyn ReadAt>,
    block_size: u64,
    bitmap_padded_bytes: u64,
    bat: Vec<u32>,
}

impl VhdDynamicState {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let mut done = 0usize;
        while done < out.len() {
            let cur = offset.saturating_add(done as u64);
            let blk_idx = usize::try_from(cur / self.block_size).unwrap_or(usize::MAX);
            let in_blk = cur % self.block_size;
            let step = usize::try_from((self.block_size - in_blk).min((out.len() - done) as u64))
                .unwrap_or(out.len() - done);

            let bat_sec = self.bat.get(blk_idx).copied().unwrap_or(u32::MAX);
            if bat_sec == u32::MAX {
                out[done..done + step].fill(0);
                done += step;
                continue;
            }

            let blk_base = u64::from(bat_sec)
                .checked_mul(512)
                .ok_or_else(invalid_data_overflow)?;
            let data_base = blk_base
                .checked_add(self.bitmap_padded_bytes)
                .ok_or_else(invalid_data_overflow)?;

            // Check sector bitmap per 512-byte sector within this block.
            let mut bm = vec![0u8; usize::try_from(self.bitmap_padded_bytes).unwrap_or(512)];
            let bm_got = self.inner.read_exact_or_eof(blk_base, &mut bm)?;

            let mut sub_done = 0usize;
            while sub_done < step {
                let b_off = in_blk + sub_done as u64;
                let sec_in_blk = (b_off / 512) as usize;
                let in_sec = (b_off % 512) as usize;
                let s_step = (512 - in_sec).min(step - sub_done);
                let byte_i = sec_in_blk / 8;
                let bit_mask = 0x80u8 >> (sec_in_blk % 8);
                let present = byte_i < bm_got && (bm[byte_i] & bit_mask) != 0;
                if !present {
                    out[done + sub_done..done + sub_done + s_step].fill(0);
                } else {
                    let phys = data_base
                        .checked_add(b_off)
                        .ok_or_else(invalid_data_overflow)?;
                    let got = self.inner.read_exact_or_eof(
                        phys,
                        &mut out[done + sub_done..done + sub_done + s_step],
                    )?;
                    if got < s_step {
                        out[done + sub_done + got..done + sub_done + s_step].fill(0);
                    }
                }
                sub_done += s_step;
            }
            done += step;
        }
        Ok(done)
    }
}

fn open_vhd(
    reader: Arc<dyn ReadAt>,
    footer: &[u8; 512],
    file_len: u64,
) -> Result<VirtualDiskReader, RecoveryError> {
    let data_offset = read_be_u64(footer, 16).ok_or_else(|| fmt_err("VHD footer truncated"))?;
    let current_size =
        read_be_u64(footer, 48).ok_or_else(|| fmt_err("VHD current_size missing"))?;
    let disk_type = read_be_u32(footer, 60).ok_or_else(|| fmt_err("VHD disk_type missing"))?;
    if current_size == 0 || current_size > MAX_VIRTUAL_DISK_BYTES {
        return Err(fmt_err(format!("VHD invalid virtual size {current_size}")));
    }

    match disk_type {
        2 => {
            // Fixed VHD: payload occupies `0..current_size` before the 512-byte footer.
            let clamped = current_size.min(file_len.saturating_sub(512));
            Ok(VirtualDiskReader {
                format: VirtualDiskFormat::VhdFixed,
                virtual_size: clamped,
                sector_size: 512,
                backing_paths: Vec::new(),
                backend: VirtualDiskBackend::FixedSlice {
                    inner: reader,
                    base_offset: 0,
                },
            })
        }
        3 => {
            // Dynamic VHD: read 1024-byte `cxsparse` header at `data_offset`.
            if data_offset == u64::MAX || data_offset.saturating_add(1024) > file_len {
                return Err(fmt_err("VHD dynamic header offset out of bounds"));
            }
            let mut dyn_hdr = [0u8; 1024];
            if reader.read_exact_or_eof(data_offset, &mut dyn_hdr)? < 1024 {
                return Err(fmt_err("VHD dynamic header truncated"));
            }
            if &dyn_hdr[..8] != b"cxsparse" {
                return Err(fmt_err("VHD dynamic header missing cxsparse magic"));
            }
            let table_offset =
                read_be_u64(&dyn_hdr, 16).ok_or_else(|| fmt_err("VHD table_offset missing"))?;
            let max_entries = read_be_u32(&dyn_hdr, 28)
                .ok_or_else(|| fmt_err("VHD max_entries missing"))?
                as usize;
            let block_size = u64::from(
                read_be_u32(&dyn_hdr, 32).ok_or_else(|| fmt_err("VHD block_size missing"))?,
            );

            if max_entries == 0 || max_entries > MAX_TABLE_ENTRIES {
                return Err(fmt_err(format!(
                    "VHD invalid BAT entry count {max_entries}"
                )));
            }
            if block_size < 512 || !block_size.is_power_of_two() || block_size > (64 * 1024 * 1024)
            {
                return Err(fmt_err(format!("VHD invalid block size {block_size}")));
            }
            let bat_bytes = max_entries
                .checked_mul(4)
                .ok_or_else(|| fmt_err("VHD BAT size overflow"))?;
            if table_offset.saturating_add(bat_bytes as u64) > file_len {
                return Err(fmt_err("VHD BAT table exceeds file bounds"));
            }
            let mut bat_raw = vec![0u8; bat_bytes];
            if reader.read_exact_or_eof(table_offset, &mut bat_raw)? < bat_bytes {
                return Err(fmt_err("VHD BAT table truncated"));
            }
            let mut bat = Vec::with_capacity(max_entries);
            for chunk in bat_raw.as_chunks::<4>().0 {
                bat.push(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            let sectors_per_block = block_size / 512;
            let bitmap_bytes = sectors_per_block.div_ceil(8);
            let bitmap_padded_bytes = bitmap_bytes.div_ceil(512).saturating_mul(512);

            Ok(VirtualDiskReader {
                format: VirtualDiskFormat::VhdDynamic,
                virtual_size: current_size,
                sector_size: 512,
                backing_paths: Vec::new(),
                backend: VirtualDiskBackend::VhdDynamic(VhdDynamicState {
                    inner: reader,
                    block_size,
                    bitmap_padded_bytes,
                    bat,
                }),
            })
        }
        other => Err(fmt_err(format!("unsupported VHD disk type {other}"))),
    }
}

// ===========================================================================
// 2. VHDX (`vhdxfile`)
// ===========================================================================

const VHDX_REGION_BAT_GUID: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];
const VHDX_REGION_META_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];
const VHDX_META_FILE_PARAMS_GUID: [u8; 16] = [
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
];
const VHDX_META_VIRTUAL_SIZE_GUID: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];
const VHDX_META_SECTOR_SIZE_GUID: [u8; 16] = [
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
];

struct VhdxState {
    inner: Arc<dyn ReadAt>,
    block_size: u64,
    chunk_ratio: u64,
    bat_offset: u64,
    bat_length: u64,
}

impl VhdxState {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let mut done = 0usize;
        while done < out.len() {
            let cur = offset.saturating_add(done as u64);
            let pb = cur / self.block_size;
            let in_blk = cur % self.block_size;
            let step = usize::try_from((self.block_size - in_blk).min((out.len() - done) as u64))
                .unwrap_or(out.len() - done);

            let bat_idx = pb.saturating_add(pb / self.chunk_ratio);
            let entry_rel = bat_idx.saturating_mul(8);
            if entry_rel.saturating_add(8) > self.bat_length {
                out[done..done + step].fill(0);
                done += step;
                continue;
            }
            let mut raw = [0u8; 8];
            let entry_off = self
                .bat_offset
                .checked_add(entry_rel)
                .ok_or_else(invalid_data_overflow)?;
            if self.inner.read_exact_or_eof(entry_off, &mut raw)? < 8 {
                out[done..done + step].fill(0);
                done += step;
                continue;
            }
            let entry = u64::from_le_bytes(raw);
            let state = entry & 0x7;
            if state == 6 {
                // PAYLOAD_BLOCK_FULLY_PRESENT: bits 20..63 store file offset in 1 MiB units.
                let file_off = entry & 0xFFFF_FFFF_FFF0_0000;
                let phys = file_off
                    .checked_add(in_blk)
                    .ok_or_else(invalid_data_overflow)?;
                let got = self
                    .inner
                    .read_exact_or_eof(phys, &mut out[done..done + step])?;
                if got < step {
                    out[done + got..done + step].fill(0);
                }
            } else {
                out[done..done + step].fill(0);
            }
            done += step;
        }
        Ok(done)
    }
}

fn open_vhdx(reader: Arc<dyn ReadAt>) -> Result<VirtualDiskReader, RecoveryError> {
    let file_len = reader.len()?;
    if file_len < 0x40000 {
        return Err(fmt_err(
            "VHDX file smaller than required 256 KiB header area",
        ));
    }

    // Validate at least one active header (`head`) at 64 KiB or 128 KiB.
    let mut best_seq: Option<u64> = None;
    for off in [0x10000u64, 0x20000u64] {
        let mut hdr = [0u8; 64];
        if reader.read_exact_or_eof(off, &mut hdr)? == 64 && &hdr[..4] == b"head" {
            let seq = read_le_u64(&hdr, 8).unwrap_or(0);
            best_seq = Some(best_seq.map_or(seq, |s| s.max(seq)));
        }
    }
    if best_seq.is_none() {
        return Err(fmt_err("VHDX missing valid active header"));
    }

    // Parse region table at 192 KiB (fallback 256 KiB).
    let mut bat_region: Option<(u64, u64)> = None;
    let mut meta_region: Option<(u64, u64)> = None;
    for reg_off in [0x30000u64, 0x40000u64] {
        let mut reg_buf = vec![0u8; 64 * 1024];
        let got = reader.read_exact_or_eof(reg_off, &mut reg_buf)?;
        if got < 16 || &reg_buf[..4] != b"regi" {
            continue;
        }
        let entry_count = read_le_u32(&reg_buf, 8).unwrap_or(0) as usize;
        let max_entries = ((got - 16) / 32).min(entry_count).min(2047);
        for i in 0..max_entries {
            let e = 16 + i * 32;
            let guid = &reg_buf[e..e + 16];
            let foff = read_le_u64(&reg_buf, e + 16).unwrap_or(0);
            let flen = u64::from(read_le_u32(&reg_buf, e + 24).unwrap_or(0));
            if guid == VHDX_REGION_BAT_GUID {
                bat_region = Some((foff, flen));
            } else if guid == VHDX_REGION_META_GUID {
                meta_region = Some((foff, flen));
            }
        }
        if bat_region.is_some() && meta_region.is_some() {
            break;
        }
    }

    let (bat_offset, bat_length) =
        bat_region.ok_or_else(|| fmt_err("VHDX region table missing BAT region"))?;
    let (meta_offset, meta_length) =
        meta_region.ok_or_else(|| fmt_err("VHDX region table missing Metadata region"))?;
    if !(32..=(16 * 1024 * 1024)).contains(&meta_length) {
        return Err(fmt_err("VHDX metadata region size out of bounds"));
    }
    let meta_read_len = usize::try_from(meta_length.min(1024 * 1024)).unwrap_or(64 * 1024);
    let mut meta_buf = vec![0u8; meta_read_len];
    let got = reader.read_exact_or_eof(meta_offset, &mut meta_buf)?;
    if got < 32 || &meta_buf[..8] != b"metadata" {
        return Err(fmt_err("VHDX invalid metadata table signature"));
    }
    let item_count = usize::from(read_le_u16(&meta_buf, 10).unwrap_or(0)).min(2047);

    let mut block_size: Option<u64> = None;
    let mut virtual_size: Option<u64> = None;
    let mut sector_size: u32 = 512;

    for i in 0..item_count {
        let off = 32 + i * 32;
        if off + 32 > got {
            break;
        }
        let item_id = &meta_buf[off..off + 16];
        let val_off = read_le_u32(&meta_buf, off + 16).unwrap_or(0) as usize;
        let val_len = read_le_u32(&meta_buf, off + 20).unwrap_or(0) as usize;
        if val_off.checked_add(val_len).is_none_or(|e| e > got) {
            continue;
        }
        if item_id == VHDX_META_FILE_PARAMS_GUID && val_len >= 8 {
            block_size = Some(u64::from(read_le_u32(&meta_buf, val_off).unwrap_or(0)));
        } else if item_id == VHDX_META_VIRTUAL_SIZE_GUID && val_len >= 8 {
            virtual_size = read_le_u64(&meta_buf, val_off);
        } else if item_id == VHDX_META_SECTOR_SIZE_GUID && val_len >= 4 {
            let ss = read_le_u32(&meta_buf, val_off).unwrap_or(512);
            if ss == 512 || ss == 4096 {
                sector_size = ss;
            }
        }
    }

    let block_size =
        block_size.ok_or_else(|| fmt_err("VHDX missing File Parameters block_size"))?;
    let virtual_size =
        virtual_size.ok_or_else(|| fmt_err("VHDX missing Virtual Disk Size metadata"))?;
    if !(1024 * 1024..=256 * 1024 * 1024).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(fmt_err(format!("VHDX unsupported block_size {block_size}")));
    }
    if virtual_size == 0 || virtual_size > MAX_VIRTUAL_DISK_BYTES {
        return Err(fmt_err(format!("VHDX invalid virtual_size {virtual_size}")));
    }
    let chunk_ratio = (((1u64 << 23) * u64::from(sector_size)) / block_size).max(1);

    Ok(VirtualDiskReader {
        format: VirtualDiskFormat::Vhdx,
        virtual_size,
        sector_size,
        backing_paths: Vec::new(),
        backend: VirtualDiskBackend::Vhdx(VhdxState {
            inner: reader,
            block_size,
            chunk_ratio,
            bat_offset,
            bat_length,
        }),
    })
}

// ===========================================================================
// 3. QCOW2 (`QFI\xFB` v2 / v3, L1/L2 + Deflate clusters)
// ===========================================================================

struct Qcow2State {
    inner: Arc<dyn ReadAt>,
    cluster_bits: u32,
    cluster_size: u64,
    l2_entries: u64,
    l1: Vec<u64>,
    cache: SmallCache,
}

impl Qcow2State {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let mut done = 0usize;
        while done < out.len() {
            let cur = offset.saturating_add(done as u64);
            let cluster_idx = cur >> self.cluster_bits;
            let in_cluster = usize::try_from(cur & (self.cluster_size - 1)).unwrap_or(0);
            let step = usize::try_from(
                (self.cluster_size - in_cluster as u64).min((out.len() - done) as u64),
            )
            .unwrap_or(out.len() - done);

            let l1_idx = usize::try_from(cluster_idx / self.l2_entries).unwrap_or(usize::MAX);
            let l2_idx = cluster_idx % self.l2_entries;
            let l1_entry = self.l1.get(l1_idx).copied().unwrap_or(0);
            let l2_table_off = l1_entry & 0x00FF_FFFF_FFFF_FE00;
            if l2_table_off == 0 {
                out[done..done + step].fill(0);
                done += step;
                continue;
            }

            let l2_entry_off = l2_table_off
                .checked_add(l2_idx.saturating_mul(8))
                .ok_or_else(invalid_data_overflow)?;
            let mut l2_raw = [0u8; 8];
            if self.inner.read_exact_or_eof(l2_entry_off, &mut l2_raw)? < 8 {
                out[done..done + step].fill(0);
                done += step;
                continue;
            }
            let l2_entry = u64::from_be_bytes(l2_raw);

            // Bit 62 indicates compressed cluster descriptor.
            if (l2_entry & (1u64 << 62)) != 0 {
                let cluster_data = if let Some(cached) = cache_get(&self.cache, cluster_idx) {
                    cached
                } else {
                    let x = 62u32.saturating_sub(self.cluster_bits.saturating_sub(8));
                    let host_offset = l2_entry & ((1u64 << x) - 1);
                    let nb_csectors = ((l2_entry >> x) & ((1u64 << (62 - x)) - 1)) + 1;
                    let comp_len = usize::try_from(nb_csectors.saturating_mul(512))
                        .unwrap_or(0)
                        .min(MAX_CHUNK_BYTES);
                    let mut comp = vec![0u8; comp_len];
                    let got = self.inner.read_exact_or_eof(host_offset, &mut comp)?;
                    let csize = usize::try_from(self.cluster_size).unwrap_or(65536);
                    let mut dec = Vec::with_capacity(csize);
                    let inflater = DeflateDecoder::new(&comp[..got]);
                    let _read = inflater
                        .take(csize as u64)
                        .read_to_end(&mut dec)
                        .unwrap_or(0);
                    dec.resize(csize, 0);
                    let arc: Arc<[u8]> = Arc::from(dec);
                    cache_put(&self.cache, cluster_idx, Arc::clone(&arc));
                    arc
                };
                out[done..done + step]
                    .copy_from_slice(&cluster_data[in_cluster..in_cluster + step]);
            } else {
                // Bit 0 == 1 means zero-cluster in QCOW2 v3.
                if (l2_entry & 1) != 0 {
                    out[done..done + step].fill(0);
                } else {
                    let host_off = l2_entry & 0x00FF_FFFF_FFFF_FE00;
                    if host_off == 0 {
                        out[done..done + step].fill(0);
                    } else {
                        let phys = host_off
                            .checked_add(in_cluster as u64)
                            .ok_or_else(invalid_data_overflow)?;
                        let got = self
                            .inner
                            .read_exact_or_eof(phys, &mut out[done..done + step])?;
                        if got < step {
                            out[done + got..done + step].fill(0);
                        }
                    }
                }
            }
            done += step;
        }
        Ok(done)
    }
}

fn open_qcow2(reader: Arc<dyn ReadAt>) -> Result<VirtualDiskReader, RecoveryError> {
    let file_len = reader.len()?;
    let mut hdr = [0u8; 104];
    if reader.read_exact_or_eof(0, &mut hdr)? < 72 {
        return Err(fmt_err("QCOW2 header truncated"));
    }
    let version = read_be_u32(&hdr, 4).unwrap_or(0);
    if version != 2 && version != 3 {
        return Err(fmt_err(format!("unsupported QCOW2 version {version}")));
    }
    let cluster_bits = read_be_u32(&hdr, 20).unwrap_or(0);
    if !(9..=21).contains(&cluster_bits) {
        return Err(fmt_err(format!(
            "QCOW2 invalid cluster_bits {cluster_bits}"
        )));
    }
    let virtual_size = read_be_u64(&hdr, 24).unwrap_or(0);
    if virtual_size == 0 || virtual_size > MAX_VIRTUAL_DISK_BYTES {
        return Err(fmt_err(format!(
            "QCOW2 invalid virtual size {virtual_size}"
        )));
    }
    let crypt_method = read_be_u32(&hdr, 32).unwrap_or(0);
    if crypt_method != 0 {
        return Err(RecoveryError::EncryptedVolume {
            provider: "QCOW2".to_string(),
            hint: "QCOW2 internal encryption is locked; decrypt externally first.".to_string(),
        });
    }
    let l1_size = read_be_u32(&hdr, 36).unwrap_or(0) as usize;
    let l1_table_offset = read_be_u64(&hdr, 40).unwrap_or(0);
    if l1_size == 0 || l1_size > MAX_TABLE_ENTRIES {
        return Err(fmt_err(format!("QCOW2 invalid l1_size {l1_size}")));
    }
    let l1_bytes = l1_size
        .checked_mul(8)
        .ok_or_else(|| fmt_err("QCOW2 L1 table size overflow"))?;
    if l1_table_offset.saturating_add(l1_bytes as u64) > file_len {
        return Err(fmt_err("QCOW2 L1 table exceeds file bounds"));
    }
    let mut l1_raw = vec![0u8; l1_bytes];
    if reader.read_exact_or_eof(l1_table_offset, &mut l1_raw)? < l1_bytes {
        return Err(fmt_err("QCOW2 L1 table truncated"));
    }
    let mut l1 = Vec::with_capacity(l1_size);
    for c in l1_raw.as_chunks::<8>().0 {
        l1.push(u64::from_be_bytes([
            c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7],
        ]));
    }
    let cluster_size = 1u64 << cluster_bits;
    let l2_entries = cluster_size / 8;

    Ok(VirtualDiskReader {
        format: VirtualDiskFormat::Qcow2,
        virtual_size,
        sector_size: 512,
        backing_paths: Vec::new(),
        backend: VirtualDiskBackend::Qcow2(Qcow2State {
            inner: reader,
            cluster_bits,
            cluster_size,
            l2_entries,
            l1,
            cache: Mutex::new(ByteBoundedLru::new()),
        }),
    })
}

// ===========================================================================
// 4. VMDK (monolithicSparse / streamOptimized + Descriptor Extent Chains)
// ===========================================================================

struct VmdkSparseState {
    inner: Arc<dyn ReadAt>,
    grain_bytes: u64,
    num_gtes_per_gt: u64,
    gd: Vec<u32>,
    compressed: bool,
    cache: SmallCache,
}

impl VmdkSparseState {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let mut done = 0usize;
        while done < out.len() {
            let cur = offset.saturating_add(done as u64);
            let grain_idx = cur / self.grain_bytes;
            let in_grain = usize::try_from(cur % self.grain_bytes).unwrap_or(0);
            let step = usize::try_from(
                (self.grain_bytes - in_grain as u64).min((out.len() - done) as u64),
            )
            .unwrap_or(out.len() - done);

            let gd_idx = usize::try_from(grain_idx / self.num_gtes_per_gt).unwrap_or(usize::MAX);
            let gt_idx = grain_idx % self.num_gtes_per_gt;
            let gt_sector = self.gd.get(gd_idx).copied().unwrap_or(0);
            if gt_sector == 0 {
                out[done..done + step].fill(0);
                done += step;
                continue;
            }
            let gte_off = u64::from(gt_sector)
                .saturating_mul(512)
                .checked_add(gt_idx.saturating_mul(4))
                .ok_or_else(invalid_data_overflow)?;
            let mut gte_raw = [0u8; 4];
            if self.inner.read_exact_or_eof(gte_off, &mut gte_raw)? < 4 {
                out[done..done + step].fill(0);
                done += step;
                continue;
            }
            let grain_sec = u32::from_le_bytes(gte_raw);
            if grain_sec <= 1 {
                out[done..done + step].fill(0);
                done += step;
                continue;
            }

            let grain_off = u64::from(grain_sec).saturating_mul(512);
            if self.compressed {
                let grain_data = if let Some(cached) = cache_get(&self.cache, grain_idx) {
                    cached
                } else {
                    let mut mhdr = [0u8; 12];
                    if self.inner.read_exact_or_eof(grain_off, &mut mhdr)? < 12 {
                        out[done..done + step].fill(0);
                        done += step;
                        continue;
                    }
                    let comp_size = read_le_u32(&mhdr, 8).unwrap_or(0) as usize;
                    let gsize = usize::try_from(self.grain_bytes).unwrap_or(65536);
                    if comp_size == 0 || comp_size > MAX_CHUNK_BYTES {
                        out[done..done + step].fill(0);
                        done += step;
                        continue;
                    }
                    let mut comp = vec![0u8; comp_size];
                    let got = self.inner.read_exact_or_eof(grain_off + 12, &mut comp)?;
                    let mut dec = Vec::with_capacity(gsize);
                    let z = ZlibDecoder::new(&comp[..got]);
                    let _read = z.take(gsize as u64).read_to_end(&mut dec).unwrap_or(0);
                    dec.resize(gsize, 0);
                    let arc: Arc<[u8]> = Arc::from(dec);
                    cache_put(&self.cache, grain_idx, Arc::clone(&arc));
                    arc
                };
                out[done..done + step].copy_from_slice(&grain_data[in_grain..in_grain + step]);
            } else {
                let phys = grain_off
                    .checked_add(in_grain as u64)
                    .ok_or_else(invalid_data_overflow)?;
                let got = self
                    .inner
                    .read_exact_or_eof(phys, &mut out[done..done + step])?;
                if got < step {
                    out[done + got..done + step].fill(0);
                }
            }
            done += step;
        }
        Ok(done)
    }
}

fn open_vmdk_sparse(reader: Arc<dyn ReadAt>) -> Result<VirtualDiskReader, RecoveryError> {
    let file_len = reader.len()?;
    let mut hdr = [0u8; 512];
    if reader.read_exact_or_eof(0, &mut hdr)? < 512 {
        return Err(fmt_err("VMDK sparse header truncated"));
    }
    let mut gd_offset = read_le_u64(&hdr, 56).unwrap_or(0);
    // streamOptimized sets `gd_offset = u64::MAX` in header and writes real header at footer.
    if gd_offset == u64::MAX && file_len >= 1024 {
        for back in [1024u64, 512u64] {
            let mut fh = [0u8; 512];
            if reader.read_exact_or_eof(file_len - back, &mut fh)? == 512 && &fh[..4] == b"KDMV" {
                hdr = fh;
                gd_offset = read_le_u64(&hdr, 56).unwrap_or(0);
                break;
            }
        }
    }

    let flags = read_le_u32(&hdr, 8).unwrap_or(0);
    let capacity_sectors = read_le_u64(&hdr, 12).unwrap_or(0);
    let grain_sectors = read_le_u64(&hdr, 20).unwrap_or(0);
    let num_gtes_per_gt = u64::from(read_le_u32(&hdr, 44).unwrap_or(512));
    let compress_alg = read_le_u16(&hdr, 77).unwrap_or(0);

    let virtual_size = capacity_sectors
        .checked_mul(512)
        .ok_or_else(|| fmt_err("VMDK capacity overflow"))?;
    if virtual_size == 0 || virtual_size > MAX_VIRTUAL_DISK_BYTES {
        return Err(fmt_err(format!("VMDK invalid virtual size {virtual_size}")));
    }
    if grain_sectors == 0 || !grain_sectors.is_power_of_two() || grain_sectors > 32768 {
        return Err(fmt_err(format!("VMDK invalid grain_size {grain_sectors}")));
    }
    if num_gtes_per_gt == 0 || num_gtes_per_gt > 65536 {
        return Err(fmt_err("VMDK invalid num_gtes_per_gt"));
    }
    let grain_bytes = grain_sectors * 512;
    let total_grains = capacity_sectors.div_ceil(grain_sectors);
    let gd_entries = usize::try_from(total_grains.div_ceil(num_gtes_per_gt))
        .map_err(|_| fmt_err("VMDK GD entries overflow"))?;
    if gd_entries == 0 || gd_entries > MAX_TABLE_ENTRIES {
        return Err(fmt_err(format!("VMDK invalid GD entry count {gd_entries}")));
    }
    let gd_byte_off = gd_offset
        .checked_mul(512)
        .ok_or_else(|| fmt_err("VMDK gd_offset overflow"))?;
    let gd_bytes = gd_entries
        .checked_mul(4)
        .ok_or_else(|| fmt_err("VMDK GD byte size overflow"))?;
    if gd_byte_off.saturating_add(gd_bytes as u64) > file_len {
        return Err(fmt_err("VMDK grain directory exceeds file bounds"));
    }
    let mut gd_raw = vec![0u8; gd_bytes];
    if reader.read_exact_or_eof(gd_byte_off, &mut gd_raw)? < gd_bytes {
        return Err(fmt_err("VMDK grain directory truncated"));
    }
    let mut gd = Vec::with_capacity(gd_entries);
    for c in gd_raw.as_chunks::<4>().0 {
        gd.push(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
    }

    let compressed = (flags & (1 << 16)) != 0 && compress_alg == 1;
    Ok(VirtualDiskReader {
        format: VirtualDiskFormat::Vmdk,
        virtual_size,
        sector_size: 512,
        backing_paths: Vec::new(),
        backend: VirtualDiskBackend::VmdkSparse(VmdkSparseState {
            inner: reader,
            grain_bytes,
            num_gtes_per_gt,
            gd,
            compressed,
            cache: Mutex::new(ByteBoundedLru::new()),
        }),
    })
}

struct ChainSegment {
    start: u64,
    length: u64,
    inner_offset: u64,
    reader: Arc<dyn ReadAt>,
}

struct ExtentChainState {
    segments: Vec<ChainSegment>,
}

impl ExtentChainState {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let mut done = 0usize;
        while done < out.len() {
            let cur = offset.saturating_add(done as u64);
            let idx = self.segments.partition_point(|s| s.start <= cur);
            if idx == 0 {
                break;
            }
            let seg = &self.segments[idx - 1];
            let seg_end = seg.start.saturating_add(seg.length);
            if cur >= seg_end {
                break;
            }
            let in_seg = cur - seg.start;
            let step = usize::try_from((seg_end - cur).min((out.len() - done) as u64))
                .unwrap_or(out.len() - done);
            let phys = seg
                .inner_offset
                .checked_add(in_seg)
                .ok_or_else(invalid_data_overflow)?;
            let got = seg
                .reader
                .read_exact_or_eof(phys, &mut out[done..done + step])?;
            if got < step {
                out[done + got..done + step].fill(0);
            }
            done += step;
        }
        Ok(done)
    }
}

fn open_vmdk_descriptor(desc_path: &Path, text: &str) -> Result<VirtualDiskReader, RecoveryError> {
    let parent_dir = desc_path
        .parent()
        .ok_or_else(|| fmt_err("VMDK descriptor has no parent directory"))?;
    let mut segments = Vec::new();
    let mut backing_paths = vec![desc_path.to_path_buf()];
    let mut cursor = 0u64;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((access, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        if !matches!(access, "RW" | "RDONLY" | "NOACCESS") {
            continue;
        }
        let rest = rest.trim();
        let Some((sectors_s, rest)) = rest.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(sectors) = sectors_s.parse::<u64>() else {
            continue;
        };
        let rest = rest.trim();
        let Some((ext_type, rest)) = rest.split_once(char::is_whitespace) else {
            continue;
        };
        let rest = rest.trim();
        let Some(q1) = rest.find('"') else {
            continue;
        };
        let after_q1 = &rest[q1 + 1..];
        let Some(q2) = after_q1.find('"') else {
            continue;
        };
        let fname = &after_q1[..q2];
        let tail_offset_sectors = after_q1[q2 + 1..].trim().parse::<u64>().unwrap_or(0);

        // Reject path traversal or absolute paths in untrusted VMDK descriptors.
        let rel = Path::new(fname);
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || fname.contains('\0')
        {
            return Err(RecoveryError::PathTraversal(format!(
                "VMDK descriptor extent path rejected: {fname}"
            )));
        }

        let ext_len = sectors
            .checked_mul(512)
            .ok_or_else(|| fmt_err("VMDK extent length overflow"))?;
        let ext_path = parent_dir.join(rel);
        backing_paths.push(ext_path.clone());
        let raw_ext = Arc::new(SourceFile::open_raw(&ext_path)?);
        let reader: Arc<dyn ReadAt> = if ext_type.eq_ignore_ascii_case("SPARSE")
            || ext_type.eq_ignore_ascii_case("SESPARSE")
        {
            let sparse = open_vmdk_sparse(raw_ext)?;
            Arc::new(sparse)
        } else {
            raw_ext
        };
        segments.push(ChainSegment {
            start: cursor,
            length: ext_len,
            inner_offset: tail_offset_sectors.saturating_mul(512),
            reader,
        });
        cursor = cursor
            .checked_add(ext_len)
            .ok_or_else(|| fmt_err("VMDK total extent size overflow"))?;
    }

    if segments.is_empty() {
        return Err(fmt_err("VMDK descriptor contains no valid extents"));
    }
    Ok(VirtualDiskReader {
        format: VirtualDiskFormat::Vmdk,
        virtual_size: cursor,
        sector_size: 512,
        backing_paths,
        backend: VirtualDiskBackend::ExtentChain(ExtentChainState { segments }),
    })
}

// ===========================================================================
// 5. macOS DMG (`koly` UDIF) & `.sparsebundle`
// ===========================================================================

#[derive(Debug, Clone)]
struct DmgChunk {
    virt_start: u64,
    virt_len: u64,
    kind: u32,
    comp_offset: u64,
    comp_len: u64,
}

struct DmgState {
    inner: Arc<dyn ReadAt>,
    chunks: Vec<DmgChunk>,
    cache: SmallCache,
}

impl DmgState {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let mut done = 0usize;
        while done < out.len() {
            let cur = offset.saturating_add(done as u64);
            let pos = self.chunks.partition_point(|c| c.virt_start <= cur);
            if pos == 0 {
                // Gap before first chunk -> zero-fill until first chunk or end of out
                let next_start = self.chunks.first().map_or(u64::MAX, |c| c.virt_start);
                let step = usize::try_from(
                    next_start
                        .saturating_sub(cur)
                        .min((out.len() - done) as u64),
                )
                .unwrap_or(out.len() - done);
                out[done..done + step].fill(0);
                done += step;
                continue;
            }
            let chunk_idx = pos - 1;
            let ch = &self.chunks[chunk_idx];
            let ch_end = ch.virt_start.saturating_add(ch.virt_len);
            if cur >= ch_end {
                let next_start = self
                    .chunks
                    .get(chunk_idx + 1)
                    .map_or(u64::MAX, |c| c.virt_start);
                let step = usize::try_from(
                    next_start
                        .saturating_sub(cur)
                        .min((out.len() - done) as u64),
                )
                .unwrap_or(out.len() - done);
                out[done..done + step].fill(0);
                done += step;
                continue;
            }
            let in_chunk = usize::try_from(cur - ch.virt_start).unwrap_or(0);
            let step = usize::try_from((ch_end - cur).min((out.len() - done) as u64))
                .unwrap_or(out.len() - done);

            match ch.kind {
                0x0000_0000 | 0x0000_0002 => {
                    out[done..done + step].fill(0);
                }
                0x0000_0001 => {
                    let phys = ch
                        .comp_offset
                        .checked_add(in_chunk as u64)
                        .ok_or_else(invalid_data_overflow)?;
                    let got = self
                        .inner
                        .read_exact_or_eof(phys, &mut out[done..done + step])?;
                    if got < step {
                        out[done + got..done + step].fill(0);
                    }
                }
                0x8000_0005 => {
                    let data = if let Some(cached) = cache_get(&self.cache, chunk_idx as u64) {
                        cached
                    } else {
                        let comp_len = usize::try_from(ch.comp_len)
                            .unwrap_or(0)
                            .min(MAX_CHUNK_BYTES);
                        let vlen = usize::try_from(ch.virt_len)
                            .unwrap_or(0)
                            .min(MAX_CHUNK_BYTES);
                        let mut comp = vec![0u8; comp_len];
                        let got = self.inner.read_exact_or_eof(ch.comp_offset, &mut comp)?;
                        let mut dec = Vec::with_capacity(vlen);
                        let z = ZlibDecoder::new(&comp[..got]);
                        let _read = z.take(vlen as u64).read_to_end(&mut dec).unwrap_or(0);
                        dec.resize(vlen, 0);
                        let arc: Arc<[u8]> = Arc::from(dec);
                        cache_put(&self.cache, chunk_idx as u64, Arc::clone(&arc));
                        arc
                    };
                    if in_chunk + step <= data.len() {
                        out[done..done + step].copy_from_slice(&data[in_chunk..in_chunk + step]);
                    } else {
                        out[done..done + step].fill(0);
                    }
                }
                _ => {
                    out[done..done + step].fill(0);
                }
            }
            done += step;
        }
        Ok(done)
    }
}

fn open_dmg(
    reader: Arc<dyn ReadAt>,
    koly: &[u8; 512],
    file_len: u64,
) -> Result<VirtualDiskReader, RecoveryError> {
    let version = read_be_u32(koly, 4).unwrap_or(0);
    let header_size = read_be_u32(koly, 8).unwrap_or(0);
    if version != 4 || header_size != 512 {
        return Err(fmt_err(format!(
            "DMG invalid koly version={version} header_size={header_size}"
        )));
    }
    let data_fork_offset = read_be_u64(koly, 24).unwrap_or(0);
    let xml_offset = read_be_u64(koly, 216).unwrap_or(0);
    let xml_length = read_be_u64(koly, 224).unwrap_or(0);
    let sector_count = read_be_u64(koly, 492).unwrap_or(0);

    if xml_length == 0
        || xml_length > MAX_XML_BYTES as u64
        || xml_offset.saturating_add(xml_length) > file_len
    {
        return Err(fmt_err("DMG XML plist offset/length out of bounds"));
    }
    let mut xml_buf = vec![0u8; usize::try_from(xml_length).unwrap_or(0)];
    let got = reader.read_exact_or_eof(xml_offset, &mut xml_buf)?;
    let xml = std::str::from_utf8(&xml_buf[..got])
        .map_err(|_| fmt_err("DMG XML plist is not valid UTF-8"))?;

    let mut chunks = Vec::new();
    let mut max_end = sector_count.saturating_mul(512);
    let mut search_from = xml;
    while let Some(ds) = search_from.find("<data>") {
        let rest = &search_from[ds + 6..];
        let Some(de) = rest.find("</data>") else {
            break;
        };
        let b64 = &rest[..de];
        search_from = &rest[de + 7..];
        if let Some(mish) = decode_base64_loose(b64)
            && mish.len() >= 204
            && &mish[..4] == b"mish"
        {
            let mish_start_sec = read_be_u64(&mish, 8).unwrap_or(0);
            let mish_data_off = read_be_u64(&mish, 24).unwrap_or(0);
            let chunk_count = read_be_u32(&mish, 200).unwrap_or(0) as usize;
            let max_c = ((mish.len() - 204) / 40)
                .min(chunk_count)
                .min(MAX_TABLE_ENTRIES);
            for i in 0..max_c {
                let c = 204 + i * 40;
                let kind = read_be_u32(&mish, c).unwrap_or(0);
                if kind == 0xFFFF_FFFF {
                    break;
                }
                if kind == 0x7FFF_FFFE {
                    continue; // comment marker
                }
                let sec_off = read_be_u64(&mish, c + 8).unwrap_or(0);
                let sec_cnt = read_be_u64(&mish, c + 16).unwrap_or(0);
                let comp_off = read_be_u64(&mish, c + 24).unwrap_or(0);
                let comp_len = read_be_u64(&mish, c + 32).unwrap_or(0);
                if sec_cnt == 0 {
                    continue;
                }
                let virt_start = mish_start_sec.saturating_add(sec_off).saturating_mul(512);
                let virt_len = sec_cnt.saturating_mul(512);
                max_end = max_end.max(virt_start.saturating_add(virt_len));
                chunks.push(DmgChunk {
                    virt_start,
                    virt_len,
                    kind,
                    comp_offset: data_fork_offset
                        .saturating_add(mish_data_off)
                        .saturating_add(comp_off),
                    comp_len,
                });
            }
        }
    }

    if chunks.is_empty() {
        return Err(fmt_err("DMG koly XML contains no readable mish chunks"));
    }
    chunks.sort_by_key(|c| c.virt_start);
    let virtual_size = max_end.min(MAX_VIRTUAL_DISK_BYTES);

    Ok(VirtualDiskReader {
        format: VirtualDiskFormat::Dmg,
        virtual_size,
        sector_size: 512,
        backing_paths: Vec::new(),
        backend: VirtualDiskBackend::Dmg(DmgState {
            inner: reader,
            chunks,
            cache: Mutex::new(ByteBoundedLru::new()),
        }),
    })
}

struct SparseBundleState {
    bands_dir: PathBuf,
    band_size: u64,
}

impl SparseBundleState {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let mut done = 0usize;
        while done < out.len() {
            let cur = offset.saturating_add(done as u64);
            let band_idx = cur / self.band_size;
            let in_band = cur % self.band_size;
            let step = usize::try_from((self.band_size - in_band).min((out.len() - done) as u64))
                .unwrap_or(out.len() - done);

            let band_path = self.bands_dir.join(format!("{band_idx:x}"));
            match SourceFile::open_raw(&band_path) {
                Ok(sf) => {
                    let got = sf.read_exact_or_eof(in_band, &mut out[done..done + step])?;
                    if got < step {
                        out[done + got..done + step].fill(0);
                    }
                }
                Err(_) => {
                    out[done..done + step].fill(0);
                }
            }
            done += step;
        }
        Ok(done)
    }
}

fn open_sparsebundle(dir: &Path) -> Result<Option<VirtualDiskReader>, RecoveryError> {
    let plist_path = dir.join("Info.plist");
    let bands_dir = dir.join("bands");
    if !plist_path.is_file() || !bands_dir.is_dir() {
        return Ok(None);
    }
    let plist_file = open_readonly_nofollow(&plist_path)?;
    let mut plist_bytes = Vec::new();
    plist_file
        .take(MAX_DESCRIPTOR_BYTES as u64 + 1)
        .read_to_end(&mut plist_bytes)?;
    if plist_bytes.len() > MAX_DESCRIPTOR_BYTES {
        return Err(fmt_err("sparsebundle Info.plist exceeds size limit"));
    }
    let text = std::str::from_utf8(&plist_bytes)
        .map_err(|_| fmt_err("sparsebundle Info.plist is not UTF-8"))?;
    let band_size = extract_plist_integer(text, "band-size")
        .ok_or_else(|| fmt_err("sparsebundle Info.plist missing band-size"))?;
    let size = extract_plist_integer(text, "size")
        .ok_or_else(|| fmt_err("sparsebundle Info.plist missing size"))?;
    if band_size == 0
        || band_size > (256 * 1024 * 1024)
        || size == 0
        || size > MAX_VIRTUAL_DISK_BYTES
    {
        return Err(fmt_err("sparsebundle band-size or size out of bounds"));
    }

    Ok(Some(VirtualDiskReader {
        format: VirtualDiskFormat::SparseBundle,
        virtual_size: size,
        sector_size: 512,
        backing_paths: vec![dir.to_path_buf()],
        backend: VirtualDiskBackend::SparseBundle(SparseBundleState {
            bands_dir,
            band_size,
        }),
    }))
}

fn extract_plist_integer(xml: &str, key: &str) -> Option<u64> {
    let needle = format!("<key>{key}</key>");
    let start = xml.find(&needle)? + needle.len();
    let rest = &xml[start..];
    let int_start = rest.find("<integer>")? + 9;
    let rest2 = &rest[int_start..];
    let int_end = rest2.find("</integer>")?;
    rest2[..int_end].trim().parse::<u64>().ok()
}

// ===========================================================================
// 6. Split Raw (`.001`, `.002`, ...)
// ===========================================================================

fn try_open_split_raw(path: &Path) -> Result<Option<VirtualDiskReader>, RecoveryError> {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return Ok(None);
    };
    if ext != "001" && ext != "000" {
        return Ok(None);
    }
    let start_num: u32 = ext.parse().unwrap_or(1);
    let stem = path.with_extension("");
    let next_path = PathBuf::from(format!("{}.{:03}", stem.display(), start_num + 1));
    if !next_path.is_file() {
        return Ok(None);
    }

    let mut segments = Vec::new();
    let mut backing_paths = Vec::new();
    let mut cursor = 0u64;
    for idx in start_num..start_num + 10_000 {
        let seg_path = PathBuf::from(format!("{}.{:03}", stem.display(), idx));
        if !seg_path.is_file() {
            break;
        }
        let sf = Arc::new(SourceFile::open_raw(&seg_path)?);
        let len = sf.len()?;
        if len == 0 {
            continue;
        }
        segments.push(ChainSegment {
            start: cursor,
            length: len,
            inner_offset: 0,
            reader: sf,
        });
        backing_paths.push(seg_path);
        cursor = cursor
            .checked_add(len)
            .ok_or_else(|| fmt_err("split raw total length overflow"))?;
    }
    if segments.len() < 2 {
        return Ok(None);
    }

    Ok(Some(VirtualDiskReader {
        format: VirtualDiskFormat::SplitRaw,
        virtual_size: cursor,
        sector_size: 512,
        backing_paths,
        backend: VirtualDiskBackend::ExtentChain(ExtentChainState { segments }),
    }))
}

// ===========================================================================
// 7. E01 (Expert Witness Format `EVF\x09\x0D\x0A\xFF\x00`)
// ===========================================================================

#[derive(Debug, Clone, Copy)]
struct E01ChunkEntry {
    segment_idx: usize,
    offset: u64,
    raw_len: u64,
    compressed: bool,
}

struct E01State {
    segments: Vec<Arc<dyn ReadAt>>,
    chunk_size: u64,
    chunks: Vec<E01ChunkEntry>,
    cache: SmallCache,
}

impl E01State {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let mut done = 0usize;
        while done < out.len() {
            let cur = offset.saturating_add(done as u64);
            let chunk_idx = usize::try_from(cur / self.chunk_size).unwrap_or(usize::MAX);
            let in_chunk = usize::try_from(cur % self.chunk_size).unwrap_or(0);
            let step =
                usize::try_from((self.chunk_size - in_chunk as u64).min((out.len() - done) as u64))
                    .unwrap_or(out.len() - done);

            let Some(&entry) = self.chunks.get(chunk_idx) else {
                out[done..done + step].fill(0);
                done += step;
                continue;
            };
            let Some(seg) = self.segments.get(entry.segment_idx) else {
                out[done..done + step].fill(0);
                done += step;
                continue;
            };

            if entry.compressed {
                let data = if let Some(cached) = cache_get(&self.cache, chunk_idx as u64) {
                    cached
                } else {
                    let rlen = usize::try_from(entry.raw_len)
                        .unwrap_or(0)
                        .min(MAX_CHUNK_BYTES);
                    let csize = usize::try_from(self.chunk_size)
                        .unwrap_or(32768)
                        .min(MAX_CHUNK_BYTES);
                    let mut comp = vec![0u8; rlen];
                    let got = seg.read_exact_or_eof(entry.offset, &mut comp)?;
                    let mut dec = Vec::with_capacity(csize);
                    let z = ZlibDecoder::new(&comp[..got]);
                    let _read = z.take(csize as u64).read_to_end(&mut dec).unwrap_or(0);
                    dec.resize(csize, 0);
                    let arc: Arc<[u8]> = Arc::from(dec);
                    cache_put(&self.cache, chunk_idx as u64, Arc::clone(&arc));
                    arc
                };
                if in_chunk + step <= data.len() {
                    out[done..done + step].copy_from_slice(&data[in_chunk..in_chunk + step]);
                } else {
                    out[done..done + step].fill(0);
                }
            } else {
                let phys = entry
                    .offset
                    .checked_add(in_chunk as u64)
                    .ok_or_else(invalid_data_overflow)?;
                let got = seg.read_exact_or_eof(phys, &mut out[done..done + step])?;
                if got < step {
                    out[done + got..done + step].fill(0);
                }
            }
            done += step;
        }
        Ok(done)
    }
}

fn open_e01_from_path(
    first_path: &Path,
    first_reader: Arc<dyn ReadAt>,
) -> Result<VirtualDiskReader, RecoveryError> {
    let mut segs: Vec<(PathBuf, Arc<dyn ReadAt>)> = vec![(first_path.to_path_buf(), first_reader)];
    if let Some(ext) = first_path.extension().and_then(|e| e.to_str())
        && (ext.eq_ignore_ascii_case("e01"))
    {
        let upper = ext.starts_with('E');
        let stem = first_path.with_extension("");
        for idx in 2u32..=99 {
            let next_ext = if upper {
                format!("E{idx:02}")
            } else {
                format!("e{idx:02}")
            };
            let p = PathBuf::from(format!("{}.{next_ext}", stem.display()));
            if !p.is_file() {
                break;
            }
            let sf = Arc::new(SourceFile::open_raw(&p)?);
            segs.push((p, sf));
        }
    }
    open_e01_segments(segs)
}

fn open_e01_segments(
    segments: Vec<(PathBuf, Arc<dyn ReadAt>)>,
) -> Result<VirtualDiskReader, RecoveryError> {
    let mut backing_paths = Vec::with_capacity(segments.len());
    let mut readers = Vec::with_capacity(segments.len());
    let mut sectors_per_chunk: u64 = 64;
    let mut bytes_per_sector: u32 = 512;
    let mut total_sectors: u64 = 0;
    let mut chunks = Vec::new();

    for (seg_idx, (path, seg_reader)) in segments.into_iter().enumerate() {
        if !path.as_os_str().is_empty() {
            backing_paths.push(path);
        }
        let seg_len = seg_reader.len()?;
        if seg_len < 13 + 76 {
            return Err(fmt_err("E01 segment truncated"));
        }
        let mut magic = [0u8; 13];
        if seg_reader.read_exact_or_eof(0, &mut magic)? < 13 || magic[..8] != EWF_MAGIC {
            return Err(fmt_err("E01 invalid EVF segment magic"));
        }

        let mut pos = 13u64;
        let mut last_sectors_end = seg_len;
        let mut sections_seen = 0usize;

        while pos + 76 <= seg_len && sections_seen < 4096 {
            sections_seen += 1;
            let mut shdr = [0u8; 76];
            if seg_reader.read_exact_or_eof(pos, &mut shdr)? < 76 {
                break;
            }
            let nul = shdr[..16].iter().position(|&b| b == 0).unwrap_or(16);
            let sec_type = std::str::from_utf8(&shdr[..nul]).unwrap_or("");
            let next_off = read_le_u64(&shdr, 16).unwrap_or(0);
            let sec_size = read_le_u64(&shdr, 24).unwrap_or(0);
            let payload_off = pos + 76;
            let payload_len = sec_size.saturating_sub(76);

            match sec_type {
                "volume" | "disk" => {
                    if payload_len >= 24 {
                        let mut vbuf = [0u8; 32];
                        let n = seg_reader.read_exact_or_eof(payload_off, &mut vbuf)?;
                        if n >= 24 {
                            let spc = u64::from(read_le_u32(&vbuf, 8).unwrap_or(64));
                            let bps = read_le_u32(&vbuf, 12).unwrap_or(512);
                            let sc = read_le_u64(&vbuf, 16).unwrap_or(0);
                            if (1..=65536).contains(&spc) {
                                sectors_per_chunk = spc;
                            }
                            if bps >= 512 && bps.is_power_of_two() && bps <= 65536 {
                                bytes_per_sector = bps;
                            }
                            if sc > 0 {
                                total_sectors = sc;
                            }
                        }
                    }
                }
                "sectors" => {
                    last_sectors_end = pos.saturating_add(sec_size).min(seg_len);
                }
                "table" => {
                    if payload_len >= 24 {
                        let mut thdr = [0u8; 24];
                        if seg_reader.read_exact_or_eof(payload_off, &mut thdr)? == 24 {
                            let entry_count = (read_le_u32(&thdr, 0).unwrap_or(0) as usize)
                                .min(MAX_TABLE_ENTRIES);
                            let base_offset = read_le_u64(&thdr, 8).unwrap_or(0);
                            let entries_bytes = entry_count.saturating_mul(4);
                            if payload_off + 24 + entries_bytes as u64 <= seg_len {
                                let mut raw_entries = vec![0u8; entries_bytes];
                                if seg_reader
                                    .read_exact_or_eof(payload_off + 24, &mut raw_entries)?
                                    == entries_bytes
                                {
                                    let mut parsed = Vec::with_capacity(entry_count);
                                    for c in raw_entries.as_chunks::<4>().0 {
                                        let v = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                                        let compressed = (v & 0x8000_0000) != 0;
                                        let off =
                                            base_offset.saturating_add(u64::from(v & 0x7FFF_FFFF));
                                        parsed.push((off, compressed));
                                    }
                                    for i in 0..parsed.len() {
                                        let (off, compressed) = parsed[i];
                                        let next_c_off = parsed
                                            .get(i + 1)
                                            .map_or(last_sectors_end.min(pos), |&(o, _)| o);
                                        let raw_len = next_c_off.saturating_sub(off);
                                        chunks.push(E01ChunkEntry {
                                            segment_idx: seg_idx,
                                            offset: off,
                                            raw_len,
                                            compressed,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                "done" | "next" => break,
                _ => {}
            }

            if next_off <= pos || next_off >= seg_len {
                break;
            }
            pos = next_off;
        }
        readers.push(seg_reader);
    }

    let chunk_size = sectors_per_chunk
        .checked_mul(u64::from(bytes_per_sector))
        .ok_or_else(|| fmt_err("E01 chunk size overflow"))?;
    if chunk_size == 0 || chunk_size > MAX_CHUNK_BYTES as u64 || chunks.is_empty() {
        return Err(fmt_err("E01 image contains no valid chunk table"));
    }
    let virtual_size = if total_sectors > 0 {
        total_sectors.saturating_mul(u64::from(bytes_per_sector))
    } else {
        (chunks.len() as u64).saturating_mul(chunk_size)
    }
    .min(MAX_VIRTUAL_DISK_BYTES);

    Ok(VirtualDiskReader {
        format: VirtualDiskFormat::E01,
        virtual_size,
        sector_size: bytes_per_sector,
        backing_paths,
        backend: VirtualDiskBackend::E01(E01State {
            segments: readers,
            chunk_size,
            chunks,
            cache: Mutex::new(ByteBoundedLru::new()),
        }),
    })
}

// ===========================================================================
// Pure-Rust Base64 decoder for DMG `blkx` `mish` XML blobs
// ===========================================================================

fn decode_base64_loose(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io_engine::MemorySource;
    use flate2::Compression;
    use flate2::write::{DeflateEncoder, ZlibEncoder};
    use std::io::Write;
    use tempfile::TempDir;

    fn encode_base64(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    #[test]
    fn vhd_fixed_and_dynamic_read_at_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        // 1. Fixed VHD
        let mut payload = vec![0u8; 8192];
        payload[512..528].copy_from_slice(b"VHD-FIXED-MARKER");
        let mut fixed = payload.clone();
        let mut footer = [0u8; 512];
        footer[..8].copy_from_slice(b"conectix");
        footer[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
        footer[48..56].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        footer[60..64].copy_from_slice(&2u32.to_be_bytes());
        fixed.extend_from_slice(&footer);

        let vhd_fixed =
            VirtualDiskReader::open_from_reader(Arc::new(MemorySource::new(fixed)), None)?
                .ok_or("expected VHD fixed")?;
        assert_eq!(vhd_fixed.format(), VirtualDiskFormat::VhdFixed);
        assert_eq!(vhd_fixed.len()?, 8192);
        let mut buf = [0u8; 16];
        vhd_fixed.read_exact_or_eof(512, &mut buf)?;
        assert_eq!(&buf, b"VHD-FIXED-MARKER");

        // 2. Dynamic VHD (2 blocks of 4096 bytes; block 0 sparse, block 1 allocated)
        let mut dyn_img = vec![0u8; 512 + 1024 + 512 + 512 + 4096 + 512];
        let mut df = [0u8; 512];
        df[..8].copy_from_slice(b"conectix");
        df[16..24].copy_from_slice(&512u64.to_be_bytes()); // cxsparse at 512
        df[48..56].copy_from_slice(&8192u64.to_be_bytes()); // 2 blocks
        df[60..64].copy_from_slice(&3u32.to_be_bytes()); // Dynamic
        dyn_img[..512].copy_from_slice(&df);
        let tail_start = dyn_img.len() - 512;
        dyn_img[tail_start..].copy_from_slice(&df);

        // cxsparse header at 512
        dyn_img[512..520].copy_from_slice(b"cxsparse");
        dyn_img[512 + 16..512 + 24].copy_from_slice(&1536u64.to_be_bytes()); // BAT at 1536
        dyn_img[512 + 28..512 + 32].copy_from_slice(&2u32.to_be_bytes());
        dyn_img[512 + 32..512 + 36].copy_from_slice(&4096u32.to_be_bytes());

        // BAT at 1536: block 0 = 0xFFFFFFFF (unallocated), block 1 = sector 4 (offset 2048)
        dyn_img[1536..1540].copy_from_slice(&u32::MAX.to_be_bytes());
        dyn_img[1540..1544].copy_from_slice(&4u32.to_be_bytes());

        // Block 1 at offset 2048: 512B bitmap (sector 0 present = 0x80), data at 2560
        dyn_img[2048] = 0x80;
        dyn_img[2560..2578].copy_from_slice(b"VHD-DYNAMIC-SECTOR");

        let vhd_dyn =
            VirtualDiskReader::open_from_reader(Arc::new(MemorySource::new(dyn_img)), None)?
                .ok_or("expected VHD dynamic")?;
        assert_eq!(vhd_dyn.format(), VirtualDiskFormat::VhdDynamic);
        let mut zbuf = [0xAAu8; 64];
        vhd_dyn.read_exact_or_eof(0, &mut zbuf)?;
        assert!(zbuf.iter().all(|&b| b == 0));
        let mut dbuf = [0u8; 18];
        vhd_dyn.read_exact_or_eof(4096, &mut dbuf)?;
        assert_eq!(&dbuf, b"VHD-DYNAMIC-SECTOR");
        Ok(())
    }

    #[test]
    fn vhdx_read_at_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        // Minimal 4 MiB VHDX file: header area 0..1 MiB, BAT at 1 MiB, Metadata at 2 MiB, payload block 0 at 3 MiB.
        let mut img = vec![0u8; 4 * 1024 * 1024];
        img[..8].copy_from_slice(b"vhdxfile");
        // Active header at 64 KiB
        img[0x10000..0x10004].copy_from_slice(b"head");
        img[0x10008..0x10010].copy_from_slice(&1u64.to_le_bytes());
        // Region table at 192 KiB
        img[0x30000..0x30004].copy_from_slice(b"regi");
        img[0x30008..0x3000C].copy_from_slice(&2u32.to_le_bytes());
        // Entry 0: BAT at 1 MiB, len 64 KiB
        img[0x30010..0x30020].copy_from_slice(&VHDX_REGION_BAT_GUID);
        img[0x30020..0x30028].copy_from_slice(&(1024 * 1024u64).to_le_bytes());
        img[0x30028..0x3002C].copy_from_slice(&(64 * 1024u32).to_le_bytes());
        // Entry 1: Metadata at 2 MiB, len 64 KiB
        img[0x30030..0x30040].copy_from_slice(&VHDX_REGION_META_GUID);
        img[0x30040..0x30048].copy_from_slice(&(2 * 1024 * 1024u64).to_le_bytes());
        img[0x30048..0x3004C].copy_from_slice(&(64 * 1024u32).to_le_bytes());

        // BAT entry 0: state = 6 (FULLY_PRESENT), file offset = 3 MiB
        let bat_val = (3 * 1024 * 1024u64) | 6;
        img[0x10_0000..0x10_0008].copy_from_slice(&bat_val.to_le_bytes());

        // Metadata table at 2 MiB
        let m = 0x20_0000usize;
        img[m..m + 8].copy_from_slice(b"metadata");
        img[m + 10..m + 12].copy_from_slice(&3u16.to_le_bytes());
        // Item 0: File Parameters (block_size = 1 MiB) at rel 0x1000
        img[m + 32..m + 48].copy_from_slice(&VHDX_META_FILE_PARAMS_GUID);
        img[m + 48..m + 52].copy_from_slice(&0x1000u32.to_le_bytes());
        img[m + 52..m + 56].copy_from_slice(&8u32.to_le_bytes());
        img[m + 0x1000..m + 0x1004].copy_from_slice(&(1024 * 1024u32).to_le_bytes());
        // Item 1: Virtual Size = 2 MiB at rel 0x1010
        img[m + 64..m + 80].copy_from_slice(&VHDX_META_VIRTUAL_SIZE_GUID);
        img[m + 80..m + 84].copy_from_slice(&0x1010u32.to_le_bytes());
        img[m + 84..m + 88].copy_from_slice(&8u32.to_le_bytes());
        img[m + 0x1010..m + 0x1018].copy_from_slice(&(2 * 1024 * 1024u64).to_le_bytes());
        // Item 2: Logical Sector Size = 512 at rel 0x1020
        img[m + 96..m + 112].copy_from_slice(&VHDX_META_SECTOR_SIZE_GUID);
        img[m + 112..m + 116].copy_from_slice(&0x1020u32.to_le_bytes());
        img[m + 116..m + 120].copy_from_slice(&4u32.to_le_bytes());
        img[m + 0x1020..m + 0x1024].copy_from_slice(&512u32.to_le_bytes());

        // Payload at 3 MiB + 4096
        img[0x30_1000..0x30_100E].copy_from_slice(b"VHDX-LIVE-DATA");

        let vhdx = VirtualDiskReader::open_from_reader(Arc::new(MemorySource::new(img)), None)?
            .ok_or("expected VHDX")?;
        assert_eq!(vhdx.format(), VirtualDiskFormat::Vhdx);
        assert_eq!(vhdx.len()?, 2 * 1024 * 1024);
        let mut buf = [0u8; 14];
        vhdx.read_exact_or_eof(4096, &mut buf)?;
        assert_eq!(&buf, b"VHDX-LIVE-DATA");
        // Block 1 unallocated -> zeros
        let mut z = [1u8; 32];
        vhdx.read_exact_or_eof(1024 * 1024, &mut z)?;
        assert!(z.iter().all(|&b| b == 0));
        Ok(())
    }

    #[test]
    fn qcow2_uncompressed_and_deflate_clusters_roundtrip() -> Result<(), Box<dyn std::error::Error>>
    {
        // cluster_bits = 12 (4096 bytes), virtual_size = 12288 (3 clusters)
        // Cluster 0: header (0x0000)
        // Cluster 1: L1 table (0x1000)
        // Cluster 2: L2 table (0x2000)
        // Cluster 3: uncompressed data for guest cluster 0 (0x3000)
        // Cluster 4: raw deflate compressed data for guest cluster 1 (0x4000)
        let mut img = vec![0u8; 6 * 4096];
        img[..4].copy_from_slice(b"QFI\xFB");
        img[4..8].copy_from_slice(&3u32.to_be_bytes());
        img[20..24].copy_from_slice(&12u32.to_be_bytes()); // cluster_bits = 12
        img[24..32].copy_from_slice(&12288u64.to_be_bytes());
        img[36..40].copy_from_slice(&1u32.to_be_bytes()); // l1_size = 1
        img[40..48].copy_from_slice(&0x1000u64.to_be_bytes()); // l1_table_offset

        // L1[0] -> L2 at 0x2000
        img[0x1000..0x1008].copy_from_slice(&0x2000u64.to_be_bytes());
        // L2[0] -> uncompressed cluster at 0x3000
        img[0x2000..0x2008].copy_from_slice(&0x3000u64.to_be_bytes());
        img[0x3000..0x3010].copy_from_slice(b"QCOW2-RAW-CLUST0");

        // Guest cluster 1: raw deflate compressed at 0x4000
        let mut plain1 = vec![b'Z'; 4096];
        plain1[0..17].copy_from_slice(b"QCOW2-ZLIB-CLUST1");
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&plain1)?;
        let comp = enc.finish()?;
        let nb_csectors = (comp.len() as u64).div_ceil(512);
        img[0x4000..0x4000 + comp.len()].copy_from_slice(&comp);
        let x = 62u32 - (12 - 8); // 58
        let l2_comp = (1u64 << 62) | ((nb_csectors - 1) << x) | 0x4000u64;
        img[0x2008..0x2010].copy_from_slice(&l2_comp.to_be_bytes());

        let q = VirtualDiskReader::open_from_reader(Arc::new(MemorySource::new(img)), None)?
            .ok_or("expected QCOW2")?;
        assert_eq!(q.format(), VirtualDiskFormat::Qcow2);
        let mut b0 = [0u8; 16];
        q.read_exact_or_eof(0, &mut b0)?;
        assert_eq!(&b0, b"QCOW2-RAW-CLUST0");
        let mut b1 = vec![0u8; 4096];
        q.read_exact_or_eof(4096, &mut b1)?;
        assert_eq!(b1, plain1);
        let mut b2 = [9u8; 64];
        q.read_exact_or_eof(8192, &mut b2)?;
        assert!(b2.iter().all(|&b| b == 0));
        Ok(())
    }

    #[test]
    fn vmdk_sparse_stream_optimized_and_descriptor_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. VMDK streamOptimized with compressed grain
        let grain_bytes = 4096usize;
        let mut plain = vec![b'V'; grain_bytes];
        plain[..16].copy_from_slice(b"VMDK-STREAM-OPT!");
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&plain)?;
        let comp = enc.finish()?;

        // Layout: sec 0 header, sec 1 GD, sec 2 GT, sec 3 compressed grain (12B marker + comp)
        let mut img = vec![0u8; 512 * 10];
        img[..4].copy_from_slice(b"KDMV");
        img[4..8].copy_from_slice(&3u32.to_le_bytes()); // version
        img[8..12].copy_from_slice(&(1u32 << 16).to_le_bytes()); // compressed flag
        img[12..20].copy_from_slice(&16u64.to_le_bytes()); // capacity = 16 sectors (8192B)
        img[20..28].copy_from_slice(&8u64.to_le_bytes()); // grain_size = 8 sectors (4096B)
        img[44..48].copy_from_slice(&512u32.to_le_bytes()); // num_gtes_per_gt
        img[56..64].copy_from_slice(&1u64.to_le_bytes()); // gd_offset = sec 1
        img[77..79].copy_from_slice(&1u16.to_le_bytes()); // deflate
        // GD[0] -> GT at sec 2
        img[512..516].copy_from_slice(&2u32.to_le_bytes());
        // GT[0] -> grain at sec 3
        img[1024..1028].copy_from_slice(&3u32.to_le_bytes());
        // Grain marker at sec 3 (1536)
        img[1536..1544].copy_from_slice(&0u64.to_le_bytes());
        img[1544..1548].copy_from_slice(&(comp.len() as u32).to_le_bytes());
        img[1548..1548 + comp.len()].copy_from_slice(&comp);

        let v = VirtualDiskReader::open_from_reader(Arc::new(MemorySource::new(img)), None)?
            .ok_or("expected VMDK")?;
        assert_eq!(v.format(), VirtualDiskFormat::Vmdk);
        let mut got = vec![0u8; grain_bytes];
        v.read_exact_or_eof(0, &mut got)?;
        assert_eq!(got, plain);

        // 2. Descriptor VMDK with FLAT extent
        let tmp = TempDir::new()?;
        let flat = tmp.path().join("disk-flat.vmdk");
        let mut flat_bytes = vec![0u8; 4096];
        flat_bytes[100..115].copy_from_slice(b"VMDK-FLAT-EXT01");
        std::fs::write(&flat, &flat_bytes)?;
        let desc = tmp.path().join("disk.vmdk");
        std::fs::write(
            &desc,
            "# Disk DescriptorFile\nversion=1\nRW 8 FLAT \"disk-flat.vmdk\" 0\n",
        )?;
        let vd = VirtualDiskReader::open_if_virtual(&desc)?.ok_or("expected VMDK descriptor")?;
        assert_eq!(vd.format(), VirtualDiskFormat::Vmdk);
        let mut out = [0u8; 15];
        vd.read_exact_or_eof(100, &mut out)?;
        assert_eq!(&out, b"VMDK-FLAT-EXT01");
        Ok(())
    }

    #[test]
    fn dmg_sparsebundle_split_raw_and_e01_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        // 1. DMG (`koly` + zlib mish chunk)
        let mut dmg_plain = vec![b'D'; 4096];
        dmg_plain[..14].copy_from_slice(b"DMG-UDIF-ZLIB!");
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(&dmg_plain)?;
        let zbytes = z.finish()?;

        let mut mish = vec![0u8; 204 + 40 * 2];
        mish[..4].copy_from_slice(b"mish");
        mish[200..204].copy_from_slice(&2u32.to_be_bytes());
        // Chunk 0: zlib at offset 0, 8 sectors (4096B)
        mish[204..208].copy_from_slice(&0x8000_0005u32.to_be_bytes());
        mish[204 + 16..204 + 24].copy_from_slice(&8u64.to_be_bytes());
        mish[204 + 24..204 + 32].copy_from_slice(&0u64.to_be_bytes());
        mish[204 + 32..204 + 40].copy_from_slice(&(zbytes.len() as u64).to_be_bytes());
        // Terminator
        mish[244..248].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());

        let xml = format!(
            "<plist><dict><key>blkx</key><array><dict><key>Data</key><data>{}</data></dict></array></dict></plist>",
            encode_base64(&mish)
        );
        let mut dmg_img = zbytes.clone();
        let xml_off = dmg_img.len() as u64;
        dmg_img.extend_from_slice(xml.as_bytes());
        let mut koly = [0u8; 512];
        koly[..4].copy_from_slice(b"koly");
        koly[4..8].copy_from_slice(&4u32.to_be_bytes());
        koly[8..12].copy_from_slice(&512u32.to_be_bytes());
        koly[216..224].copy_from_slice(&xml_off.to_be_bytes());
        koly[224..232].copy_from_slice(&(xml.len() as u64).to_be_bytes());
        koly[492..500].copy_from_slice(&8u64.to_be_bytes());
        dmg_img.extend_from_slice(&koly);

        let dmg = VirtualDiskReader::open_from_reader(Arc::new(MemorySource::new(dmg_img)), None)?
            .ok_or("expected DMG")?;
        assert_eq!(dmg.format(), VirtualDiskFormat::Dmg);
        let mut dg = vec![0u8; 4096];
        dmg.read_exact_or_eof(0, &mut dg)?;
        assert_eq!(dg, dmg_plain);

        // 2. `.sparsebundle`
        let tmp = TempDir::new()?;
        let sb = tmp.path().join("backup.sparsebundle");
        std::fs::create_dir_all(sb.join("bands"))?;
        std::fs::write(
            sb.join("Info.plist"),
            "<plist><dict><key>band-size</key><integer>4096</integer><key>size</key><integer>8192</integer></dict></plist>",
        )?;
        let mut band1 = vec![0u8; 4096];
        band1[..17].copy_from_slice(b"SPARSEBUNDLE-BND1");
        std::fs::write(sb.join("bands/1"), &band1)?;
        let sbr = VirtualDiskReader::open_if_virtual(&sb)?.ok_or("expected sparsebundle")?;
        assert_eq!(sbr.format(), VirtualDiskFormat::SparseBundle);
        let mut sbo = [0u8; 17];
        sbr.read_exact_or_eof(4096, &mut sbo)?;
        assert_eq!(&sbo, b"SPARSEBUNDLE-BND1");

        // 3. Split Raw (`.001` + `.002`)
        let p1 = tmp.path().join("image.001");
        let p2 = tmp.path().join("image.002");
        std::fs::write(&p1, b"PART-ONE-1234567")?;
        std::fs::write(&p2, b"PART-TWO-890ABCD")?;
        let sr = VirtualDiskReader::open_if_virtual(&p1)?.ok_or("expected split raw")?;
        assert_eq!(sr.format(), VirtualDiskFormat::SplitRaw);
        assert_eq!(sr.len()?, 32);
        let mut sro = [0u8; 32];
        sr.read_exact_or_eof(0, &mut sro)?;
        assert_eq!(&sro, b"PART-ONE-1234567PART-TWO-890ABCD");

        // 4. E01 (single compressed chunk)
        let mut e01_plain = vec![b'E'; 4096];
        e01_plain[..15].copy_from_slice(b"E01-FORENSIC-OK");
        let mut ez = ZlibEncoder::new(Vec::new(), Compression::default());
        ez.write_all(&e01_plain)?;
        let ecomp = ez.finish()?;

        let mut e01 = Vec::new();
        e01.extend_from_slice(&EWF_MAGIC);
        e01.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x00]); // 13B header
        // volume section (76B header + 32B payload)
        let vol_off = e01.len() as u64;
        let sec_off = vol_off + 76 + 32;
        let mut vhdr = [0u8; 76];
        vhdr[..6].copy_from_slice(b"volume");
        vhdr[16..24].copy_from_slice(&sec_off.to_le_bytes());
        vhdr[24..32].copy_from_slice(&(76u64 + 32).to_le_bytes());
        e01.extend_from_slice(&vhdr);
        let mut vpay = [0u8; 32];
        vpay[4..8].copy_from_slice(&1u32.to_le_bytes()); // chunk_count
        vpay[8..12].copy_from_slice(&8u32.to_le_bytes()); // sectors_per_chunk (4096B)
        vpay[12..16].copy_from_slice(&512u32.to_le_bytes());
        vpay[16..24].copy_from_slice(&8u64.to_le_bytes()); // total sectors
        e01.extend_from_slice(&vpay);

        // sectors section
        let tbl_off = sec_off + 76 + ecomp.len() as u64;
        let mut shdr = [0u8; 76];
        shdr[..7].copy_from_slice(b"sectors");
        shdr[16..24].copy_from_slice(&tbl_off.to_le_bytes());
        shdr[24..32].copy_from_slice(&(76 + ecomp.len() as u64).to_le_bytes());
        e01.extend_from_slice(&shdr);
        let chunk_data_off = e01.len() as u64;
        e01.extend_from_slice(&ecomp);

        // table section
        let done_off = tbl_off + 76 + 24 + 4;
        let mut thdr = [0u8; 76];
        thdr[..5].copy_from_slice(b"table");
        thdr[16..24].copy_from_slice(&done_off.to_le_bytes());
        thdr[24..32].copy_from_slice(&(76u64 + 28).to_le_bytes());
        e01.extend_from_slice(&thdr);
        let mut tpay = [0u8; 28];
        tpay[0..4].copy_from_slice(&1u32.to_le_bytes()); // entry_count
        let entry = 0x8000_0000u32 | (chunk_data_off as u32);
        tpay[24..28].copy_from_slice(&entry.to_le_bytes());
        e01.extend_from_slice(&tpay);

        // done section
        let mut dhdr = [0u8; 76];
        dhdr[..4].copy_from_slice(b"done");
        e01.extend_from_slice(&dhdr);

        let er = VirtualDiskReader::open_from_reader(Arc::new(MemorySource::new(e01)), None)?
            .ok_or("expected E01")?;
        assert_eq!(er.format(), VirtualDiskFormat::E01);
        let mut eo = vec![0u8; 4096];
        er.read_exact_or_eof(0, &mut eo)?;
        assert_eq!(eo, e01_plain);
        Ok(())
    }

    #[test]
    fn corrupt_virtual_disk_headers_never_panic_or_oom() {
        let cases: &[&[u8]] = &[
            b"QFI\xFB\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF",
            b"vhdxfile\x00\x00\x00\x00\x00\x00\x00\x00",
            b"KDMV\x01\x00\x00\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF",
            &EWF_MAGIC,
        ];
        for raw in cases {
            let mut padded = raw.to_vec();
            padded.resize(1024, 0xFF);
            let res =
                VirtualDiskReader::open_from_reader(Arc::new(MemorySource::new(padded)), None);
            assert!(res.is_err() || matches!(res, Ok(None)));
        }
    }
}
