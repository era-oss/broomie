//! Apple HFS+ / HFSX Volume Header (`"H+"` / `"HX"`), Allocation File free-block bitmap,
//! and Catalog B-tree probe.
//!
//! Adapted from `sudo-py-dev/reclaim` (`allocation/hfs.rs`) under the MIT License.

use tokio_util::sync::CancellationToken;

use crate::fs_meta::{FilesystemKind, FreeExtentMap, FsMetadataScan, MAX_BITMAP_BYTES};
use crate::io_engine::ReadAt;
use crate::model::{Extent, RecoveryError};

/// Scans an HFS+ / HFSX volume header for its Allocation File bitmap and probes the Catalog B-tree.
pub fn scan_hfs(
    reader: &dyn ReadAt,
    _next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let source_len = reader.len()?;
    let mut vh = [0u8; 512];
    let n = reader.read_exact_or_eof(1024, &mut vh)?;
    if n < 512 || (&vh[0..2] != b"H+" && &vh[0..2] != b"HX") {
        return Err(RecoveryError::InvalidFormat(
            "invalid HFS+ Volume Header signature".to_string(),
        ));
    }

    let block_size = u64::from(u32::from_be_bytes([vh[40], vh[41], vh[42], vh[43]]));
    let total_blocks = u64::from(u32::from_be_bytes([vh[44], vh[45], vh[46], vh[47]]));
    if block_size < 512 || !block_size.is_power_of_two() || total_blocks == 0 {
        return Err(RecoveryError::InvalidFormat(
            "invalid HFS+ block geometry".to_string(),
        ));
    }

    // Allocation file ForkData starts at offset 112 in VolumeHeader (logical_size at +112,
    // 8 extents at +128).
    let alloc_logical_size = u64::from_be_bytes(arr8(&vh, 112));
    let alloc_extents = parse_hfs_extents(&vh[128..192], block_size);

    let mut free_map = None;
    if !cancel.is_cancelled() && alloc_logical_size > 0 && !alloc_extents.is_empty() {
        let cap = usize::try_from(alloc_logical_size.min(MAX_BITMAP_BYTES as u64))
            .unwrap_or(MAX_BITMAP_BYTES);
        let mut bitmap = Vec::with_capacity(cap);
        for ext in alloc_extents {
            if bitmap.len() >= cap {
                break;
            }
            let rem = cap - bitmap.len();
            let step = usize::try_from(ext.length.min(rem as u64)).unwrap_or(rem);
            let old = bitmap.len();
            bitmap.resize(old + step, 0);
            let got = reader.read_exact_or_eof(ext.offset, &mut bitmap[old..old + step])?;
            bitmap.truncate(old + got);
        }
        // HFS+ Allocation File uses MSB-first bit ordering.
        free_map = Some(FreeExtentMap::from_bitmap(
            &bitmap,
            0,
            block_size,
            total_blocks,
            source_len,
            true,
        ));
    }

    // Probe Catalog File B-tree header (ForkData at offset 272, extents at +288) for diagnostics.
    let mut warnings = Vec::new();
    let catalog_extents = parse_hfs_extents(&vh[288..352], block_size);
    if let Some(first_cat) = catalog_extents.first() {
        let mut hdr = [0u8; 32];
        if reader
            .read_exact_or_eof(first_cat.offset, &mut hdr)
            .unwrap_or(0)
            >= 14
        {
            let node_kind = hdr[8] as i8;
            if node_kind != 1 {
                warnings.push(
                    "HFS+ Catalog B-tree header node not in expected state; falling back to unused-space carving."
                        .to_string(),
                );
            }
        }
    }

    Ok(FsMetadataScan {
        filesystem: FilesystemKind::HfsPlus,
        free_map,
        candidates: Vec::new(),
        dir_nodes: Vec::new(),
        warnings,
    })
}

fn parse_hfs_extents(raw_64: &[u8], block_size: u64) -> Vec<Extent> {
    let mut out = Vec::new();
    for chunk in raw_64.as_chunks::<8>().0 {
        let start_blk = u64::from(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        let blk_count = u64::from(u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]));
        if blk_count == 0 {
            continue;
        }
        out.push(Extent {
            offset: start_blk.saturating_mul(block_size),
            length: blk_count.saturating_mul(block_size),
        });
    }
    out
}

const fn arr8(b: &[u8], off: usize) -> [u8; 8] {
    [
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ]
}
