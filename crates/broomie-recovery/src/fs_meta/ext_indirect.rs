//! ext2/3 freed indirect block pointer map scanner.
//!
//! Adapted from `sudo-py-dev/reclaim` (`allocation/indirect.rs`) under the MIT License.

use tokio_util::sync::CancellationToken;

use crate::fs_meta::FreeExtentMap;
use crate::fs_meta::ext_journal::{ExtSuperblock, coalesce_block_numbers};
use crate::io_engine::ReadAt;
use crate::model::{
    MediaCategory, Recoverability, RecoveryCandidate, RecoveryTier, RecoveryTimestamps,
    ValidationLevel,
};

const MAX_INDIRECT_MAPS: usize = 200_000;

/// Scans unallocated ext2/3 blocks for freed indirect block-pointer tables and pairs them
/// with the 12 preceding direct blocks when a plausible file signature is detected.
pub fn scan_freed_indirect_maps(
    reader: &dyn ReadAt,
    sb: &ExtSuperblock,
    free_map: &FreeExtentMap,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Vec<RecoveryCandidate> {
    let bs = usize::try_from(sb.block_size).unwrap_or(4096);
    let mut blk_buf = vec![0u8; bs];
    let mut direct_probe = [0u8; 16];
    let mut maps_checked = 0usize;
    let mut out = Vec::new();

    for range in &free_map.free_ranges {
        let mut off = range.offset;
        let end = range.offset.saturating_add(range.length);
        while off.saturating_add(sb.block_size) <= end {
            if cancel.is_cancelled() || maps_checked >= MAX_INDIRECT_MAPS {
                return out;
            }
            maps_checked += 1;

            if reader.read_exact_or_eof(off, &mut blk_buf).unwrap_or(0) == bs
                && let Some(ptrs) = parse_indirect_block_table(&blk_buf, sb.total_blocks)
            {
                let map_blk = off / sb.block_size;
                // Heuristic: in classic ext2/3 contiguous allocation, the 12 direct blocks often
                // immediately precede the indirect map block (`map_blk - 12 .. map_blk`).
                if map_blk >= 12 {
                    let first_direct = map_blk - 12;
                    let first_off = first_direct.saturating_mul(sb.block_size);
                    if reader
                        .read_exact_or_eof(first_off, &mut direct_probe)
                        .unwrap_or(0)
                        >= 8
                        && looks_like_known_header(&direct_probe)
                    {
                        let mut full_blocks: Vec<u64> = (first_direct..map_blk).collect();
                        full_blocks.extend_from_slice(&ptrs);
                        let extents = coalesce_block_numbers(&full_blocks, sb.block_size);
                        let size_bytes = (full_blocks.len() as u64).saturating_mul(sb.block_size);
                        let id = *next_candidate_id;
                        *next_candidate_id += 1;
                        out.push(RecoveryCandidate {
                            id,
                            tier: RecoveryTier::FilesystemMetadata,
                            kind: "ext Indirect Block Map".to_string(),
                            category: MediaCategory::Other,
                            extension: "bin".to_string(),
                            original_name: Some(format!("ext_indirect_{first_direct}.bin")),
                            virtual_path: Some(format!(
                                "[Orphaned Files]/ext_indirect_{first_direct}.bin"
                            )),
                            offset: first_off,
                            extents,
                            size_bytes,
                            validation: ValidationLevel::Heuristic,
                            recoverability: Recoverability::Unverified,
                            timestamps: RecoveryTimestamps::default(),
                            resident_data: None,
                        });
                    }
                }
            }
            off = off.saturating_add(sb.block_size);
        }
    }

    out
}

fn parse_indirect_block_table(buf: &[u8], total_blocks: u64) -> Option<Vec<u64>> {
    let mut ptrs = Vec::new();
    let mut zero_seen = false;
    let mut prev = 0u64;
    let mut monotonic_count = 0usize;

    for chunk in buf.as_chunks::<4>().0 {
        let val = u64::from(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        if val == 0 {
            zero_seen = true;
            continue;
        }
        if zero_seen || val >= total_blocks || val < 2 {
            return None;
        }
        if val > prev {
            monotonic_count += 1;
        }
        prev = val;
        ptrs.push(val);
    }

    // Require at least 4 valid block pointers and mostly increasing order to suppress noise.
    if ptrs.len() >= 4 && monotonic_count * 2 >= ptrs.len() {
        Some(ptrs)
    } else {
        None
    }
}

fn looks_like_known_header(b: &[u8]) -> bool {
    b.starts_with(b"\x89PNG\r\n\x1a\n")
        || b.starts_with(b"\xFF\xD8\xFF")
        || b.starts_with(b"%PDF-1.")
        || b.starts_with(b"PK\x03\x04")
        || b.starts_with(b"SQLite format 3\0")
        || b.starts_with(b"GIF87a")
        || b.starts_with(b"GIF89a")
}
