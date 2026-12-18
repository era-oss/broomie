//! Automated Blind RAID Geometry Solver (`broomie recover raid-solve`).
//!
//! When `mdadm`, LVM, or NAS RAID superblocks are wiped or missing, this engine automatically
//! probes candidate RAID geometries (`RAID-0`, `RAID-1`, `RAID-5`, `RAID-6`, `RAID-10`), disk
//! ordering permutations (strictly bounded), chunk sizes (`16 KiB` .. `1 MiB`), and parity
//! rotation layouts (`LeftSymmetric`, `LeftAsymmetric`, `RightSymmetric`, `RightAsymmetric`).
//!
//! Scoring combines:
//! 1. **Parity-XOR zero-rate** (RAID-5) and **Reed-Solomon `P`/`Q` syndrome match** (RAID-6) /
//!    **mirror equality rate** (RAID-1/10).
//! 2. **Embedded filesystem superblock & MBR/GPT partition table alignment** through a read-only
//!    [`VirtualRaidReader`].
//! 3. **Block-entropy & stripe-boundary continuity** across consecutive logical chunks.
//!
//! Strictly `O_RDONLY`: zero bytes are ever written to member images or devices.

use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::fs_meta::{FilesystemKind, detect_filesystem};
use crate::io_engine::{ReadAt, SliceReadAt};
use crate::model::{
    RecoveryError, VirtualRaidConfig, VirtualRaidLayout, VirtualRaidLevel, VirtualRaidMemberSpec,
};
use crate::virtual_raid::{VirtualRaidReader, compute_raid6_pq_into};

/// Default candidate stripe chunk sizes probed by the blind RAID solver (`16 KiB` .. `1 MiB`).
pub const DEFAULT_SOLVER_CHUNK_SIZES: &[u64] = &[
    16 * 1024,
    32 * 1024,
    64 * 1024,
    128 * 1024,
    256 * 1024,
    512 * 1024,
    1024 * 1024,
];

/// Default maximum disk-order permutations evaluated (`6! = 720`).
pub const DEFAULT_MAX_PERMUTATIONS: usize = 720;

/// Configuration for [`solve_blind_raid`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindRaidSolverConfig {
    /// Candidate chunk sizes in bytes (default: `16K`, `32K`, `64K`, `128K`, `256K`, `512K`, `1M`).
    pub chunk_sizes: Vec<u64>,
    /// Candidate member data start offsets in bytes (default: `[0]`).
    pub data_offsets: Vec<u64>,
    /// Maximum disk-order permutations evaluated (hard-capped at `720`).
    pub max_permutations: usize,
    /// Maximum number of logical chunks probed for entropy/continuity scoring.
    pub max_probe_chunks: usize,
    /// Maximum number of top ranked candidates returned.
    pub top_k: usize,
    /// Logical sector size in bytes (default: `512`).
    pub sector_size: u32,
}

impl Default for BlindRaidSolverConfig {
    fn default() -> Self {
        Self {
            chunk_sizes: DEFAULT_SOLVER_CHUNK_SIZES.to_vec(),
            data_offsets: vec![0],
            max_permutations: DEFAULT_MAX_PERMUTATIONS,
            max_probe_chunks: 32,
            top_k: 10,
            sector_size: 512,
        }
    }
}

/// Ranked candidate RAID geometry discovered by [`solve_blind_raid`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindRaidCandidate {
    /// 1-based rank (`1` = highest confidence).
    pub rank: usize,
    /// Overall confidence score in `0.0..=1.0`.
    pub confidence: f64,
    /// Candidate RAID level.
    pub level: VirtualRaidLevel,
    /// Candidate parity/copy rotation layout.
    pub layout: VirtualRaidLayout,
    /// Candidate chunk size in bytes.
    pub chunk_size_bytes: u64,
    /// Candidate data start offset on each member in bytes.
    pub data_offset_bytes: u64,
    /// Mapping from RAID slot index -> input disk index (e.g. `[2, 0, 1]`).
    pub disk_order: Vec<usize>,
    /// Fraction (`0.0..=1.0`) of non-zero stripe bytes satisfying XOR/P+Q/mirror invariants.
    pub parity_score: f64,
    /// Stripe-boundary byte-distribution & entropy continuity score (`0.0..=1.0`).
    pub entropy_continuity_score: f64,
    /// Embedded filesystem detected at logical offset 0 (or inside first partition), if any.
    pub detected_filesystem: Option<String>,
    /// Embedded partition table detected at logical offset 0 (`MBR` / `GPT`), if any.
    pub detected_partition_table: Option<String>,
    /// Human-readable evidence summary explaining why this candidate scored as it did.
    pub reasons: Vec<String>,
    /// Ready-to-run `broomie recover raid-scan ...` command string for this geometry.
    pub raid_scan_command: String,
}

/// Complete report produced by [`solve_blind_raid`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindRaidSolveReport {
    /// Number of input member disks provided.
    pub disk_count: usize,
    /// Total candidate geometries evaluated.
    pub candidates_evaluated: usize,
    /// Top-ranked candidate geometries sorted by descending confidence.
    pub candidates: Vec<BlindRaidCandidate>,
    /// Non-fatal diagnostic notes.
    pub warnings: Vec<String>,
}

/// Automatically solves candidate RAID geometries across `disks` (strictly read-only).
///
/// `disk_labels` optionally carries the CLI/display paths for building `raid_scan_command`.
pub fn solve_blind_raid(
    disks: &[Arc<dyn ReadAt>],
    disk_labels: &[Option<PathBuf>],
    config: &BlindRaidSolverConfig,
) -> Result<BlindRaidSolveReport, RecoveryError> {
    let n = disks.len();
    if n < 2 {
        return Err(RecoveryError::InvalidFormat(
            "blind RAID solver requires at least 2 member disks".to_string(),
        ));
    }

    let mut min_len = u64::MAX;
    for d in disks {
        min_len = min_len.min(d.len()?);
    }
    if min_len < 4096 {
        return Err(RecoveryError::InvalidFormat(
            "member disks must be at least 4096 bytes for blind RAID solving".to_string(),
        ));
    }

    let mut warnings = Vec::new();
    let max_perms = config.max_permutations.clamp(1, DEFAULT_MAX_PERMUTATIONS);
    let perms = generate_bounded_permutations(n, max_perms);
    if factorial_capped(n) > max_perms {
        warnings.push(format!(
            "Member count {n} exceeds full permutation cap ({max_perms}); evaluating bounded permutation subset."
        ));
    }

    let chunk_sizes: Vec<u64> = if config.chunk_sizes.is_empty() {
        DEFAULT_SOLVER_CHUNK_SIZES.to_vec()
    } else {
        config
            .chunk_sizes
            .iter()
            .copied()
            .filter(|&c| c >= 4096 && c.is_power_of_two() && c <= 16 * 1024 * 1024)
            .collect()
    };
    let data_offsets: Vec<u64> = if config.data_offsets.is_empty() {
        vec![0]
    } else {
        config.data_offsets.clone()
    };

    let mut raw_candidates: Vec<BlindRaidCandidate> = Vec::new();
    let mut candidates_evaluated = 0usize;

    for &data_offset in &data_offsets {
        if data_offset >= min_len {
            continue;
        }
        let usable = min_len - data_offset;

        // 1. Pre-compute order-independent RAID-1 equality & RAID-5 XOR zero-rate at this offset.
        let raid1_match = measure_raid1_equality(disks, data_offset, usable);
        let raid5_xor = measure_raid5_xor_zero_rate(disks, data_offset, usable);

        // Evaluate RAID-1 (order-invariant).
        {
            let order: Vec<usize> = (0..n).collect();
            let cand = evaluate_candidate(
                disks,
                disk_labels,
                VirtualRaidLevel::Raid1,
                VirtualRaidLayout::LeftSymmetric,
                64 * 1024,
                data_offset,
                &order,
                raid1_match,
                config.sector_size,
                config.max_probe_chunks,
            );
            candidates_evaluated += 1;
            if let Some(c) = cand {
                raw_candidates.push(c);
            }
        }

        // Filter chunk sizes that fit at least 2 stripes on the disks (or 1 stripe if tiny image).
        let valid_chunks: Vec<u64> = chunk_sizes
            .iter()
            .copied()
            .filter(|&cs| cs <= usable)
            .collect();

        for &chunk_size in &valid_chunks {
            // 2. RAID-5 (N >= 3): evaluate all 4 parity rotation layouts across permutations.
            if n >= 3 {
                let layouts = [
                    VirtualRaidLayout::LeftSymmetric,
                    VirtualRaidLayout::LeftAsymmetric,
                    VirtualRaidLayout::RightSymmetric,
                    VirtualRaidLayout::RightAsymmetric,
                ];
                // Only expand full permutation search when XOR zero-rate is promising OR small disk set.
                let perm_slice: &[Vec<usize>] = if raid5_xor >= 0.70 || perms.len() <= 24 {
                    &perms
                } else {
                    &perms[..perms.len().min(6)]
                };
                for &layout in &layouts {
                    for perm in perm_slice {
                        candidates_evaluated += 1;
                        if let Some(c) = evaluate_candidate(
                            disks,
                            disk_labels,
                            VirtualRaidLevel::Raid5,
                            layout,
                            chunk_size,
                            data_offset,
                            perm,
                            raid5_xor,
                            config.sector_size,
                            config.max_probe_chunks,
                        ) {
                            raw_candidates.push(c);
                        }
                    }
                }
            }

            // 3. RAID-6 (N >= 4): evaluate P+Q syndrome match across layouts and permutations.
            if n >= 4 {
                let layouts = [
                    VirtualRaidLayout::LeftSymmetric,
                    VirtualRaidLayout::LeftAsymmetric,
                    VirtualRaidLayout::RightSymmetric,
                    VirtualRaidLayout::RightAsymmetric,
                ];
                let perm_slice: &[Vec<usize>] = if perms.len() <= 24 {
                    &perms
                } else {
                    &perms[..perms.len().min(48)]
                };
                for &layout in &layouts {
                    for perm in perm_slice {
                        let pq_score = measure_raid6_pq_match(
                            disks,
                            perm,
                            layout,
                            chunk_size,
                            data_offset,
                            usable,
                        );
                        candidates_evaluated += 1;
                        if pq_score >= 0.50
                            && let Some(c) = evaluate_candidate(
                                disks,
                                disk_labels,
                                VirtualRaidLevel::Raid6,
                                layout,
                                chunk_size,
                                data_offset,
                                perm,
                                pq_score,
                                config.sector_size,
                                config.max_probe_chunks,
                            )
                        {
                            raw_candidates.push(c);
                        }
                    }
                }
            }

            // 4. RAID-10 (N >= 4, even): pair-equality scoring for Near layout.
            if n >= 4 && n.is_multiple_of(2) {
                let perm_slice = &perms[..perms.len().min(24)];
                for perm in perm_slice {
                    let r10_score = measure_raid10_near_match(disks, perm, data_offset, usable);
                    candidates_evaluated += 1;
                    if r10_score >= 0.70
                        && let Some(c) = evaluate_candidate(
                            disks,
                            disk_labels,
                            VirtualRaidLevel::Raid10,
                            VirtualRaidLayout::Raid10Near,
                            chunk_size,
                            data_offset,
                            perm,
                            r10_score,
                            config.sector_size,
                            config.max_probe_chunks,
                        )
                    {
                        raw_candidates.push(c);
                    }
                }
            }

            // 5. RAID-0 (N >= 2): evaluate permutations (especially when RAID-5 XOR is NOT high).
            let r0_perms = if raid5_xor < 0.70 {
                &perms[..perms.len().min(24)]
            } else {
                &perms[..perms.len().min(6)]
            };
            for perm in r0_perms {
                candidates_evaluated += 1;
                if let Some(c) = evaluate_candidate(
                    disks,
                    disk_labels,
                    VirtualRaidLevel::Raid0,
                    VirtualRaidLayout::LeftSymmetric,
                    chunk_size,
                    data_offset,
                    perm,
                    0.0,
                    config.sector_size,
                    config.max_probe_chunks,
                ) {
                    raw_candidates.push(c);
                }
            }
        }
    }

    // Sort deterministically by descending confidence, then parity_score, then continuity, then
    // level/chunk/order.
    raw_candidates.sort_by(|a, b| {
        b.confidence
            .total_cmp(&a.confidence)
            .then_with(|| b.parity_score.total_cmp(&a.parity_score))
            .then_with(|| {
                b.entropy_continuity_score
                    .total_cmp(&a.entropy_continuity_score)
            })
            .then_with(|| a.chunk_size_bytes.cmp(&b.chunk_size_bytes))
            .then_with(|| a.disk_order.cmp(&b.disk_order))
    });

    raw_candidates.truncate(config.top_k.max(1));
    for (idx, c) in raw_candidates.iter_mut().enumerate() {
        c.rank = idx + 1;
    }

    Ok(BlindRaidSolveReport {
        disk_count: n,
        candidates_evaluated,
        candidates: raw_candidates,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_candidate(
    disks: &[Arc<dyn ReadAt>],
    disk_labels: &[Option<PathBuf>],
    level: VirtualRaidLevel,
    layout: VirtualRaidLayout,
    chunk_size: u64,
    data_offset: u64,
    disk_order: &[usize],
    parity_score: f64,
    sector_size: u32,
    max_probe_chunks: usize,
) -> Option<BlindRaidCandidate> {
    let members: Vec<VirtualRaidMemberSpec> = disk_order
        .iter()
        .enumerate()
        .map(|(slot_index, &orig_idx)| VirtualRaidMemberSpec {
            slot_index,
            path: disk_labels.get(orig_idx).and_then(Clone::clone),
            data_offset_bytes: data_offset,
            member_size_bytes: None,
        })
        .collect();

    let ordered_readers: Vec<Option<Arc<dyn ReadAt>>> = disk_order
        .iter()
        .map(|&orig_idx| Some(Arc::clone(&disks[orig_idx])))
        .collect();

    let cfg = VirtualRaidConfig {
        level,
        layout,
        chunk_size_bytes: chunk_size,
        sector_size,
        members,
        raid10_copies: 2,
        array_size_bytes: None,
    };

    let reader = VirtualRaidReader::from_readers(cfg, ordered_readers).ok()?;

    // 1. Embedded partition table & filesystem superblock alignment.
    let (fs_opt, part_opt, sig_score) = probe_embedded_signatures(&reader);

    // 2. Stripe-boundary entropy & distribution continuity across consecutive logical chunks.
    let continuity = measure_chunk_boundary_continuity(&reader, chunk_size, max_probe_chunks);

    // 3. Combine scores into calibrated [0.0, 1.0] confidence.
    let parity_weight = match level {
        VirtualRaidLevel::Raid5 | VirtualRaidLevel::Raid6 => 0.42 * parity_score,
        VirtualRaidLevel::Raid1 | VirtualRaidLevel::Raid10 => 0.40 * parity_score,
        VirtualRaidLevel::Raid0 => 0.08, // No parity invariant to prove RAID-0 directly.
    };
    let sig_weight = 0.36 * sig_score;
    let cont_weight = 0.22 * continuity;

    // Penalize parity-based levels when parity invariant blatantly fails.
    let penalty = match level {
        VirtualRaidLevel::Raid5 | VirtualRaidLevel::Raid6 if parity_score < 0.25 => 0.45,
        VirtualRaidLevel::Raid1 | VirtualRaidLevel::Raid10 if parity_score < 0.50 => 0.45,
        _ => 0.0,
    };

    let confidence = (parity_weight + sig_weight + cont_weight - penalty).clamp(0.0, 1.0);

    let mut reasons = Vec::new();
    match level {
        VirtualRaidLevel::Raid5 => reasons.push(format!(
            "RAID-5 parity-XOR zero-rate: {:.1}%",
            parity_score * 100.0
        )),
        VirtualRaidLevel::Raid6 => reasons.push(format!(
            "RAID-6 P+Q syndrome match: {:.1}%",
            parity_score * 100.0
        )),
        VirtualRaidLevel::Raid1 => reasons.push(format!(
            "RAID-1 mirror byte agreement: {:.1}%",
            parity_score * 100.0
        )),
        VirtualRaidLevel::Raid10 => reasons.push(format!(
            "RAID-10 mirrored-pair agreement: {:.1}%",
            parity_score * 100.0
        )),
        VirtualRaidLevel::Raid0 => reasons.push("RAID-0 striped layout (no parity)".to_string()),
    }
    if let Some(ref pt) = part_opt {
        reasons.push(format!("Detected {pt} partition table at logical offset 0"));
    }
    if let Some(ref fs) = fs_opt {
        reasons.push(format!("Detected {fs} filesystem superblock"));
    }
    reasons.push(format!(
        "Chunk-boundary continuity score: {:.1}%",
        continuity * 100.0
    ));

    let raid_scan_command = build_raid_scan_command(
        level,
        layout,
        chunk_size,
        data_offset,
        disk_order,
        disk_labels,
    );

    Some(BlindRaidCandidate {
        rank: 0,
        confidence,
        level,
        layout,
        chunk_size_bytes: chunk_size,
        data_offset_bytes: data_offset,
        disk_order: disk_order.to_vec(),
        parity_score,
        entropy_continuity_score: continuity,
        detected_filesystem: fs_opt,
        detected_partition_table: part_opt,
        reasons,
        raid_scan_command,
    })
}

fn build_raid_scan_command(
    level: VirtualRaidLevel,
    layout: VirtualRaidLayout,
    chunk_size: u64,
    data_offset: u64,
    disk_order: &[usize],
    disk_labels: &[Option<PathBuf>],
) -> String {
    let lvl = match level {
        VirtualRaidLevel::Raid0 => "raid0",
        VirtualRaidLevel::Raid1 => "raid1",
        VirtualRaidLevel::Raid5 => "raid5",
        VirtualRaidLevel::Raid6 => "raid6",
        VirtualRaidLevel::Raid10 => "raid10",
    };
    let lay = match layout {
        VirtualRaidLayout::LeftSymmetric => "left-symmetric",
        VirtualRaidLayout::LeftAsymmetric => "left-asymmetric",
        VirtualRaidLayout::RightSymmetric => "right-symmetric",
        VirtualRaidLayout::RightAsymmetric => "right-asymmetric",
        VirtualRaidLayout::Raid10Near => "raid10-near",
        VirtualRaidLayout::Raid10Far => "raid10-far",
        VirtualRaidLayout::Raid10Offset => "raid10-offset",
    };

    let mut cmd = format!(
        "broomie recover raid-scan --level {lvl} --layout {lay} --chunk-size {chunk_size} --data-offset {data_offset}"
    );
    for &idx in disk_order {
        let label = disk_labels
            .get(idx)
            .and_then(|p| p.as_ref())
            .map_or_else(|| format!("disk{idx}.img"), |p| p.display().to_string());
        cmd.push_str(&format!(" --disk {label}"));
    }
    cmd
}

fn probe_embedded_signatures(reader: &VirtualRaidReader) -> (Option<String>, Option<String>, f64) {
    let mut score = 0.0f64;
    let mut part_table = None;
    let mut detected_fs = None;

    let mut head = [0u8; 4096];
    let got = reader.read_exact_or_eof(0, &mut head).unwrap_or(0);
    if got >= 520 && &head[512..520] == b"EFI PART" {
        part_table = Some("GPT".to_string());
        score += 0.45;
    } else if got >= 512 && head[510] == 0x55 && head[511] == 0xAA {
        // Check for at least one plausible MBR partition entry (non-zero type & LBA count).
        let mut first_part_off: Option<u64> = None;
        for slot in 0..4 {
            let e = 446 + slot * 16;
            let ptype = head[e + 4];
            let lba_start =
                u32::from_le_bytes([head[e + 8], head[e + 9], head[e + 10], head[e + 11]]);
            let lba_cnt =
                u32::from_le_bytes([head[e + 12], head[e + 13], head[e + 14], head[e + 15]]);
            if ptype != 0 && ptype != 0xEE && lba_start > 0 && lba_cnt > 0 {
                first_part_off = Some(u64::from(lba_start).saturating_mul(512));
                break;
            }
        }
        if let Some(p_off) = first_part_off {
            part_table = Some("MBR".to_string());
            score += 0.35;
            if let Ok(total_len) = reader.len()
                && p_off < total_len
            {
                // Probe filesystem inside first MBR partition.
                let slice_len = (total_len - p_off).min(512 * 1024);
                let mut tmp = vec![0u8; slice_len as usize];
                if reader.read_exact_or_eof(p_off, &mut tmp).unwrap_or(0) >= 4096 {
                    let mem = crate::io_engine::MemorySource::new(tmp);
                    if let Ok(fs) = detect_filesystem(&mem)
                        && fs != FilesystemKind::Unknown
                    {
                        detected_fs = Some(fs.to_string());
                        score += 0.55;
                    }
                }
            }
        }
    }

    if detected_fs.is_none()
        && let Ok(fs) = detect_filesystem(reader)
        && fs != FilesystemKind::Unknown
    {
        detected_fs = Some(fs.to_string());
        score += 0.85;
    }

    // Bonus for recognized embedded file signatures (JPEG, PNG, PDF, ZIP, ELF, SQLite) in first 64K.
    let probe_len = reader.len().unwrap_or(0).min(65536) as usize;
    if probe_len >= 512 {
        let mut sample = vec![0u8; probe_len];
        if let Ok(n) = reader.read_exact_or_eof(0, &mut sample) {
            let mut hits = 0usize;
            for off in (0..n.saturating_sub(16)).step_by(512) {
                let s = &sample[off..off + 16];
                if s.starts_with(b"\x89PNG\r\n\x1a\n")
                    || s.starts_with(b"%PDF-")
                    || s.starts_with(b"\xFF\xD8\xFF")
                    || s.starts_with(b"PK\x03\x04")
                    || s.starts_with(b"SQLite format 3\0")
                {
                    hits += 1;
                }
            }
            if hits > 0 {
                score += (hits as f64 * 0.10).min(0.25);
            }
        }
    }

    // Also allow SliceReadAt import usage without dead code if needed later.
    let _ = std::marker::PhantomData::<SliceReadAt>;

    (detected_fs, part_table, score.min(1.0))
}

fn measure_raid1_equality(disks: &[Arc<dyn ReadAt>], data_offset: u64, usable: u64) -> f64 {
    let sample_len = usable.min(256 * 1024) as usize;
    if sample_len == 0 {
        return 0.0;
    }
    let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(disks.len());
    for d in disks {
        let mut b = vec![0u8; sample_len];
        let got = d.read_exact_or_eof(data_offset, &mut b).unwrap_or(0);
        b.truncate(got);
        bufs.push(b);
    }
    let min_got = bufs.iter().map(Vec::len).min().unwrap_or(0);
    if min_got == 0 {
        return 0.0;
    }
    let mut non_zero = 0usize;
    let mut equal = 0usize;
    for i in 0..min_got {
        let first = bufs[0][i];
        let all_zero = bufs.iter().all(|b| b[i] == 0);
        if all_zero {
            continue;
        }
        non_zero += 1;
        if bufs[1..].iter().all(|b| b[i] == first) {
            equal += 1;
        }
    }
    if non_zero == 0 {
        0.0
    } else {
        equal as f64 / non_zero as f64
    }
}

fn measure_raid5_xor_zero_rate(disks: &[Arc<dyn ReadAt>], data_offset: u64, usable: u64) -> f64 {
    let sample_len = usable.min(512 * 1024) as usize;
    if sample_len == 0 || disks.len() < 3 {
        return 0.0;
    }
    let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(disks.len());
    for d in disks {
        let mut b = vec![0u8; sample_len];
        let got = d.read_exact_or_eof(data_offset, &mut b).unwrap_or(0);
        b.truncate(got);
        bufs.push(b);
    }
    let min_got = bufs.iter().map(Vec::len).min().unwrap_or(0);
    if min_got == 0 {
        return 0.0;
    }
    let mut non_zero = 0usize;
    let mut xor_zero = 0usize;
    for i in 0..min_got {
        let mut acc = 0u8;
        let mut any_nz = false;
        for b in &bufs {
            let v = b[i];
            if v != 0 {
                any_nz = true;
            }
            acc ^= v;
        }
        if !any_nz {
            continue;
        }
        non_zero += 1;
        if acc == 0 {
            xor_zero += 1;
        }
    }
    if non_zero == 0 {
        0.0
    } else {
        xor_zero as f64 / non_zero as f64
    }
}

fn measure_raid6_pq_match(
    disks: &[Arc<dyn ReadAt>],
    perm: &[usize],
    layout: VirtualRaidLayout,
    chunk_size: u64,
    data_offset: u64,
    usable: u64,
) -> f64 {
    let n = perm.len();
    if n < 4 || chunk_size == 0 {
        return 0.0;
    }
    let stripes = (usable / chunk_size).min(8);
    if stripes == 0 {
        return 0.0;
    }
    let probe_bytes = chunk_size.min(4096) as usize;
    let mut p_calc = vec![0u8; probe_bytes];
    let mut q_calc = vec![0u8; probe_bytes];
    let mut total_nz = 0usize;
    let mut matched = 0usize;

    for s in 0..stripes {
        let phys_off = data_offset.saturating_add(s.saturating_mul(chunk_size));
        let mut chunks = Vec::with_capacity(n);
        for &orig_idx in perm {
            let mut b = vec![0u8; probe_bytes];
            if disks[orig_idx]
                .read_exact_or_eof(phys_off, &mut b)
                .unwrap_or(0)
                < probe_bytes
            {
                return 0.0;
            }
            chunks.push(b);
        }

        // Compute P and Q slot positions matching `VirtualRaidReader` RAID-6 layout.
        let p_slot = match layout {
            VirtualRaidLayout::LeftSymmetric | VirtualRaidLayout::LeftAsymmetric => {
                (n - 2 + n - ((s as usize) % n)) % n
            }
            VirtualRaidLayout::RightSymmetric | VirtualRaidLayout::RightAsymmetric => {
                (s as usize) % n
            }
            _ => (n - 2 + n - ((s as usize) % n)) % n,
        };
        let q_slot = (p_slot + 1) % n;

        let mut data_slots = Vec::with_capacity(n - 2);
        match layout {
            VirtualRaidLayout::LeftSymmetric | VirtualRaidLayout::RightSymmetric => {
                for step in 1..=(n - 2) {
                    data_slots.push((q_slot + step) % n);
                }
            }
            _ => {
                for slot in 0..n {
                    if slot != p_slot && slot != q_slot {
                        data_slots.push(slot);
                    }
                }
            }
        }

        let data_refs: Vec<&[u8]> = data_slots
            .iter()
            .map(|&idx| chunks[idx].as_slice())
            .collect();
        if compute_raid6_pq_into(&data_refs, &mut p_calc, &mut q_calc).is_err() {
            continue;
        }
        for i in 0..probe_bytes {
            let any_nz = chunks.iter().any(|c| c[i] != 0);
            if !any_nz {
                continue;
            }
            total_nz += 1;
            if p_calc[i] == chunks[p_slot][i] && q_calc[i] == chunks[q_slot][i] {
                matched += 1;
            }
        }
    }

    if total_nz == 0 {
        0.0
    } else {
        matched as f64 / total_nz as f64
    }
}

fn measure_raid10_near_match(
    disks: &[Arc<dyn ReadAt>],
    perm: &[usize],
    data_offset: u64,
    usable: u64,
) -> f64 {
    let n = perm.len();
    if n < 4 || !n.is_multiple_of(2) {
        return 0.0;
    }
    let sample_len = usable.min(128 * 1024) as usize;
    let mut total_nz = 0usize;
    let mut matched = 0usize;

    for pair in perm.as_chunks::<2>().0 {
        let mut a = vec![0u8; sample_len];
        let mut b = vec![0u8; sample_len];
        let ga = disks[pair[0]]
            .read_exact_or_eof(data_offset, &mut a)
            .unwrap_or(0);
        let gb = disks[pair[1]]
            .read_exact_or_eof(data_offset, &mut b)
            .unwrap_or(0);
        let len = ga.min(gb);
        for i in 0..len {
            if a[i] == 0 && b[i] == 0 {
                continue;
            }
            total_nz += 1;
            if a[i] == b[i] {
                matched += 1;
            }
        }
    }
    if total_nz == 0 {
        0.0
    } else {
        matched as f64 / total_nz as f64
    }
}

fn measure_chunk_boundary_continuity(
    reader: &VirtualRaidReader,
    chunk_size: u64,
    max_probe_chunks: usize,
) -> f64 {
    let logical_len = reader.len().unwrap_or(0);
    if chunk_size < 512 || logical_len < chunk_size.saturating_mul(2) {
        return 0.5;
    }
    let total_chunks = (logical_len / chunk_size).min(max_probe_chunks.max(2) as u64);
    let win = 512usize.min(chunk_size as usize);

    let mut tail = vec![0u8; win];
    let mut head = vec![0u8; win];
    let mut sum_sim = 0.0f64;
    let mut count = 0usize;

    for c in 0..(total_chunks - 1) {
        let tail_off = (c + 1)
            .saturating_mul(chunk_size)
            .saturating_sub(win as u64);
        let head_off = (c + 1).saturating_mul(chunk_size);
        let gt = reader.read_exact_or_eof(tail_off, &mut tail).unwrap_or(0);
        let gh = reader.read_exact_or_eof(head_off, &mut head).unwrap_or(0);
        if gt < win || gh < win {
            break;
        }
        let tail_nz = tail.iter().any(|&b| b != 0);
        let head_nz = head.iter().any(|&b| b != 0);
        if !tail_nz && !head_nz {
            continue;
        }

        // Byte-histogram L1 similarity + Shannon entropy continuity + sequential byte adjacency.
        let hist_sim = histogram_l1_similarity(&tail, &head);
        let ent_sim = 1.0 - (shannon_entropy(&tail) - shannon_entropy(&head)).abs() / 8.0;
        let edge_sim = edge_continuity(&tail, &head);
        sum_sim += 0.45 * hist_sim + 0.30 * ent_sim + 0.25 * edge_sim;
        count += 1;
    }

    if count == 0 {
        0.5
    } else {
        (sum_sim / count as f64).clamp(0.0, 1.0)
    }
}

fn histogram_l1_similarity(a: &[u8], b: &[u8]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut ha = [0u32; 256];
    let mut hb = [0u32; 256];
    for &x in a {
        ha[x as usize] += 1;
    }
    for &x in b {
        hb[x as usize] += 1;
    }
    let na = a.len() as f64;
    let nb = b.len() as f64;
    let mut l1 = 0.0f64;
    for i in 0..256 {
        l1 += ((ha[i] as f64 / na) - (hb[i] as f64 / nb)).abs();
    }
    (1.0 - 0.5 * l1).clamp(0.0, 1.0)
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

fn edge_continuity(tail: &[u8], head: &[u8]) -> f64 {
    let Some(&last_b) = tail.last() else {
        return 0.0;
    };
    let Some(&first_b) = head.first() else {
        return 0.0;
    };
    let mut score = 0.0f64;
    // Both printable ASCII / whitespace text across boundary.
    let is_text = |b: u8| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b);
    if is_text(last_b) && is_text(first_b) {
        score += 0.6;
    }
    // Monotonic / close byte continuity (e.g. structured records, gradients, counters).
    let diff = last_b.abs_diff(first_b);
    if diff <= 4 {
        score += 0.4;
    } else if diff <= 16 {
        score += 0.2;
    }
    score.min(1.0)
}

fn factorial_capped(n: usize) -> usize {
    let mut acc = 1usize;
    for i in 2..=n {
        acc = acc.saturating_mul(i);
        if acc > 100_000 {
            return acc;
        }
    }
    acc
}

fn generate_bounded_permutations(n: usize, cap: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    let mut cur: Vec<usize> = (0..n).collect();
    heap_permute(n, &mut cur, cap, &mut out);
    out
}

fn heap_permute(k: usize, arr: &mut [usize], cap: usize, out: &mut Vec<Vec<usize>>) {
    if out.len() >= cap {
        return;
    }
    if k == 1 {
        out.push(arr.to_vec());
        return;
    }
    heap_permute(k - 1, arr, cap, out);
    for i in 0..(k - 1) {
        if out.len() >= cap {
            return;
        }
        if k.is_multiple_of(2) {
            arr.swap(i, k - 1);
        } else {
            arr.swap(0, k - 1);
        }
        heap_permute(k - 1, arr, cap, out);
    }
}
