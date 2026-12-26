//! Stage A Integration Tests for Milestone 5 (`v0.14.0`) in `broomie-recovery`:
//! - A1: `ddrescue -m` domain mapfiles, `--fill-mode`, bad-sector impact map & Thermal Pause
//! - A2: Streaming interleaved A/V `untrunc` (`MdatStrategy`, 2 MiB sliding window, A/V drift)
//! - A3: SleuthKit `mactime`-compatible MACB forensic timeline
//! - A4: Streaming 4 MiB overlapping unallocated keyword / regex search
//! - A5: Pure-Rust `BNSRLB01` NSRL Bloom filter & candidate filtering
//! - A6: `snapper diff` parser, pure tree diff & dry-run rollback validation
//! - A7: External TOML carving rules (`carving_rules.toml`, bounds validation & carver wiring)

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use broomie_platform::sha256_bytes;
use broomie_recovery::carver::carve_source;
use broomie_recovery::fs_meta::FreeExtentMap;
use broomie_recovery::{
    DdrescueMapRange, DdrescueMapfile, DdrescueOptions, DdrescuePhase, DdrescueRangeStatus, Extent,
    ExternalCarvingMatcher, KeywordSearchRequest, MacbEventKind, MdatStrategy, MediaCategory,
    MemorySource, NSRL_BLOOM_MAGIC, NsrlBloomFilter, ReadAt, Recoverability, RecoveryCandidate,
    RecoveryError, RecoveryScanConfig, RecoverySourceKind, RecoveryTier, RecoveryTimestamps,
    ScanCategories, ScanMode, SnapperChangeKind, SourceFile, ValidationLevel,
    analyze_bad_sector_impact, build_macb_timeline, carve_source_with_external_matcher,
    create_ddrescue_image_with_thermal, create_ddrescue_image_with_thermal_and_interval,
    diff_snapshot_trees_pure, fill_bad_sectors_in_image, filter_known_good_candidates,
    format_gnu_mapfile, format_mactime_csv, generate_domain_mapfile_from_free_map,
    intersect_domain_mapfile, load_external_carving_rules, loaded_external_carving_rule_count,
    parse_external_carving_rules, parse_gnu_mapfile, parse_isobmff_atoms,
    parse_snapper_status_output, repair_mp4_streaming, rollback_snapper_snapshot,
    search_unallocated_keywords, supported_carving_format_count,
};
use chrono::{TimeZone, Utc};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn Error>>;

struct FailingSectorSource {
    data: Vec<u8>,
    sector_size: u64,
    bad_sectors: Vec<u64>,
}

impl ReadAt for FailingSectorSource {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let avail = self.data.len() - start;
        let to_copy = avail.min(buf.len());
        let first_sec = offset / self.sector_size;
        let last_sec = (offset + to_copy as u64 - 1) / self.sector_size;
        for sec in first_sec..=last_sec {
            if self.bad_sectors.contains(&sec) {
                return Err(std::io::Error::other(format!("bad sector {sec}")));
            }
        }
        buf[..to_copy].copy_from_slice(&self.data[start..start + to_copy]);
        Ok(to_copy)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.data.len() as u64)
    }
}

// ===========================================================================
// A1: ddrescue -m Domain Mapfiles + --fill-mode + Thermal Pause
// ===========================================================================

#[test]
fn ddrescue_domain_mapfile_polarity_intersection_fill_mode_and_impact() -> TestResult {
    // 16 KiB total, free range [4096..12288)
    let total = 16 * 1024u64;
    let free_map = FreeExtentMap {
        total_bytes: total,
        cluster_size: 4096,
        free_ranges: vec![Extent {
            offset: 4096,
            length: 8192,
        }],
    };

    // rescue_allocated_only = true -> '+' (Finished) on allocated, '?' (NonTried) on free!
    let alloc_domain = generate_domain_mapfile_from_free_map(total, 512, &free_map, true);
    assert_eq!(alloc_domain.ranges.len(), 3);
    assert_eq!(
        alloc_domain.ranges[0],
        DdrescueMapRange {
            offset: 0,
            length: 4096,
            status: DdrescueRangeStatus::Finished,
        }
    );
    assert_eq!(
        alloc_domain.ranges[1],
        DdrescueMapRange {
            offset: 4096,
            length: 8192,
            status: DdrescueRangeStatus::NonTried,
        }
    );
    assert_eq!(
        alloc_domain.ranges[2],
        DdrescueMapRange {
            offset: 12_288,
            length: 4096,
            status: DdrescueRangeStatus::Finished,
        }
    );

    // rescue_allocated_only = false -> '+' on free ranges, '?' on allocated!
    let free_domain = generate_domain_mapfile_from_free_map(total, 512, &free_map, false);
    assert_eq!(free_domain.ranges[0].status, DdrescueRangeStatus::NonTried);
    assert_eq!(free_domain.ranges[1].status, DdrescueRangeStatus::Finished);
    assert_eq!(free_domain.ranges[2].status, DdrescueRangeStatus::NonTried);

    // Mismatched total_bytes must fail cleanly.
    let mut wrong_len = alloc_domain.clone();
    wrong_len.total_bytes = total + 512;
    assert!(matches!(
        intersect_domain_mapfile(&alloc_domain, &wrong_len),
        Err(RecoveryError::InvalidImageMap(_))
    ));

    // Base mapfile with BadSector at 2048..2560 (inside domain) and NonTrimmed at 4096..8192 (outside).
    let base = DdrescueMapfile {
        current_pos: 0,
        current_phase: DdrescuePhase::Trim,
        current_pass: 1,
        total_bytes: total,
        sector_size: 512,
        ranges: vec![
            DdrescueMapRange {
                offset: 0,
                length: 2048,
                status: DdrescueRangeStatus::Finished,
            },
            DdrescueMapRange {
                offset: 2048,
                length: 512,
                status: DdrescueRangeStatus::BadSector,
            },
            DdrescueMapRange {
                offset: 2560,
                length: 1536,
                status: DdrescueRangeStatus::NonTried,
            },
            DdrescueMapRange {
                offset: 4096,
                length: 4096,
                status: DdrescueRangeStatus::NonTrimmed,
            },
            DdrescueMapRange {
                offset: 8192,
                length: 8192,
                status: DdrescueRangeStatus::NonTried,
            },
        ],
        comments: Vec::new(),
    };

    let intersected = intersect_domain_mapfile(&base, &alloc_domain)?;
    // Inside domain: BadSector at 2048..2560 & NonTried at 2560..4096 & 12288..16384 preserved;
    // Outside domain (4096..12288): marked Finished so rescue skips it!
    assert!(intersected.ranges.iter().any(|r| r.offset == 2048
        && r.length == 512
        && r.status == DdrescueRangeStatus::BadSector));
    assert!(intersected.ranges.iter().any(|r| r.offset == 2560
        && r.length == 1536
        && r.status == DdrescueRangeStatus::NonTried));
    assert!(intersected.ranges.iter().any(|r| r.offset == 4096
        && r.length == 8192
        && r.status == DdrescueRangeStatus::Finished));

    // --fill-mode test: writes repeating marker ONLY to BadSector offsets in destination .img.
    let tmp = TempDir::new()?;
    let img_path = tmp.path().join("dest.img");
    let orig_img = vec![0xAAu8; total as usize];
    fs::write(&img_path, &orig_img)?;

    // Refuses empty marker and raw device path.
    assert!(matches!(
        fill_bad_sectors_in_image(&img_path, &base, b""),
        Err(RecoveryError::InvalidFormat(_))
    ));
    assert!(matches!(
        fill_bad_sectors_in_image(Path::new("/dev/sda"), &base, b"BAD!"),
        Err(RecoveryError::UnsafeTargetPath { .. })
    ));

    let fill_rep = fill_bad_sectors_in_image(&img_path, &base, b"BAD!")?;
    assert_eq!(fill_rep.bad_ranges_filled, 1);
    assert_eq!(fill_rep.bytes_filled, 512);
    let filled_bytes = fs::read(&img_path)?;
    assert!(filled_bytes[0..2048].iter().all(|&b| b == 0xAA));
    assert_eq!(&filled_bytes[2048..2052], b"BAD!");
    assert_eq!(&filled_bytes[2556..2560], b"BAD!");
    assert!(filled_bytes[2560..].iter().all(|&b| b == 0xAA));

    // Per-file corruption impact map.
    let cands = vec![
        RecoveryCandidate {
            id: 1,
            tier: RecoveryTier::FilesystemMetadata,
            kind: "Test".into(),
            category: MediaCategory::Document,
            extension: "txt".into(),
            original_name: Some("damaged.txt".into()),
            virtual_path: Some("/damaged.txt".into()),
            offset: 1024,
            extents: vec![Extent {
                offset: 1024,
                length: 2048,
            }],
            size_bytes: 2048,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps::default(),
            resident_data: None,
        },
        RecoveryCandidate {
            id: 2,
            tier: RecoveryTier::FilesystemMetadata,
            kind: "Test".into(),
            category: MediaCategory::Document,
            extension: "txt".into(),
            original_name: Some("clean.txt".into()),
            virtual_path: Some("/clean.txt".into()),
            offset: 12_288,
            extents: vec![Extent {
                offset: 12_288,
                length: 1024,
            }],
            size_bytes: 1024,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps::default(),
            resident_data: None,
        },
    ];
    let impacts = analyze_bad_sector_impact(&base, &cands);
    assert_eq!(impacts.len(), 1);
    assert_eq!(impacts[0].candidate_id, 1);
    assert_eq!(impacts[0].corrupted_bytes, 512);
    assert!((impacts[0].corrupted_percent - 25.0).abs() < 0.01);
    assert_eq!(
        impacts[0].affected_ranges,
        vec![Extent {
            offset: 2048,
            length: 512
        }]
    );

    Ok(())
}

#[test]
fn ddrescue_with_domain_and_thermal_pause_never_mutates_readonly_source() -> TestResult {
    let tmp = TempDir::new()?;
    let total = 32 * 1024u64; // 64 sectors of 512 B
    let mut src_bytes = vec![0u8; total as usize];
    for (i, b) in src_bytes.iter_mut().enumerate() {
        *b = ((i * 13 + 5) % 251) as u8;
    }

    let src_path = tmp.path().join("readonly_src.img");
    fs::write(&src_path, &src_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&src_path, fs::Permissions::from_mode(0o444))?;
    }
    let src_hash_before = sha256_bytes(&fs::read(&src_path)?);

    // Domain: rescue [0..8192) and [24576..32768), skip [8192..24576).
    let free_map = FreeExtentMap {
        total_bytes: total,
        cluster_size: 4096,
        free_ranges: vec![Extent {
            offset: 8192,
            length: 16_384,
        }],
    };
    let domain = generate_domain_mapfile_from_free_map(total, 512, &free_map, true);
    let dom_path = tmp.path().join("domain.mapfile");
    fs::write(&dom_path, format_gnu_mapfile(&domain))?;

    let src_reader = SourceFile::open(&src_path)?;
    let img_path = tmp.path().join("out.img");
    let map_path = tmp.path().join("out.mapfile");
    let options = DdrescueOptions {
        block_size: 4096,
        skip_size: 4096,
        max_retries: 1,
        allow_unknown_destination: true,
        domain_mapfile_path: Some(dom_path),
        use_allocated_domain_from_fs: false,
        fill_mode_marker: None,
        thermal_pause_celsius: Some(55),
        thermal_resume_celsius: Some(48),
    };

    // Simulate temperature spiking to 58C on probe 2, then 52C (still cooling), then 47C (resume).
    let probe_calls = AtomicUsize::new(0);
    let saw_thermal_pause = AtomicBool::new(false);
    let cancel = CancellationToken::new();

    let summary = create_ddrescue_image_with_thermal_and_interval(
        &src_reader,
        512,
        &src_path,
        &img_path,
        &map_path,
        &options,
        &cancel,
        std::time::Duration::ZERO,
        || {
            let n = probe_calls.fetch_add(1, Ordering::SeqCst);
            match n {
                1 => Some(58), // > 55 -> triggers pause + checkpoint
                2 => Some(52), // > 48 -> stays paused
                3 => Some(47), // <= 48 -> resumes!
                _ => Some(42),
            }
        },
        |prog| {
            if prog.thermal_paused && prog.temperature_c == Some(58) {
                saw_thermal_pause.store(true, Ordering::SeqCst);
            }
        },
    )?;

    assert!(saw_thermal_pause.load(Ordering::SeqCst));
    assert!(summary.completed);
    assert!(!summary.cancelled);
    assert_eq!(summary.bytes_rescued, 16_384);
    assert_eq!(summary.bytes_non_tried, 16_384);

    // Out-of-domain bytes [8192..24576) were skipped (remain 0 in img & NonTried in mapfile).
    let out_bytes = fs::read(&img_path)?;
    assert_eq!(&out_bytes[0..8192], &src_bytes[0..8192]);
    assert!(out_bytes[8192..24_576].iter().all(|&b| b == 0));
    assert_eq!(&out_bytes[24_576..32_768], &src_bytes[24_576..32_768]);

    let parsed_map = parse_gnu_mapfile(&fs::read_to_string(&map_path)?, total, 512)?;
    assert_eq!(parsed_map.ranges[1].status, DdrescueRangeStatus::NonTried);

    // Verify thermal pause is cancel-aware!
    let cancel_during_cool = CancellationToken::new();
    let cancel_trigger = cancel_during_cool.clone();
    let img_cancel_path = tmp.path().join("cancel.img");
    let map_cancel_path = tmp.path().join("cancel.mapfile");
    let failing_src = FailingSectorSource {
        data: src_bytes,
        sector_size: 512,
        bad_sectors: Vec::new(),
    };
    let paused_cancel = create_ddrescue_image_with_thermal(
        &failing_src,
        512,
        &src_path,
        &img_cancel_path,
        &map_cancel_path,
        &options,
        &cancel_during_cool,
        || Some(60),
        |prog| {
            if prog.thermal_paused {
                cancel_trigger.cancel();
            }
        },
    )?;
    assert!(paused_cancel.cancelled);

    // Source image MUST remain 100% unmodified!
    assert_eq!(sha256_bytes(&fs::read(&src_path)?), src_hash_before);
    Ok(())
}

// ===========================================================================
// A2: Streaming Interleaved A/V untrunc
// ===========================================================================

fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn mp4_full_box(fourcc: &[u8; 4], ver: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(4 + body.len());
    p.push(ver);
    p.push(((flags >> 16) & 0xFF) as u8);
    p.push(((flags >> 8) & 0xFF) as u8);
    p.push((flags & 0xFF) as u8);
    p.extend_from_slice(body);
    mp4_box(fourcc, &p)
}

fn build_av_reference_mp4(
    vide_timescale: u32,
    vide_delta: u32,
    soun_timescale: u32,
    soun_delta: u32,
) -> Vec<u8> {
    let mut ftyp_body = Vec::new();
    ftyp_body.extend_from_slice(b"isom");
    ftyp_body.extend_from_slice(&512u32.to_be_bytes());
    ftyp_body.extend_from_slice(b"isomavc1");
    let ftyp = mp4_box(b"ftyp", &ftyp_body);

    // Video stsd (avc1)
    let mut avc1_entry = vec![0u8; 78];
    avc1_entry[0..4].copy_from_slice(&(78u32).to_be_bytes());
    avc1_entry[4..8].copy_from_slice(b"avc1");
    avc1_entry[32..34].copy_from_slice(&1280u16.to_be_bytes());
    avc1_entry[34..36].copy_from_slice(&720u16.to_be_bytes());
    let mut vide_stsd_body = Vec::new();
    vide_stsd_body.extend_from_slice(&1u32.to_be_bytes());
    vide_stsd_body.extend_from_slice(&avc1_entry);
    let vide_stsd = mp4_full_box(b"stsd", 0, 0, &vide_stsd_body);

    // Audio stsd (mp4a with esds AudioSpecificConfig: 44100 Hz (idx 4), 2 ch -> 0x12, 0x10)
    let mut mp4a_entry = vec![0u8; 48];
    mp4a_entry[0..4].copy_from_slice(&(48u32).to_be_bytes());
    mp4a_entry[4..8].copy_from_slice(b"mp4a");
    mp4a_entry[24..26].copy_from_slice(&2u16.to_be_bytes());
    mp4a_entry[26..28].copy_from_slice(&16u16.to_be_bytes());
    mp4a_entry[32..34].copy_from_slice(&44100u16.to_be_bytes());
    mp4a_entry[36..40].copy_from_slice(&12u32.to_be_bytes());
    mp4a_entry[40..44].copy_from_slice(b"esds");
    mp4a_entry[44..48].copy_from_slice(&[0x05, 0x02, 0x12, 0x10]);
    let mut soun_stsd_body = Vec::new();
    soun_stsd_body.extend_from_slice(&1u32.to_be_bytes());
    soun_stsd_body.extend_from_slice(&mp4a_entry);
    let soun_stsd = mp4_full_box(b"stsd", 0, 0, &soun_stsd_body);

    let build_trak =
        |track_id: u32, handler: &[u8; 4], timescale: u32, delta: u32, stsd: &[u8]| -> Vec<u8> {
            let mut tkhd_body = vec![0u8; 80];
            tkhd_body[8..12].copy_from_slice(&track_id.to_be_bytes());
            let tkhd = mp4_full_box(b"tkhd", 0, 7, &tkhd_body);

            let mut mdhd_body = vec![0u8; 20];
            mdhd_body[8..12].copy_from_slice(&timescale.to_be_bytes());
            let mdhd = mp4_full_box(b"mdhd", 0, 0, &mdhd_body);

            let mut hdlr_body = Vec::new();
            hdlr_body.extend_from_slice(&0u32.to_be_bytes());
            hdlr_body.extend_from_slice(handler);
            hdlr_body.extend_from_slice(&[0u8; 12]);
            let hdlr = mp4_full_box(b"hdlr", 0, 0, &hdlr_body);

            let mut stts_body = Vec::new();
            stts_body.extend_from_slice(&1u32.to_be_bytes());
            stts_body.extend_from_slice(&1u32.to_be_bytes());
            stts_body.extend_from_slice(&delta.to_be_bytes());
            let stts = mp4_full_box(b"stts", 0, 0, &stts_body);

            let mut stbl_body = Vec::new();
            stbl_body.extend_from_slice(stsd);
            stbl_body.extend_from_slice(&stts);
            let stbl = mp4_box(b"stbl", &stbl_body);
            let minf = mp4_box(b"minf", &stbl);
            let mut mdia_body = Vec::new();
            mdia_body.extend_from_slice(&mdhd);
            mdia_body.extend_from_slice(&hdlr);
            mdia_body.extend_from_slice(&minf);
            let mdia = mp4_box(b"mdia", &mdia_body);
            let mut trak_body = Vec::new();
            trak_body.extend_from_slice(&tkhd);
            trak_body.extend_from_slice(&mdia);
            mp4_box(b"trak", &trak_body)
        };

    let vide_trak = build_trak(1, b"vide", vide_timescale, vide_delta, &vide_stsd);
    let soun_trak = build_trak(2, b"soun", soun_timescale, soun_delta, &soun_stsd);
    let mut moov_body = Vec::new();
    moov_body.extend_from_slice(&vide_trak);
    moov_body.extend_from_slice(&soun_trak);
    let moov = mp4_box(b"moov", &moov_body);

    let mut out = Vec::new();
    out.extend_from_slice(&ftyp);
    out.extend_from_slice(&mp4_box(b"mdat", b"ref"));
    out.extend_from_slice(&moov);
    out
}

fn push_nalu(dst: &mut Vec<u8>, payload: &[u8]) {
    dst.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    dst.extend_from_slice(payload);
}

fn make_adts_frame(payload_len: usize) -> Vec<u8> {
    let total = 7 + payload_len;
    let mut f = vec![0u8; total];
    f[0] = 0xFF;
    f[1] = 0xF1; // MPEG-4 ADTS, layer 0, no CRC
    f[2] = 0x50; // AAC-LC, 44100 Hz (idx=4), ch=2 high
    f[3] = 0x80 | (((total >> 11) & 0x03) as u8);
    f[4] = ((total >> 3) & 0xFF) as u8;
    f[5] = (((total & 0x07) as u8) << 5) | 0x1F;
    f[6] = 0xFC;
    for (i, b) in f[7..].iter_mut().enumerate() {
        *b = ((i * 7 + 3) % 251) as u8;
    }
    f
}

#[test]
fn streaming_mp4_repair_interleaved_av_raw_aac_window_straddle_and_drift() -> TestResult {
    let tmp = TempDir::new()?;
    // 30 fps video (timescale=30000, delta=1000 => 33.3ms/frame)
    // 44100 Hz audio (timescale=44100, delta=1024 => 23.2ms/frame)
    let reference = build_av_reference_mp4(30_000, 1000, 44_100, 1024);
    let ref_path = tmp.path().join("reference.mp4");
    fs::write(&ref_path, &reference)?;

    // Build a > 2.2 MiB broken mdat payload containing:
    // - Interleaved AVC video NALUs (including IDR) + raw AAC-LC frames
    // - A GoPro `GPMF` telemetry packet gap (resync test!)
    // - A large NALU straddling the 2 MiB sliding window boundary!
    // - Extra video frames so video duration (~600ms) differs from audio (~139ms) -> drift comp!
    let mut mdat_payload = Vec::new();

    // 1. Video + Raw AAC-LC interleaved
    let mut raw_aac = vec![0x21u8; 128]; // id_syn_ele = 1 (CPE)
    for (i, b) in raw_aac[1..].iter_mut().enumerate() {
        *b = ((i * 19 + 7) % 247) as u8;
    }
    push_nalu(&mut mdat_payload, &[0x67, 0x42, 0x00, 0x1E, 0xAA, 0xBB]); // SPS
    push_nalu(&mut mdat_payload, &[0x68, 0xCE, 0x3C, 0x80]); // PPS
    push_nalu(&mut mdat_payload, &[0x65, 0x88, 0x84, 0x21, 0x11, 0x22]); // IDR 1
    mdat_payload.extend_from_slice(&raw_aac); // Raw AAC 1
    push_nalu(&mut mdat_payload, &[0x41, 0x9A, 0x01, 0x02, 0x03]); // P-frame
    mdat_payload.extend_from_slice(&make_adts_frame(64)); // ADTS frame 2

    // 2. Telemetry / padding gap (`GPMF...` + zeros) that legacy line-277 break would fail on!
    mdat_payload.extend_from_slice(b"GPMF\x00\x00\x00\x20");
    mdat_payload.extend_from_slice(&[0u8; 256]);

    // 3. Resync chain + big filler NALU straddling 2 MiB (2_097_152) boundary!
    let target_before_boundary = 2 * 1024 * 1024 - 4096;
    let chunk_nalu = vec![0x41u8; 60_000];
    while mdat_payload.len() < target_before_boundary {
        push_nalu(&mut mdat_payload, &chunk_nalu);
    }
    // This NALU starts < 2 MiB and ends > 2 MiB (straddles the 2 MiB boundary!).
    let mut straddle_nalu = vec![0x65u8; 16_384]; // IDR straddling 2 MiB!
    straddle_nalu[1] = 0x88;
    push_nalu(&mut mdat_payload, &straddle_nalu);
    // Final trailing video + ADTS frames.
    for _ in 0..12 {
        push_nalu(&mut mdat_payload, &[0x41, 0x9A, 0x11, 0x22, 0x33, 0x44]);
    }
    mdat_payload.extend_from_slice(&make_adts_frame(48));

    let mut broken = Vec::new();
    broken.extend_from_slice(&mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isomavc1"));
    broken.extend_from_slice(&mp4_box(b"mdat", &mdat_payload));

    let broken_path = tmp.path().join("broken.mp4");
    fs::write(&broken_path, &broken)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&broken_path, fs::Permissions::from_mode(0o444))?;
        fs::set_permissions(&ref_path, fs::Permissions::from_mode(0o444))?;
    }
    let broken_hash = sha256_bytes(&fs::read(&broken_path)?);
    let ref_hash = sha256_bytes(&fs::read(&ref_path)?);

    let out_path = tmp.path().join("repaired.mp4");
    let dry = repair_mp4_streaming(
        &broken_path,
        &ref_path,
        &out_path,
        MdatStrategy::InterleavedAvScan,
        true,
        &[],
    )?;
    assert!(dry.dry_run);
    assert!(!out_path.exists());

    let report = repair_mp4_streaming(
        &broken_path,
        &ref_path,
        &out_path,
        MdatStrategy::InterleavedAvScan,
        false,
        &[],
    )?;
    assert_eq!(report.strategy_used, MdatStrategy::InterleavedAvScan);
    assert!(report.reconstructed_video_samples >= 45);
    assert!(report.reconstructed_audio_samples >= 3);
    assert_ne!(report.drift_compensated_ms, 0);
    assert!(out_path.is_file());

    // Verify moov contains both vide & soun trak + edts on soun!
    let repaired_bytes = fs::read(&out_path)?;
    let atoms = parse_isobmff_atoms(&repaired_bytes);
    let moov = atoms
        .iter()
        .find(|a| &a.fourcc == b"moov")
        .ok_or("missing moov")?;
    let moov_body = &repaired_bytes[moov.offset as usize + 8..(moov.offset + moov.size) as usize];
    let traks: Vec<_> = parse_isobmff_atoms(moov_body)
        .into_iter()
        .filter(|a| &a.fourcc == b"trak")
        .collect();
    assert_eq!(traks.len(), 2);
    let soun_trak_slice =
        &moov_body[traks[1].offset as usize + 8..(traks[1].offset + traks[1].size) as usize];
    assert!(
        parse_isobmff_atoms(soun_trak_slice)
            .iter()
            .any(|a| &a.fourcc == b"edts")
    );

    // Test MdatHeaderlessRecovery without `mdat` box header.
    let headerless_path = tmp.path().join("headerless.mp4");
    let mut headerless = Vec::new();
    push_nalu(&mut headerless, &[0x65, 0x88, 0x84, 0x21, 0x11, 0x22]);
    push_nalu(&mut headerless, &[0x41, 0x9A, 0x01, 0x02, 0x03]);
    fs::write(&headerless_path, &headerless)?;
    let hl_out = tmp.path().join("headerless_out.mp4");
    let hl_rep = repair_mp4_streaming(
        &headerless_path,
        &ref_path,
        &hl_out,
        MdatStrategy::MdatHeaderlessRecovery,
        false,
        &[],
    )?;
    assert_eq!(hl_rep.reconstructed_video_samples, 2);
    assert_eq!(hl_rep.strategy_used, MdatStrategy::MdatHeaderlessRecovery);

    // Strictly 0 writes to read-only inputs.
    assert_eq!(sha256_bytes(&fs::read(&broken_path)?), broken_hash);
    assert_eq!(sha256_bytes(&fs::read(&ref_path)?), ref_hash);

    Ok(())
}

// ===========================================================================
// A3 & A4: MACB Forensic Timeline + Unallocated Keyword / Regex Search
// ===========================================================================

#[test]
fn macb_timeline_and_mactime_csv_cluster_and_format() -> TestResult {
    let t1 = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
    let t2 = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 30).unwrap();
    let t3 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();

    let candidates = vec![
        RecoveryCandidate {
            id: 1,
            tier: RecoveryTier::FilesystemMetadata,
            kind: "NTFS".into(),
            category: MediaCategory::Document,
            extension: "txt".into(),
            original_name: Some("secret,report.txt".into()),
            virtual_path: Some("/Users/alice/secret,report.txt".into()),
            offset: 4096,
            extents: vec![],
            size_bytes: 512,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps {
                created: Some(t1),
                modified: Some(t1),
                accessed: Some(t2),
                mft_changed: Some(t1),
            },
            resident_data: None,
        },
        RecoveryCandidate {
            id: 2,
            tier: RecoveryTier::FilesystemMetadata,
            kind: "ext4".into(),
            category: MediaCategory::Database,
            extension: "db".into(),
            original_name: Some("vault.db".into()),
            virtual_path: Some("/var/vault.db".into()),
            offset: 8192,
            extents: vec![],
            size_bytes: 2048,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps {
                created: Some(t3),
                modified: Some(t3),
                accessed: Some(t3),
                mft_changed: Some(t3),
            },
            resident_data: None,
        },
    ];

    let report = build_macb_timeline(&candidates, 60);
    assert_eq!(report.total_events, 3);
    assert_eq!(report.clusters.len(), 2);
    assert_eq!(report.clusters[0].event_count, 2);
    assert_eq!(report.clusters[1].event_count, 1);

    // t1 had M, C, B -> "m.cb"
    assert_eq!(report.entries[0].event_flags, "m.cb");
    assert_eq!(
        report.entries[0].kinds,
        vec![
            MacbEventKind::Modified,
            MacbEventKind::Changed,
            MacbEventKind::Born
        ]
    );
    // t2 had A -> ".a.."
    assert_eq!(report.entries[1].event_flags, ".a..");
    // t3 had M, A, C, B -> "macb"
    assert_eq!(report.entries[2].event_flags, "macb");

    let csv = format_mactime_csv(&report);
    assert!(csv.starts_with("Date,Size,Type,Mode,UID,GID,Meta,File Name\n"));
    assert!(csv.contains("m.cb"));
    assert!(csv.contains("\"/Users/alice/secret,report.txt\""));
    assert!(csv.contains("macb"));

    Ok(())
}

#[test]
fn unallocated_keyword_and_regex_search_clamps_bounds_and_crosses_4mib_boundary() -> TestResult {
    // 4.5 MiB disk image with:
    // - "ALLOC_SECRET" in allocated region [0..4096) (skipped when FreeExtentMap provided!)
    // - "MNEMONIC_SEED_PHRASE" straddling the 4 MiB (4_194_304) boundary!
    // - "apikey=XYZ-9988" inside unallocated space
    let size = 4 * 1024 * 1024 + 512 * 1024;
    let mut disk = vec![b'.'; size];
    disk[100..112].copy_from_slice(b"ALLOC_SECRET");

    let boundary_off = 4 * 1024 * 1024 - 8;
    disk[boundary_off..boundary_off + 20].copy_from_slice(b"MNEMONIC_SEED_PHRASE");
    let regex_off = 4 * 1024 * 1024 + 1024;
    disk[regex_off..regex_off + 15].copy_from_slice(b"apikey=XYZ-9988");

    let reader = MemorySource::new(disk);
    let free_map = FreeExtentMap {
        total_bytes: size as u64,
        cluster_size: 4096,
        free_ranges: vec![Extent {
            offset: 4096,
            length: (size - 4096) as u64,
        }],
    };

    // 1. Literal search across unallocated ranges only (skips ALLOC_SECRET, finds cross-4MiB hit).
    let req_lit = KeywordSearchRequest {
        patterns: vec!["ALLOC_SECRET".into(), "mnemonic_seed_phrase".into()],
        is_regex: false,
        case_insensitive: true,
        context_bytes: 9999, // must clamp <= 256
        max_hits: 99999,     // must clamp <= 5000
    };
    let rep_lit = search_unallocated_keywords(
        &reader,
        Some(&free_map),
        &req_lit,
        &CancellationToken::new(),
    )?;
    assert_eq!(rep_lit.hits.len(), 1);
    assert_eq!(rep_lit.hits[0].offset, boundary_off as u64);
    assert!(rep_lit.hits[0].is_unallocated);
    assert!(rep_lit.hits[0].context_preview.len() <= 20 + 2 * 256);

    // 2. Regex search with RegexSet + raw full-disk mode (`free_map: None`).
    let req_re = KeywordSearchRequest {
        patterns: vec![r"apikey=[A-Z]+-\d{4}".into(), r"ALLOC_\w+".into()],
        is_regex: true,
        case_insensitive: false,
        context_bytes: 16,
        max_hits: 10,
    };
    let rep_re = search_unallocated_keywords(&reader, None, &req_re, &CancellationToken::new())?;
    assert_eq!(rep_re.hits.len(), 2);
    assert!(!rep_re.hits[0].is_unallocated);
    assert_eq!(rep_re.hits[0].offset, 100);
    assert_eq!(rep_re.hits[1].offset, regex_off as u64);
    assert_eq!(rep_re.hits[1].matched_text, "apikey=XYZ-9988");

    // 3. Cancellation check.
    let cancel = CancellationToken::new();
    cancel.cancel();
    let rep_cancel = search_unallocated_keywords(&reader, Some(&free_map), &req_lit, &cancel)?;
    assert!(rep_cancel.cancelled);

    Ok(())
}

// ===========================================================================
// A5: Pure-Rust NSRL Bloom Filter (`BNSRLB01`)
// ===========================================================================

#[test]
fn nsrl_bloom_filter_binary_roundtrip_and_candidate_filtering() -> TestResult {
    let mut bloom = NsrlBloomFilter::new_for_capacity(1000, 0.001);
    let known_payload = b"Microsoft Windows system DLL payload bytes v10.0";
    let known_digest = sha256_bytes(known_payload);
    let known_hex: String = known_digest.iter().map(|b| format!("{b:02x}")).collect();
    bloom.insert_sha256_hex(&known_hex)?;
    assert!(bloom.contains_payload(known_payload));
    assert!(!bloom.contains_payload(b"unique user tax spreadsheet 2026"));

    // Serialize & deserialize BNSRLB01 format.
    let bytes = bloom.to_bytes();
    assert_eq!(&bytes[0..8], NSRL_BLOOM_MAGIC);
    let tmp = TempDir::new()?;
    let bloom_path = tmp.path().join("nsrl_bloom.bin");
    fs::write(&bloom_path, &bytes)?;
    let loaded = NsrlBloomFilter::load_from_path(&bloom_path)?;
    assert_eq!(loaded.entry_count(), 1);
    assert!(loaded.contains_sha256_bytes(&known_digest));

    // Reject corrupt magic/truncated buffers.
    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        NsrlBloomFilter::from_bytes(&bad_magic),
        Err(RecoveryError::InvalidFormat(_))
    ));
    assert!(matches!(
        NsrlBloomFilter::from_bytes(&bytes[..16]),
        Err(RecoveryError::InvalidFormat(_))
    ));

    // Filter candidates: known-good extent file, unknown resident file, and oversize file.
    let user_payload = b"family_photo_raw_data";
    let mut disk = vec![0u8; 4096];
    disk[512..512 + known_payload.len()].copy_from_slice(known_payload);
    let reader = MemorySource::new(disk);

    let cands = vec![
        RecoveryCandidate {
            id: 1,
            tier: RecoveryTier::RawCarving,
            kind: "DLL".into(),
            category: MediaCategory::Other,
            extension: "dll".into(),
            original_name: Some("kernel32.dll".into()),
            virtual_path: None,
            offset: 512,
            extents: vec![Extent {
                offset: 512,
                length: known_payload.len() as u64,
            }],
            size_bytes: known_payload.len() as u64,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps::default(),
            resident_data: None,
        },
        RecoveryCandidate {
            id: 2,
            tier: RecoveryTier::FilesystemMetadata,
            kind: "Photo".into(),
            category: MediaCategory::Image,
            extension: "jpg".into(),
            original_name: Some("vacation.jpg".into()),
            virtual_path: None,
            offset: 0,
            extents: vec![],
            size_bytes: user_payload.len() as u64,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps::default(),
            resident_data: Some(user_payload.to_vec()),
        },
        RecoveryCandidate {
            id: 3,
            tier: RecoveryTier::RawCarving,
            kind: "Video".into(),
            category: MediaCategory::Video,
            extension: "mp4".into(),
            original_name: Some("huge.mp4".into()),
            virtual_path: None,
            offset: 2048,
            extents: vec![Extent {
                offset: 2048,
                length: 10_000_000,
            }],
            size_bytes: 10_000_000,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps::default(),
            resident_data: None,
        },
    ];

    let (retained, report) = filter_known_good_candidates(&reader, cands, &loaded, 1024 * 1024);
    assert_eq!(report.total_candidates, 3);
    assert_eq!(report.skipped_known_good, 1);
    assert_eq!(report.retained_candidates, 2);
    assert_eq!(report.skipped_oversize, 1);
    assert_eq!(
        report.bytes_hashed,
        (known_payload.len() + user_payload.len()) as u64
    );
    assert_eq!(
        retained.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![2, 3]
    );

    Ok(())
}

// ===========================================================================
// A6: snapper diff & Rollback
// ===========================================================================

#[test]
fn snapper_status_parser_pure_tree_diff_and_safe_rollback() -> TestResult {
    let status_out = "\
+..... /etc/new.conf
-..... /etc/old with spaces.conf
c..... /etc/hosts
.p.... /usr/local/bin/tool
t..... /var/tmp/node
";
    let parsed = parse_snapper_status_output(status_out);
    assert_eq!(parsed.len(), 5);
    assert_eq!(parsed[0].kind, SnapperChangeKind::Created);
    assert_eq!(parsed[0].rel_path, PathBuf::from("etc/new.conf"));
    assert_eq!(parsed[1].kind, SnapperChangeKind::Deleted);
    assert_eq!(
        parsed[1].rel_path,
        PathBuf::from("etc/old with spaces.conf")
    );
    assert_eq!(parsed[2].kind, SnapperChangeKind::Modified);
    assert_eq!(parsed[3].kind, SnapperChangeKind::PermissionsChanged);
    assert_eq!(parsed[4].kind, SnapperChangeKind::TypeChanged);

    let tmp = TempDir::new()?;
    let root_a = tmp.path().join("snap_10");
    let root_b = tmp.path().join("snap_11");
    fs::create_dir_all(root_a.join("etc"))?;
    fs::create_dir_all(root_b.join("etc"))?;
    fs::write(root_a.join("etc/keep.txt"), b"same")?;
    fs::write(root_b.join("etc/keep.txt"), b"same")?;
    fs::write(root_a.join("etc/removed.txt"), b"bye")?;
    fs::write(root_b.join("etc/added.txt"), b"hello")?;
    fs::write(root_a.join("etc/changed.txt"), b"v1")?;
    fs::write(root_b.join("etc/changed.txt"), b"v2")?;

    let diff = diff_snapshot_trees_pure("root", 10, 11, &root_a, &root_b)?;
    assert_eq!(diff.created_count, 1);
    assert_eq!(diff.deleted_count, 1);
    assert_eq!(diff.modified_count, 1);

    // Config name & snapshot_id validation + dry_run rollback preview.
    assert!(matches!(
        rollback_snapper_snapshot("root;rm -rf /", 10, true),
        Err(RecoveryError::InvalidFormat(_))
    ));
    assert!(matches!(
        rollback_snapper_snapshot("root", 0, true),
        Err(RecoveryError::InvalidFormat(_))
    ));

    let dry = rollback_snapper_snapshot("root", 42, true)?;
    assert!(dry.dry_run);
    assert!(dry.succeeded);
    assert_eq!(dry.command_preview, "snapper -c root rollback 42");

    Ok(())
}

// ===========================================================================
// A7: External TOML Carving Rules
// ===========================================================================

#[test]
fn external_carving_rules_bounds_validation_and_carver_integration() -> TestResult {
    // Baseline 79 built-in count must remain strictly intact.
    assert_eq!(supported_carving_format_count(), 79);
    assert!(loaded_external_carving_rule_count() >= 30);

    // Parse-time bounds enforcement:
    assert!(
        parse_external_carving_rules(
            r#"
[[rules]]
id = "bad-offset"
name = "Bad Offset"
extension = "bin"
category = "Other"
header_hex = "CAFEBABE"
header_offset = 32769
min_size = 16
max_size = 1024
"#
        )
        .is_err()
    );

    assert!(
        parse_external_carving_rules(
            r#"
[[rules]]
id = "all-zeros"
name = "Zero Magic"
extension = "bin"
category = "Other"
header_hex = "00000000"
header_offset = 0
min_size = 16
max_size = 1024
"#
        )
        .is_err()
    );

    assert!(
        parse_external_carving_rules(
            r#"
[[rules]]
id = "short-magic"
name = "1 Byte Magic"
extension = "bin"
category = "Other"
header_hex = "AA"
header_offset = 0
min_size = 16
max_size = 1024
"#
        )
        .is_err()
    );

    assert!(
        parse_external_carving_rules(
            r#"
[[rules]]
id = "bad-size"
name = "Min > Max"
extension = "bin"
category = "Other"
header_hex = "CAFEBABE"
header_offset = 0
min_size = 2048
max_size = 1024
"#
        )
        .is_err()
    );

    // User override TOML merges and overrides embedded rule by ID.
    let tmp = TempDir::new()?;
    let user_toml = tmp.path().join("carving_rules.toml");
    fs::write(
        &user_toml,
        r#"
[[rules]]
id = "custom-brm"
name = "Custom Broomie Format"
extension = "brm"
category = "Other"
header_hex = "CAFEBABE"
header_offset = 4
footer_hex = "DEADBEEF"
min_size = 16
max_size = 4096
enabled = true
"#,
    )?;
    let rules = load_external_carving_rules(Some(&user_toml))?;
    assert!(rules.iter().any(|r| r.rule.id == "custom-brm"));
    let matcher = ExternalCarvingMatcher::compile(rules)?;

    // Place a DuckDB embedded rule payload (`DUCK` at offset 8) + custom-brm payload in a disk image.
    let mut disk = vec![0u8; 32 * 1024];
    // Embedded DuckDB at offset 512 (`DUCK` at +8)
    disk[512 + 8..512 + 12].copy_from_slice(b"DUCK");
    disk[512 + 12..512 + 4108].fill(0x5A);
    // Custom rule at offset 8192 (`CAFEBABE` at +4, `DEADBEEF` at +60)
    disk[8192 + 4..8192 + 8].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    disk[8192 + 60..8192 + 64].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let reader = MemorySource::new(disk.clone());
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("ext_rules.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let cancel = CancellationToken::new();
    let mut next_id = 1u64;
    let out = carve_source_with_external_matcher(
        &reader,
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut next_id,
        0,
        &matcher,
        &cancel,
        |_| {},
        |_| {},
    )?;

    let duckdb = out
        .candidates
        .iter()
        .find(|c| c.extension == "duckdb")
        .ok_or("expected embedded external duckdb candidate")?;
    assert_eq!(duckdb.offset, 512);

    let custom = out
        .candidates
        .iter()
        .find(|c| c.extension == "brm")
        .ok_or("expected custom external brm candidate")?;
    assert_eq!(custom.offset, 8192);
    assert_eq!(custom.size_bytes, 64);
    assert_eq!(custom.validation, ValidationLevel::Validated);

    // Default `carve_source` also runs embedded external rules!
    let mut next_id2 = 1u64;
    let default_out = carve_source(
        &reader,
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut next_id2,
        &cancel,
        |_| {},
        |_| {},
    )?;
    assert!(
        default_out
            .candidates
            .iter()
            .any(|c| c.extension == "duckdb")
    );

    Ok(())
}
