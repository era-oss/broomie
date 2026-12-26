#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use broomie_platform::sha256_bytes;
use broomie_recovery::fs_meta::FreeExtentMap;
use broomie_recovery::{
    DdrescueMapRange, DdrescueMapfile, DdrescueOptions, DdrescuePhase, DdrescueRangeStatus, Extent,
    MdatStrategy, NsrlBloomFilter, RecoveryError, SourceFile,
    create_ddrescue_image_with_thermal_and_interval, fill_bad_sectors_in_image, format_gnu_mapfile,
    generate_domain_mapfile_from_free_map, intersect_domain_mapfile, parse_isobmff_atoms,
    repair_mp4_streaming,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

#[test]
fn challenger_v14_ddrescue_domain_polarity_fill_mode_symlinks_and_thermal_hysteresis() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Mixed/unsorted/overlapping free ranges -> strict '+' inside, '?' outside.
    let total = 24 * 1024u64;
    let free_map = FreeExtentMap {
        total_bytes: total,
        cluster_size: 4096,
        free_ranges: vec![
            Extent {
                offset: 12_288,
                length: 4096,
            },
            Extent {
                offset: 4096,
                length: 4096,
            },
            Extent {
                offset: 6144,
                length: 4096,
            },
        ],
    };
    let domain = generate_domain_mapfile_from_free_map(total, 512, &free_map, true);
    let formatted = format_gnu_mapfile(&domain);
    // Allocated: [0..4096) '+', Free: [4096..10240) '?', Allocated: [10240..12288) '+',
    // Free: [12288..16384) '?', Allocated: [16384..24576) '+'.
    assert_eq!(domain.ranges.len(), 5);
    assert_eq!(domain.ranges[0].status, DdrescueRangeStatus::Finished);
    assert_eq!(domain.ranges[1].status, DdrescueRangeStatus::NonTried);
    assert_eq!(domain.ranges[2].status, DdrescueRangeStatus::Finished);
    assert_eq!(domain.ranges[3].status, DdrescueRangeStatus::NonTried);
    assert_eq!(domain.ranges[4].status, DdrescueRangeStatus::Finished);
    assert!(formatted.contains("+\n") && formatted.contains("?\n"));

    let base = DdrescueMapfile {
        current_pos: 0,
        current_phase: DdrescuePhase::Copy,
        current_pass: 1,
        total_bytes: total,
        sector_size: 512,
        ranges: vec![
            DdrescueMapRange {
                offset: 0,
                length: 4096,
                status: DdrescueRangeStatus::NonTried,
            },
            DdrescueMapRange {
                offset: 4096,
                length: 8192,
                status: DdrescueRangeStatus::BadSector,
            },
            DdrescueMapRange {
                offset: 12_288,
                length: 12_288,
                status: DdrescueRangeStatus::NonTrimmed,
            },
        ],
        comments: Vec::new(),
    };
    let eff = intersect_domain_mapfile(&base, &domain).expect("intersect");
    // [10240..12288) is inside domain '+' and was BadSector -> preserved as BadSector!
    assert!(eff.ranges.iter().any(|r| r.offset == 10_240
        && r.length == 2048
        && r.status == DdrescueRangeStatus::BadSector));
    // [4096..10240) is outside domain '?' -> marked Finished to skip!
    assert!(eff.ranges.iter().any(|r| r.offset == 4096
        && r.length == 6144
        && r.status == DdrescueRangeStatus::Finished));

    // 2. --fill-mode refuses raw devices, symlinks, directories, and empty markers.
    let target_img = tmp.path().join("dest.img");
    fs::write(&target_img, vec![0x11u8; total as usize]).expect("write dest");
    #[cfg(unix)]
    let link_img = {
        let p = tmp.path().join("dest_link.img");
        std::os::unix::fs::symlink(&target_img, &p).expect("symlink");
        p
    };

    assert!(matches!(
        fill_bad_sectors_in_image(&target_img, &base, b""),
        Err(RecoveryError::InvalidFormat(_))
    ));
    for raw in ["/dev/sda", "/dev/null", "/dev/zero", "/dev/loop0"] {
        assert!(
            matches!(
                fill_bad_sectors_in_image(Path::new(raw), &base, b"BAD!"),
                Err(RecoveryError::UnsafeTargetPath { .. })
            ),
            "must refuse raw device path {raw}"
        );
    }
    #[cfg(unix)]
    assert!(
        matches!(
            fill_bad_sectors_in_image(&link_img, &base, b"BAD!"),
            Err(RecoveryError::UnsafeTargetPath { .. })
        ),
        "must refuse symlink destination for --fill-mode"
    );
    assert!(fill_bad_sectors_in_image(tmp.path(), &base, b"BAD!").is_err());

    // 3. Thermal Pause hysteresis:
    // 55C (== threshold) must NOT pause; 56C (> 55C) MUST pause;
    // 49C (> 48C) stays paused; 48C (<= 48C) resumes!
    let src_bytes = vec![0x5Au8; 16 * 1024];
    let src_path = tmp.path().join("readonly_src.img");
    fs::write(&src_path, &src_bytes).expect("write src");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&src_path, fs::Permissions::from_mode(0o444)).expect("chmod 444");
    }
    let src_hash = sha256_bytes(&fs::read(&src_path).expect("read src"));
    let src_reader = SourceFile::open(&src_path).expect("open ro");

    let out_img = tmp.path().join("thermal_out.img");
    let out_map = tmp.path().join("thermal_out.mapfile");
    let opts = DdrescueOptions {
        block_size: 4096,
        skip_size: 4096,
        max_retries: 0,
        allow_unknown_destination: true,
        domain_mapfile_path: None,
        use_allocated_domain_from_fs: false,
        fill_mode_marker: None,
        thermal_pause_celsius: Some(55),
        thermal_resume_celsius: Some(48),
    };

    let probe_idx = AtomicUsize::new(0);
    let mut paused_temps = Vec::new();
    let mut resumed_at_48 = false;
    let cancel = CancellationToken::new();
    let summary = create_ddrescue_image_with_thermal_and_interval(
        &src_reader,
        512,
        &src_path,
        &out_img,
        &out_map,
        &opts,
        &cancel,
        std::time::Duration::ZERO,
        || {
            let n = probe_idx.fetch_add(1, Ordering::SeqCst);
            match n {
                0 => Some(55), // == 55: no pause!
                1 => Some(56), // > 55: triggers pause!
                2 => Some(49), // > 48: stays paused!
                3 => Some(48), // == 48: resumes!
                _ => Some(40),
            }
        },
        |prog| {
            if prog.thermal_paused {
                if let Some(t) = prog.temperature_c {
                    paused_temps.push(t);
                }
            } else if prog.temperature_c == Some(48) {
                resumed_at_48 = true;
            }
        },
    )
    .expect("thermal rescue");

    assert!(summary.completed);
    assert!(paused_temps.contains(&56), "56C must trigger pause");
    assert!(paused_temps.contains(&49), "49C must stay paused");
    assert!(!paused_temps.contains(&55), "55C must NOT trigger pause");
    assert!(resumed_at_48, "48C must resume from thermal pause");
    assert_eq!(sha256_bytes(&fs::read(&src_path).unwrap()), src_hash);
}

#[test]
fn challenger_v14_nsrl_bloom_rejects_bad_magic_length_and_zero_counts() {
    let mut bloom = NsrlBloomFilter::new_for_capacity(128, 0.01);
    bloom.insert_sha256_bytes(&[0x11u8; 32]);
    let valid = bloom.to_bytes();

    // 1. Bad magic
    let mut bad_magic = valid.clone();
    bad_magic[0..8].copy_from_slice(b"BADMAGIC");
    assert!(matches!(
        NsrlBloomFilter::from_bytes(&bad_magic),
        Err(RecoveryError::InvalidFormat(_))
    ));

    // 2. bit_count == 0
    let mut zero_bits = valid[..32].to_vec();
    zero_bits[8..16].copy_from_slice(&0u64.to_le_bytes());
    assert!(matches!(
        NsrlBloomFilter::from_bytes(&zero_bits),
        Err(RecoveryError::InvalidFormat(_))
    ));

    // 3. num_hashes == 0
    let mut zero_hashes = valid.clone();
    zero_hashes[16..20].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        NsrlBloomFilter::from_bytes(&zero_hashes),
        Err(RecoveryError::InvalidFormat(_))
    ));

    // 4. Length mismatch (1 byte too short, 1 byte too long)
    assert!(matches!(
        NsrlBloomFilter::from_bytes(&valid[..valid.len() - 1]),
        Err(RecoveryError::InvalidFormat(_))
    ));
    let mut too_long = valid.clone();
    too_long.push(0);
    assert!(matches!(
        NsrlBloomFilter::from_bytes(&too_long),
        Err(RecoveryError::InvalidFormat(_))
    ));

    // 5. bit_count > MAX_BLOOM_BITS (DoS guard)
    let mut huge_bits = valid.clone();
    huge_bits[8..16].copy_from_slice(&(u64::MAX).to_le_bytes());
    assert!(matches!(
        NsrlBloomFilter::from_bytes(&huge_bits),
        Err(RecoveryError::InvalidFormat(_))
    ));
}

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

fn build_aac_avc_ref() -> Vec<u8> {
    let ftyp = mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isomavc1");
    let mut avc1 = vec![0u8; 78];
    avc1[0..4].copy_from_slice(&78u32.to_be_bytes());
    avc1[4..8].copy_from_slice(b"avc1");
    avc1[32..34].copy_from_slice(&1920u16.to_be_bytes());
    avc1[34..36].copy_from_slice(&1080u16.to_be_bytes());
    let mut vide_stsd_body = Vec::new();
    vide_stsd_body.extend_from_slice(&1u32.to_be_bytes());
    vide_stsd_body.extend_from_slice(&avc1);
    let vide_stsd = mp4_full_box(b"stsd", 0, 0, &vide_stsd_body);

    let mut mp4a = vec![0u8; 48];
    mp4a[0..4].copy_from_slice(&48u32.to_be_bytes());
    mp4a[4..8].copy_from_slice(b"mp4a");
    mp4a[24..26].copy_from_slice(&2u16.to_be_bytes());
    mp4a[26..28].copy_from_slice(&16u16.to_be_bytes());
    mp4a[32..34].copy_from_slice(&48_000u16.to_be_bytes());
    mp4a[36..40].copy_from_slice(&12u32.to_be_bytes());
    mp4a[40..44].copy_from_slice(b"esds");
    mp4a[44..48].copy_from_slice(&[0x05, 0x02, 0x11, 0x90]); // 48kHz, 2ch
    let mut soun_stsd_body = Vec::new();
    soun_stsd_body.extend_from_slice(&1u32.to_be_bytes());
    soun_stsd_body.extend_from_slice(&mp4a);
    let soun_stsd = mp4_full_box(b"stsd", 0, 0, &soun_stsd_body);

    let mk_trak = |id: u32, hdlr_t: &[u8; 4], ts: u32, delta: u32, stsd: &[u8]| -> Vec<u8> {
        let mut tkhd = vec![0u8; 80];
        tkhd[8..12].copy_from_slice(&id.to_be_bytes());
        let mut mdhd = vec![0u8; 20];
        mdhd[8..12].copy_from_slice(&ts.to_be_bytes());
        let mut hdlr = Vec::new();
        hdlr.extend_from_slice(&0u32.to_be_bytes());
        hdlr.extend_from_slice(hdlr_t);
        hdlr.extend_from_slice(&[0u8; 12]);
        let mut stts = Vec::new();
        stts.extend_from_slice(&1u32.to_be_bytes());
        stts.extend_from_slice(&1u32.to_be_bytes());
        stts.extend_from_slice(&delta.to_be_bytes());
        let mut stbl = Vec::new();
        stbl.extend_from_slice(stsd);
        stbl.extend_from_slice(&mp4_full_box(b"stts", 0, 0, &stts));
        let minf = mp4_box(b"minf", &mp4_box(b"stbl", &stbl));
        let mut mdia = Vec::new();
        mdia.extend_from_slice(&mp4_full_box(b"mdhd", 0, 0, &mdhd));
        mdia.extend_from_slice(&mp4_full_box(b"hdlr", 0, 0, &hdlr));
        mdia.extend_from_slice(&minf);
        let mut trak = Vec::new();
        trak.extend_from_slice(&mp4_full_box(b"tkhd", 0, 7, &tkhd));
        trak.extend_from_slice(&mp4_box(b"mdia", &mdia));
        mp4_box(b"trak", &trak)
    };

    let mut moov = Vec::new();
    moov.extend_from_slice(&mk_trak(1, b"vide", 30_000, 1000, &vide_stsd));
    moov.extend_from_slice(&mk_trak(2, b"soun", 48_000, 1024, &soun_stsd));
    let mut out = Vec::new();
    out.extend_from_slice(&ftyp);
    out.extend_from_slice(&mp4_box(b"mdat", b"ref"));
    out.extend_from_slice(&mp4_box(b"moov", &moov));
    out
}

fn push_nalu(dst: &mut Vec<u8>, payload: &[u8]) {
    dst.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    dst.extend_from_slice(payload);
}

#[test]
fn challenger_v14_mp4_repair_raw_aac_and_gap_resync_across_2mib_boundary() {
    let tmp = TempDir::new().expect("tempdir");
    let ref_path = tmp.path().join("ref.mp4");
    fs::write(&ref_path, build_aac_avc_ref()).expect("write ref");

    let mut mdat_payload = Vec::new();
    // Fill up to just before 2 MiB (`2 * 1024 * 1024 = 2_097_152`), placing:
    // - video NALUs + raw AAC frames before the boundary
    // - a GPMF + zero gap straddling the 2 MiB boundary itself!
    // - post-boundary video + raw AAC + video resync chain!
    let pre_chunk = vec![0x41u8; 60_000];
    while mdat_payload.len() < 2 * 1024 * 1024 - 80_000 {
        push_nalu(&mut mdat_payload, &pre_chunk);
    }

    let mut raw_aac_1 = vec![0x21u8; 160];
    for (i, b) in raw_aac_1[1..].iter_mut().enumerate() {
        *b = ((i * 13 + 11) % 243) as u8;
    }
    push_nalu(&mut mdat_payload, &[0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB]);
    mdat_payload.extend_from_slice(&raw_aac_1);
    push_nalu(&mut mdat_payload, &[0x41, 0x9A, 0x01, 0x02, 0x03]);
    push_nalu(&mut mdat_payload, &[0x41, 0x9A, 0x04, 0x05, 0x06]);

    // Pad up to 2 MiB - 128 and insert a 256-byte GPMF/zero gap directly straddling 2 MiB!
    while mdat_payload.len() < 2 * 1024 * 1024 - 128 {
        push_nalu(&mut mdat_payload, &[0x41, 0x9A, 0x05, 0x06, 0x07]);
    }
    mdat_payload.extend_from_slice(b"GPMF\x00\x00\x00\x10");
    mdat_payload.extend_from_slice(&[0u8; 248]);
    assert!(mdat_payload.len() > 2 * 1024 * 1024);

    // Post-boundary resync: IDR + raw AAC + P-frame + P-frame
    let mut raw_aac_2 = vec![0x01u8; 192]; // id_syn_ele = 0 (SCE)
    for (i, b) in raw_aac_2[1..].iter_mut().enumerate() {
        *b = ((i * 23 + 5) % 241) as u8;
    }
    push_nalu(&mut mdat_payload, &[0x65, 0x88, 0x84, 0x21, 0xCC, 0xDD]);
    mdat_payload.extend_from_slice(&raw_aac_2);
    push_nalu(&mut mdat_payload, &[0x41, 0x9A, 0x09, 0x0A, 0x0B]);
    push_nalu(&mut mdat_payload, &[0x41, 0x9A, 0x0C, 0x0D, 0x0E]);

    let mut broken = Vec::new();
    broken.extend_from_slice(&mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isomavc1"));
    broken.extend_from_slice(&mp4_box(b"mdat", &mdat_payload));
    let broken_path = tmp.path().join("broken_2mib.mp4");
    fs::write(&broken_path, &broken).expect("write broken");

    let out_path = tmp.path().join("repaired_2mib.mp4");
    let rep = repair_mp4_streaming(
        &broken_path,
        &ref_path,
        &out_path,
        MdatStrategy::InterleavedAvScan,
        false,
        &[],
    )
    .expect("streaming repair");

    assert!(rep.reconstructed_video_samples >= 38);
    assert!(
        rep.reconstructed_audio_samples >= 2,
        "expected >= 2 raw AAC frames (pre + post 2 MiB gap resync), got {}",
        rep.reconstructed_audio_samples
    );
    let out_bytes = fs::read(&out_path).expect("read repaired");
    assert!(
        parse_isobmff_atoms(&out_bytes)
            .iter()
            .any(|a| &a.fourcc == b"moov")
    );
}
