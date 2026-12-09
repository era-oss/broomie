#![no_main]

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use broomie_platform::StandardPaths;
use broomie_recovery::carver::formats::FormatId;
use broomie_recovery::carver::validation::validate_candidate;
use broomie_recovery::{
    ConflictPolicy, ExternalCarvingMatcher, MemorySource, QuarantineMetadata,
    QuarantineRestoreRequest, RecoveryScanConfig, RecoverySourceKind, ScanCategories, ScanMode,
    carve_source, extract_metadata_filename, extract_reference_moov_templates, parse_avc_sps,
    parse_external_carving_rules, parse_hevc_sps, parse_isobmff_atoms, quarantine_file,
    repair_mp4_bytes, restore_quarantined_file, scan_mdat_nalu_samples,
};
use libfuzzer_sys::fuzz_target;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

const MAX_FUZZ_BYTES: usize = 1024 * 1024;

struct BqvHarness {
    _dir: TempDir,
    paths: StandardPaths,
    req: QuarantineRestoreRequest,
}

static BQV_HARNESS: OnceLock<Option<BqvHarness>> = OnceLock::new();

fn bqv_harness() -> Option<&'static BqvHarness> {
    BQV_HARNESS
        .get_or_init(|| {
            let dir = tempfile::tempdir().ok()?;
            let home = dir.path().join("home");
            fs::create_dir_all(&home).ok()?;
            let paths = StandardPaths::for_home(home);
            let seed = dir.path().join("seed.bin");
            fs::write(&seed, b"seed").ok()?;
            let protected = quarantine_file(
                &seed,
                &paths,
                QuarantineMetadata {
                    entry_id: "fuzz-bqv".to_string(),
                    reason: "fuzz".to_string(),
                    rule_id: "fuzz".to_string(),
                    severity: "low".to_string(),
                },
            )
            .ok()?;
            let req = QuarantineRestoreRequest {
                entry_id: protected.entry_id,
                original_path: dir.path().join("restored.bin"),
                quarantine_path: protected.quarantine_path,
                blake3_hex: protected.blake3_hex,
                size_bytes: protected.size_bytes,
                unix_mode: 0o600,
                dest_override: None,
            };
            Some(BqvHarness {
                _dir: dir,
                paths,
                req,
            })
        })
        .as_ref()
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_FUZZ_BYTES {
        return;
    }

    // 1. Carver signatures, structural validators, and metadata filename extraction.
    let source = MemorySource::new(data.to_vec());
    let cancel = CancellationToken::new();
    let config = RecoveryScanConfig {
        source_path: PathBuf::from("fuzz.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: Some(32),
        max_file_size: Some(MAX_FUZZ_BYTES as u64),
        include_resident_data: false,
    };
    let existing = HashSet::new();
    let mut next_id = 1u64;
    let _ = carve_source(
        &source,
        512,
        &config,
        None,
        &existing,
        &mut next_id,
        &cancel,
        |_| {},
        |_| {},
    );

    let len_u64 = data.len() as u64;
    for fmt in [
        FormatId::Png,
        FormatId::Jpeg,
        FormatId::Gif,
        FormatId::Riff,
        FormatId::Bmp,
        FormatId::IsoBmff,
        FormatId::TiffRaw,
        FormatId::Pdf,
        FormatId::Zip,
        FormatId::Gzip,
        FormatId::Tar,
        FormatId::SevenZip,
        FormatId::Ebml,
        FormatId::Ogg,
        FormatId::Sqlite,
        FormatId::Elf,
        FormatId::Pe,
        FormatId::MachO,
    ] {
        let _ = validate_candidate(&source, fmt, 0, len_u64, len_u64);
        let _ = extract_metadata_filename(fmt.name_hint_ext(), data, 1);
    }

    // 2. MP4 repair, ISOBMFF atom parser, and AVC/HEVC SPS parsers.
    let _ = parse_isobmff_atoms(data);
    let _ = scan_mdat_nalu_samples(data, 0);
    let _ = extract_reference_moov_templates(data);
    let _ = parse_avc_sps(data);
    let _ = parse_hevc_sps(data);
    if data.len() >= 2 {
        let split = data.len() / 2;
        let _ = repair_mp4_bytes(&data[..split], &data[split..]);
    }

    // 3. External carving TOML parser.
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(rules) = parse_external_carving_rules(text)
    {
        let _ = ExternalCarvingMatcher::compile(rules);
    }

    // 4. `.bqv` quarantine vault header & chunk decryption parser.
    if data.len() <= 64 * 1024
        && let Some(harness) = bqv_harness()
        && fs::write(&harness.req.quarantine_path, data).is_ok()
    {
        let _ =
            restore_quarantined_file(&harness.req, &harness.paths, ConflictPolicy::Rename, true);
    }
});

trait FormatExtHint {
    fn name_hint_ext(self) -> &'static str;
}

impl FormatExtHint for FormatId {
    fn name_hint_ext(self) -> &'static str {
        broomie_recovery::carver::formats::FormatSpec::for_id(self).extension
    }
}
