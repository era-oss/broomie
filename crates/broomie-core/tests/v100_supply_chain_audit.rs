//! v1.0.0 GA Supply Chain & Embedded Asset Integrity Audit (`broomie-core`)
//!
//! Covers:
//! 1. `cargo metadata --offline --locked --no-deps --format-version 1` + direct root `Cargo.toml`
//!    and `Cargo.lock` parsing: 13 workspace crates at `version = "1.0.0"` and
//!    `license = "GPL-3.0-only"`, only the approved pure-Rust `ureq` + `rustls` HTTP/TLS stack
//!    (no `reqwest`, `hyper`, `native-tls`, `tokio-rustls`, or `curl`), 0 unapproved git deps (only `https://github.com/anomalyco/rune` pinned to
//!    `rev = "18266e2165cdf532dfdec35de9068624e33abec4"`), and 0 unexpected path deps.
//! 2. `rules/` and `rules/data/` size bounds (`< 2 * 1024 * 1024` bytes each), parsing every
//!    `.toml` under `rules/`, validating `rules/data/services_ports.tsv` (`>= 6000` rows),
//!    and validating `rules/data/carving_rules.toml` (`header_offset <= 32_768`, `>= 2` non-zero
//!    header bytes).
//! 3. `verify_sha256_bytes`, `NsrlBloomFilter::from_bytes` magic rejection, and
//!    `transpile_winapp2_ini` / `verify_and_install_winapp2_pack` SHA-256 mismatch rejection.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use broomie_core::cleaners::{
    transpile_winapp2_ini, verify_and_install_winapp2_pack,
    verify_sha256_bytes as cleaners_verify_sha256_bytes,
};
use broomie_core::monitor::ServicePortCatalog;
use broomie_core::platform::{StandardPaths, sha256_hex as platform_sha256_hex};
use broomie_core::recovery::{NSRL_BLOOM_MAGIC, NsrlBloomFilter, parse_external_carving_rules};
use broomie_core::update::{sha256_hex as update_sha256_hex, verify_sha256_bytes};
use serde_json::Value as JsonValue;
use tempfile::TempDir;
use toml::Value as TomlValue;

type AuditResult<T = ()> = Result<T, Box<dyn Error>>;

const EXPECTED_VERSION: &str = env!("CARGO_PKG_VERSION");
const EXPECTED_LICENSE: &str = "GPL-3.0-only";
const APPROVED_RUNE_REPO: &str = "https://github.com/anomalyco/rune";
const APPROVED_RUNE_REV: &str = "18266e2165cdf532dfdec35de9068624e33abec4";
const MAX_RULES_BYTES: u64 = 2 * 1024 * 1024;

const EXPECTED_WORKSPACE_CRATES: [&str; 13] = [
    "broomie-analyzer",
    "broomie-cleaners",
    "broomie-cli",
    "broomie-core",
    "broomie-gui",
    "broomie-helper",
    "broomie-i18n",
    "broomie-mcp",
    "broomie-monitor",
    "broomie-platform",
    "broomie-recovery",
    "broomie-storage",
    "broomie-tui",
];

const FORBIDDEN_HTTP_TLS_CRATES: [&str; 11] = [
    "reqwest",
    "hyper",
    "hyper-util",
    "hyper-tls",
    "native-tls",
    "tokio-rustls",
    "tokio-native-tls",
    "curl",
    "isahc",
    "surf",
    "attohttpc",
];

fn workspace_root() -> AuditResult<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to resolve workspace root from CARGO_MANIFEST_DIR")?;
    Ok(fs::canonicalize(root)?)
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> AuditResult {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        assert!(
            !meta.file_type().is_symlink(),
            "unexpected symlink inside rules directory: {}",
            path.display()
        );
        if meta.is_dir() {
            collect_files_recursive(&path, out)?;
        } else if meta.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

// ===========================================================================
// 1. Workspace metadata, Cargo.toml, and Cargo.lock supply-chain audit
// ===========================================================================

#[test]
fn supply_chain_metadata_cargo_toml_and_cargo_lock_audit() -> AuditResult {
    let root = workspace_root()?;

    // 1A. Run `cargo metadata --offline --locked --no-deps --format-version 1`.
    let cargo_bin = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo_bin)
        .args([
            "metadata",
            "--offline",
            "--locked",
            "--no-deps",
            "--format-version",
            "1",
        ])
        .current_dir(&root)
        .output()?;
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let meta_json: JsonValue = serde_json::from_slice(&output.stdout)?;
    let packages = meta_json
        .get("packages")
        .and_then(JsonValue::as_array)
        .ok_or("cargo metadata missing packages array")?;
    assert_eq!(
        packages.len(),
        EXPECTED_WORKSPACE_CRATES.len(),
        "expected exactly {} workspace crates",
        EXPECTED_WORKSPACE_CRATES.len()
    );

    let expected_names: BTreeSet<&str> = EXPECTED_WORKSPACE_CRATES.into_iter().collect();
    let mut seen_names = BTreeSet::new();
    for pkg in packages {
        let name = pkg
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or("package missing name")?;
        let version = pkg
            .get("version")
            .and_then(JsonValue::as_str)
            .ok_or("package missing version")?;
        let license = pkg
            .get("license")
            .and_then(JsonValue::as_str)
            .ok_or("package missing license")?;

        assert_eq!(
            version, EXPECTED_VERSION,
            "workspace crate {name} must report version {EXPECTED_VERSION}"
        );
        assert_eq!(
            license, EXPECTED_LICENSE,
            "workspace crate {name} must report license {EXPECTED_LICENSE}"
        );
        seen_names.insert(name);
    }
    assert_eq!(seen_names, expected_names);

    // 1B. Parse root Cargo.toml directly.
    let cargo_toml_raw = fs::read_to_string(root.join("Cargo.toml"))?;
    let cargo_toml: TomlValue = toml::from_str(&cargo_toml_raw)?;
    let ws_pkg = cargo_toml
        .get("workspace")
        .and_then(|w| w.get("package"))
        .ok_or("root Cargo.toml missing [workspace.package]")?;
    assert_eq!(
        ws_pkg.get("version").and_then(TomlValue::as_str),
        Some(EXPECTED_VERSION)
    );
    assert_eq!(
        ws_pkg.get("license").and_then(TomlValue::as_str),
        Some(EXPECTED_LICENSE)
    );

    let ws_deps = cargo_toml
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(TomlValue::as_table)
        .ok_or("root Cargo.toml missing [workspace.dependencies]")?;

    for (dep_name, dep_val) in ws_deps {
        if let Some(tbl) = dep_val.as_table() {
            if let Some(git_url) = tbl.get("git").and_then(TomlValue::as_str) {
                assert_eq!(
                    git_url, APPROVED_RUNE_REPO,
                    "unapproved git dependency {dep_name}: {git_url}"
                );
                assert_eq!(
                    tbl.get("rev").and_then(TomlValue::as_str),
                    Some(APPROVED_RUNE_REV),
                    "git dependency {dep_name} must pin exact approved rev"
                );
            }
            if let Some(path_val) = tbl.get("path").and_then(TomlValue::as_str) {
                let expected_rel = format!("crates/{dep_name}");
                assert_eq!(
                    path_val, expected_rel,
                    "unexpected path dependency {dep_name}: {path_val}"
                );
            }
        }
    }

    if let Some(patch_crates) = cargo_toml
        .get("patch")
        .and_then(|p| p.get("crates-io"))
        .and_then(TomlValue::as_table)
    {
        for (patch_name, patch_val) in patch_crates {
            let tbl = patch_val
                .as_table()
                .ok_or("patch.crates-io entry must be a table")?;
            assert!(
                tbl.get("path").is_none(),
                "unexpected path patch in [patch.crates-io] for {patch_name}"
            );
            assert_eq!(
                tbl.get("git").and_then(TomlValue::as_str),
                Some(APPROVED_RUNE_REPO),
                "unapproved git patch for {patch_name}"
            );
            assert_eq!(
                tbl.get("rev").and_then(TomlValue::as_str),
                Some(APPROVED_RUNE_REV),
                "git patch for {patch_name} must pin exact approved rev"
            );
        }
    }

    // 1C. Parse Cargo.lock directly: 0 HTTP/TLS crates, 0 unapproved git deps, 0 unexpected path deps.
    let cargo_lock_raw = fs::read_to_string(root.join("Cargo.lock"))?;
    let cargo_lock: TomlValue = toml::from_str(&cargo_lock_raw)?;
    let lock_pkgs = cargo_lock
        .get("package")
        .and_then(TomlValue::as_array)
        .ok_or("Cargo.lock missing [[package]] array")?;

    let expected_lock_source =
        format!("git+{APPROVED_RUNE_REPO}?rev={APPROVED_RUNE_REV}#{APPROVED_RUNE_REV}");
    let mut git_dep_count = 0usize;
    let mut local_pkg_names = BTreeSet::new();

    for pkg in lock_pkgs {
        let name = pkg
            .get("name")
            .and_then(TomlValue::as_str)
            .ok_or("Cargo.lock package missing name")?;

        assert!(
            !FORBIDDEN_HTTP_TLS_CRATES.contains(&name),
            "forbidden HTTP/TLS client crate found in Cargo.lock: {name}"
        );

        match pkg.get("source").and_then(TomlValue::as_str) {
            None => {
                assert!(
                    expected_names.contains(name),
                    "unexpected local/path dependency in Cargo.lock without source: {name}"
                );
                local_pkg_names.insert(name);
            }
            Some(src) if src.starts_with("git+") => {
                assert_eq!(
                    src, expected_lock_source,
                    "unapproved git dependency in Cargo.lock for {name}: {src}"
                );
                git_dep_count += 1;
            }
            Some(src) => {
                assert!(
                    src.starts_with("registry+"),
                    "unexpected non-registry source for {name}: {src}"
                );
            }
        }
    }

    assert_eq!(
        local_pkg_names, expected_names,
        "Cargo.lock must contain exact 13 workspace packages without external path deps"
    );
    assert!(
        git_dep_count > 0,
        "expected approved pinned rune git packages in Cargo.lock"
    );

    Ok(())
}

// ===========================================================================
// 2. rules/ and rules/data/ asset bounds & schema validation
// ===========================================================================

#[test]
fn embedded_rules_and_data_assets_meet_size_and_schema_invariants() -> AuditResult {
    let root = workspace_root()?;
    let rules_dir = root.join("rules");
    let rules_data_dir = rules_dir.join("data");

    assert!(rules_dir.is_dir(), "rules/ directory must exist");
    assert!(rules_data_dir.is_dir(), "rules/data/ directory must exist");

    let mut all_rules_files = Vec::new();
    collect_files_recursive(&rules_dir, &mut all_rules_files)?;
    let total_rules_bytes: u64 = all_rules_files
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .sum();
    assert!(
        total_rules_bytes > 0 && total_rules_bytes < MAX_RULES_BYTES,
        "rules/ total size {total_rules_bytes} must be < {MAX_RULES_BYTES} bytes"
    );

    let mut data_files = Vec::new();
    collect_files_recursive(&rules_data_dir, &mut data_files)?;
    let total_data_bytes: u64 = data_files
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .sum();
    assert!(
        total_data_bytes > 0 && total_data_bytes < MAX_RULES_BYTES,
        "rules/data/ total size {total_data_bytes} must be < {MAX_RULES_BYTES} bytes"
    );

    // Parse every `.toml` file under `rules/`.
    let mut toml_count = 0usize;
    for path in &all_rules_files {
        if path.extension().and_then(|e| e.to_str()) == Some("toml") {
            let raw = fs::read_to_string(path)?;
            let _parsed: TomlValue = toml::from_str(&raw)
                .map_err(|err| format!("failed to parse TOML {}: {err}", path.display()))?;
            toml_count += 1;
        }
    }
    assert!(toml_count > 0, "expected .toml files under rules/");

    // Validate `rules/data/services_ports.tsv` (>= 6000 rows).
    let tsv_raw = fs::read_to_string(rules_data_dir.join("services_ports.tsv"))?;
    let mut tsv_rows = 0usize;
    for (idx, raw_line) in tsv_raw.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if idx == 0 && line.starts_with("port/proto") {
            continue;
        }
        let col_count = line.split('\t').count();
        assert!(
            col_count >= 3,
            "services_ports.tsv line {} malformed (columns={col_count}): {line}",
            idx + 1
        );
        tsv_rows += 1;
    }
    assert!(
        tsv_rows >= 6000,
        "rules/data/services_ports.tsv must have >= 6000 rows, got {tsv_rows}"
    );

    let catalog = ServicePortCatalog::embedded()?;
    assert!(
        catalog.len() >= 6000,
        "ServicePortCatalog::embedded() must index >= 6000 entries, got {}",
        catalog.len()
    );

    // Validate `rules/data/carving_rules.toml` (`header_offset <= 32_768`, `>= 2` non-zero header bytes).
    let carving_raw = fs::read_to_string(rules_data_dir.join("carving_rules.toml"))?;
    let compiled_rules = parse_external_carving_rules(&carving_raw)?;
    assert!(
        !compiled_rules.is_empty(),
        "rules/data/carving_rules.toml must contain carving rules"
    );
    for compiled in &compiled_rules {
        assert!(
            compiled.rule.header_offset <= 32_768,
            "carving rule '{}' header_offset {} exceeds 32_768",
            compiled.rule.id,
            compiled.rule.header_offset
        );
        let non_zero_count = compiled.header_bytes.iter().filter(|&&b| b != 0).count();
        assert!(
            non_zero_count >= 2,
            "carving rule '{}' must contain >= 2 non-zero header bytes, found {non_zero_count}",
            compiled.rule.id
        );
    }

    Ok(())
}

// ===========================================================================
// 3. SHA-256, NSRL Bloom magic rejection, and Winapp2 pack pinning
// ===========================================================================

#[test]
fn crypto_integrity_sha256_nsrl_bloom_and_winapp2_mismatch_rejection() -> AuditResult {
    // 3A. verify_sha256_bytes across broomie_core::update and broomie_platform::sha256_hex.
    let payload = b"broomie-v1.0.0-supply-chain-integrity-payload";
    let expected_update_hex = update_sha256_hex(payload);
    let expected_platform_hex = platform_sha256_hex(payload);
    assert_eq!(expected_update_hex, expected_platform_hex);
    assert_eq!(expected_update_hex.len(), 64);

    assert!(verify_sha256_bytes(payload, &expected_update_hex));
    assert!(verify_sha256_bytes(
        payload,
        &expected_update_hex.to_ascii_uppercase()
    ));
    assert!(cleaners_verify_sha256_bytes(payload, &expected_platform_hex).is_ok());

    let mut wrong_hex = expected_update_hex.clone();
    let replacement = if wrong_hex.starts_with('0') { '1' } else { '0' };
    wrong_hex.replace_range(0..1, &replacement.to_string());
    assert!(!verify_sha256_bytes(payload, &wrong_hex));
    assert!(!verify_sha256_bytes(payload, "not-a-valid-sha256"));
    assert!(!verify_sha256_bytes(payload, &expected_update_hex[..32]));
    assert!(cleaners_verify_sha256_bytes(payload, &wrong_hex).is_err());

    // 3B. NsrlBloomFilter::from_bytes magic & bounds rejection.
    let mut bloom = NsrlBloomFilter::new_for_capacity(64, 0.01);
    bloom.insert_sha256_bytes(&broomie_core::platform::sha256_bytes(payload));
    let valid_bytes = bloom.to_bytes();
    assert_eq!(&valid_bytes[..8], NSRL_BLOOM_MAGIC);
    let decoded = NsrlBloomFilter::from_bytes(&valid_bytes)?;
    assert!(decoded.contains_payload(payload));

    let mut bad_magic = valid_bytes.clone();
    bad_magic[0..8].copy_from_slice(b"BADMAGIC");
    assert!(
        NsrlBloomFilter::from_bytes(&bad_magic).is_err(),
        "NsrlBloomFilter::from_bytes must reject invalid magic"
    );
    assert!(
        NsrlBloomFilter::from_bytes(&valid_bytes[..16]).is_err(),
        "NsrlBloomFilter::from_bytes must reject truncated header"
    );

    let mut zero_bits = valid_bytes.clone();
    zero_bits[8..16].copy_from_slice(&0u64.to_le_bytes());
    assert!(NsrlBloomFilter::from_bytes(&zero_bits).is_err());

    let mut zero_hashes = valid_bytes.clone();
    zero_hashes[16..20].copy_from_slice(&0u32.to_le_bytes());
    assert!(NsrlBloomFilter::from_bytes(&zero_hashes).is_err());

    // 3C. transpile_winapp2_ini & verify_and_install_winapp2_pack SHA-256 mismatch rejection.
    let ini = "\
[SafeApp Cache *]
LangSecRef=3021
FileKey1=%LocalAppData%\\SafeApp\\Cache|*.tmp
RegKey1=HKCU\\Software\\SafeApp\\Recent

[Unsafe Broad *]
LangSecRef=3021
FileKey1=%UserProfile%\\*|RECURSE
";
    let report = transpile_winapp2_ini("Winapp2.ini", ini);
    assert_eq!(report.sha256, platform_sha256_hex(ini.as_bytes()));
    assert_eq!(report.skipped_regkeys_count, 1);
    assert!(
        !report.imported_rules.is_empty(),
        "safe FileKey1 must transpile into RuleDefinition"
    );
    assert!(
        !report.rejected_entries.is_empty(),
        "broad %UserProfile%\\* pattern must be rejected"
    );

    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);

    let bad_sha = "f".repeat(64);
    assert!(
        verify_and_install_winapp2_pack(&paths, ini, Some(&bad_sha), false).is_err(),
        "verify_and_install_winapp2_pack must reject SHA-256 mismatch"
    );
    assert!(
        verify_and_install_winapp2_pack(&paths, ini, Some("not-hex"), false).is_err(),
        "verify_and_install_winapp2_pack must reject malformed SHA-256"
    );
    assert!(
        !paths.data_dir.join("data/Winapp2.ini").exists(),
        "rejected Winapp2 pack must never be written to disk"
    );

    let ok_report = verify_and_install_winapp2_pack(&paths, ini, Some(&report.sha256), false)?;
    assert_eq!(ok_report.sha256, report.sha256);
    assert!(paths.data_dir.join("data/Winapp2.ini").is_file());

    Ok(())
}
