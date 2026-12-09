//! Milestone 6 (`v1.0.0 GA`) — `broomie-cleaners` Security & Safety Audit Probes.
//!
//! Verifies:
//! 1. `Winapp2.ini` linter probes: `transpile_winapp2_ini`, `validate_winapp2_target_pattern`,
//!    and `lint_rule_definition` reject broad user-folder (`C:\Users\*`, `%UserProfile%\*.*`,
//!    `$HOME/*`, `~/*`, `%UserProfile%\Documents\*`, `%UserProfile%\Desktop\*`), UNC
//!    (`\\server\share\*`), and `CurDir` targets, NEVER transpile `RegKey#` into registry
//!    cleaners, and produce `0` user-file matches on a synthetic fixture tree.
//! 2. Behavioral verification via `broomie_cleaners::load_rules(&paths)` cleanly loading
//!    embedded + empty user rules and exempting metadata TOMLs (`carving_rules.toml`,
//!    `app_blueprints.toml`, `explainer.toml`, `pup_signatures.toml`).
//! 3. `StandardPaths` `whitelist` isolation (`paths.config_dir.join("whitelist")`).

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::time::{Duration, SystemTime};

use broomie_cleaners::{
    CleanerCategory, CleanerModule, HomeProjectScanner, RiskLevel, RuleCleaner, RuleDefinition,
    RuleTarget, ScanContext, lint_rule_definition, load_plain_whitelist_file, load_rules,
    merge_whitelist_excludes, transpile_winapp2_ini, validate_winapp2_target_pattern,
};
use broomie_platform::{
    ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel,
    StandardPaths,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn Error>>;

fn test_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Ubuntu),
        arch: "x86_64".to_string(),
        hostname: "v100-cleaners-audit".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec],
    }
}

fn write_bytes(path: &Path, data: &[u8]) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, data)?;
    Ok(())
}

#[tokio::test]
async fn v100_winapp2_linter_rejects_user_folders_unc_curdir_and_regkeys() -> TestResult {
    // 1. Direct pattern rejection probes
    let hostile_winapp2_patterns = [
        r"C:\Users\*",
        r"C:\Users\*.*",
        r"%UserProfile%\*.*",
        r"%UserProfile%\*",
        r"$HOME/*",
        r"~/*",
        r"%UserProfile%\Documents\*",
        r"%UserProfile%\Desktop\*",
        r"\\server\share\*",
        r"\\server\share\Documents\*",
        r"\\.\C:\Users\*",
        r".",
        r"./*",
        r"C:\.\Users\*",
        r"%UserProfile%\.\Documents\*",
        r"%UserProfile%\.\.|*.*|RECURSE",
        r"~/./.|*",
        r"$HOME/./Desktop/*",
    ];
    for pat in hostile_winapp2_patterns {
        assert!(
            validate_winapp2_target_pattern(pat).is_err(),
            "validate_winapp2_target_pattern must reject '{pat}'"
        );
    }

    // 2. lint_rule_definition rejects broad user-root globs, UNC, CurDir-collapsing, and unanchored patterns
    let lint_rejected_patterns = [
        r"C:\Users",
        r"%UserProfile%\*.*",
        r"$HOME/*",
        r"~/*",
        r"\\server\share\*",
        r".",
        r"./*",
        r"%UserProfile%\.\.",
    ];
    for (idx, pat) in lint_rejected_patterns.iter().enumerate() {
        let rule = RuleDefinition {
            id: format!("audit.reject_{idx}"),
            name: "Hostile Rule".to_string(),
            description: "Adversarial lint probe".to_string(),
            category: CleanerCategory::App,
            risk: RiskLevel::Safe,
            os: vec![],
            process_names: vec![],
            disabled: false,
            targets: vec![RuleTarget {
                label: "Hostile Target".to_string(),
                paths: vec![(*pat).to_string()],
                risk: None,
                notes: None,
                excludes: vec![],
                process_names: vec![],
                files_only: false,
                ..RuleTarget::default()
            }],
            detect_files: vec![],
            detect_os: None,
            detect_registry: vec![],
        };
        assert!(
            lint_rule_definition(&rule).is_err(),
            "lint_rule_definition must reject pattern '{pat}'"
        );
    }

    // 3. transpile_winapp2_ini rejects hostile sections, skips ALL RegKey#, and matches 0 user files
    let tmp = TempDir::new()?;
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());

    let protected_user_files = [
        home.join("Documents/tax_2026.pdf"),
        home.join("Desktop/passwords.txt"),
        home.join("Downloads/archive.tar.zst"),
        home.join(".ssh/id_ed25519"),
        home.join("user_root_secret.txt"),
        home.join("C/Users/alice/Documents/secret.docx"),
    ];
    for p in &protected_user_files {
        write_bytes(p, b"protected-personal-data")?;
    }

    // Also include a legitimate app cache directory with an excluded file
    let cache_dir = home.join("AppData/Local/SafeVendor/Cache");
    let safe_tmp = cache_dir.join("cache_blob.tmp");
    let keep_cfg = cache_dir.join("keep.cfg");
    write_bytes(&safe_tmp, b"cache-junk")?;
    write_bytes(&keep_cfg, b"keep-config")?;

    let hostile_ini = r#"
[Hostile Broad User Rules *]
LangSecRef=3021
FileKey1=C:\Users\*
FileKey2=%UserProfile%\*.*
FileKey3=$HOME/*
FileKey4=~/*
FileKey5=%UserProfile%\Documents\*
FileKey6=%UserProfile%\Desktop\*
FileKey7=\\server\share\*
FileKey8=C:\.\Users\*
FileKey9=%UserProfile%\.\.|*.*|RECURSE
FileKey10=.
RegKey1=HKCU\Software\Acme\Recent
RegKey2=HKLM\Software\Acme\Telemetry
REGKEY3=HKCU\Software\Microsoft\Windows\CurrentVersion\Run

[Hostile CurDir Subdir *]
LangSecRef=3021
FileKey1=%LocalAppData%\.\*|*.*|RECURSE
RegKey1=HKCU\Software\Other\Keys

[Safe App Cache *]
LangSecRef=3021
FileKey1=%LocalAppData%\SafeVendor\Cache|*.*|RECURSE
ExcludeKey1=FILE|%LocalAppData%\SafeVendor\Cache|keep.cfg
RegKey1=HKCU\Software\SafeVendor\MRU
"#;

    let report = transpile_winapp2_ini("audit.ini", hostile_ini);
    assert_eq!(
        report.skipped_regkeys_count, 5,
        "all RegKey# entries must be skipped and never transpiled"
    );
    assert!(
        !report
            .imported_rules
            .iter()
            .any(|r| r.id.contains("hostile")),
        "hostile Winapp2 sections must not import any rules: {:?}",
        report.imported_rules
    );
    for rule in &report.imported_rules {
        assert!(
            lint_rule_definition(rule).is_ok(),
            "every imported rule must pass lint_rule_definition"
        );
        let serialized = toml::to_string(rule)?;
        assert!(
            !serialized.contains("HKCU") && !serialized.contains("HKLM"),
            "registry keys must never appear in transpiled rules"
        );
    }

    let profile = test_profile();
    let inspector = MockProcessBackend::default();
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let cancel = CancellationToken::new();

    let mut matched_paths = Vec::new();
    for rule in &report.imported_rules {
        let items = RuleCleaner::new(rule.clone()).scan(&ctx, &cancel).await?;
        for item in items {
            matched_paths.push(item.path);
        }
    }

    for uf in &protected_user_files {
        assert!(
            !matched_paths.contains(uf),
            "Winapp2 scan matched protected user file {}",
            uf.display()
        );
        assert!(uf.is_file());
    }
    assert!(matched_paths.contains(&safe_tmp));
    assert!(!matched_paths.contains(&keep_cfg));

    Ok(())
}

#[test]
fn v100_load_rules_exempts_embedded_metadata_tomls_and_loads_cleanly() -> TestResult {
    // 1. Embedded rules + completely empty user rules directory
    let empty_tmp = TempDir::new()?;
    let empty_paths = StandardPaths::for_home(empty_tmp.path().to_path_buf());
    let embedded_rules = load_rules(&empty_paths)?;
    assert!(
        embedded_rules.len() >= 42,
        "expected >= 42 embedded rules, got {}",
        embedded_rules.len()
    );
    for rule in &embedded_rules {
        assert!(!rule.id.trim().is_empty());
        assert!(!rule.name.trim().is_empty());
    }

    // 2. Non-cleaner metadata TOMLs placed in user rules dir & `data/` subdir are exempted
    let meta_tmp = TempDir::new()?;
    let meta_paths = StandardPaths::for_home(meta_tmp.path().to_path_buf());
    let user_rules = meta_paths.broomie_user_rules_dir();

    for metadata_toml in [
        "carving_rules.toml",
        "app_blueprints.toml",
        "explainer.toml",
        "pup_signatures.toml",
        "signatures.toml",
        "pricing.toml",
        "mcp_poisoning.toml",
        "triggers.toml",
    ] {
        write_bytes(
            &user_rules.join(metadata_toml),
            b"[[metadata_entries]]\nkey = \"non-cleaner-dataset\"\n",
        )?;
    }
    write_bytes(
        &user_rules.join("data/custom_data.toml"),
        b"[[rows]]\nport = 9100\n",
    )?;

    let loaded_with_meta = load_rules(&meta_paths)?;
    assert_eq!(
        loaded_with_meta.len(),
        embedded_rules.len(),
        "metadata TOMLs must be ignored by RuleEngine::load_rules"
    );

    Ok(())
}

#[tokio::test]
async fn v100_standard_paths_whitelist_isolation() -> TestResult {
    let tmp_a = TempDir::new()?;
    let tmp_b = TempDir::new()?;
    let home_a = tmp_a.path();
    let home_b = tmp_b.path();

    let paths_a = StandardPaths::for_home(home_a.to_path_buf());
    let paths_b = StandardPaths::for_home(home_b.to_path_buf());

    let kept_a = home_a.join("projects").join("kept-project");
    let stale_a = home_a.join("projects").join("stale-project");
    let old = SystemTime::now() - Duration::from_secs(40 * 86_400);
    for proj in [&kept_a, &stale_a] {
        write_bytes(&proj.join("package.json"), b"{}")?;
        write_bytes(
            &proj.join("node_modules/pkg/index.js"),
            b"module.exports=1;",
        )?;
        for fpath in [
            proj.join("package.json"),
            proj.join("node_modules/pkg/index.js"),
            proj.join("node_modules/pkg"),
            proj.join("node_modules"),
            proj.clone(),
        ] {
            if fpath.is_file() {
                let f = OpenOptions::new().write(true).open(&fpath)?;
                f.set_modified(old)?;
            } else {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::OpenOptionsExt;
                    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
                    if let Ok(d) = OpenOptions::new()
                        .write(true)
                        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                        .open(&fpath)
                    {
                        drop(d.set_modified(old));
                    }
                }
                #[cfg(not(windows))]
                if let Ok(d) = fs::File::open(&fpath) {
                    drop(d.set_modified(old));
                }
            }
        }
    }

    // Write whitelist strictly inside home_a's StandardPaths config_dir
    let whitelist_a = paths_a.config_dir.join("whitelist");
    write_bytes(
        &whitelist_a,
        b"# isolated whitelist\n~/projects/kept-project\n",
    )?;

    // Home A resolves its isolated whitelist; Home B remains completely isolated (empty)
    let loaded_a = load_plain_whitelist_file(&paths_a);
    assert_eq!(loaded_a, vec![kept_a.to_string_lossy().into_owned()]);
    assert!(
        load_plain_whitelist_file(&paths_b).is_empty(),
        "whitelist must stay isolated per StandardPaths"
    );

    let merged_a = merge_whitelist_excludes(&paths_a, &["custom-exclude".to_string()]);
    assert_eq!(
        merged_a,
        vec![
            "custom-exclude".to_string(),
            kept_a.to_string_lossy().into_owned()
        ]
    );

    // Symlinked whitelist file must be rejected safely
    #[cfg(unix)]
    {
        let wl_b = paths_b.config_dir.join("whitelist");
        if let Some(parent) = wl_b.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(&whitelist_a, &wl_b)?;
        assert!(
            load_plain_whitelist_file(&paths_b).is_empty(),
            "symlinked whitelist file must be ignored"
        );
    }

    // Behavioral check: HomeProjectScanner honors paths_a whitelist without matching kept_a
    let profile = test_profile();
    let inspector = MockProcessBackend::default();
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths_a,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: None,
    };
    let items = HomeProjectScanner::with_root(home_a.to_path_buf())
        .scan(&ctx, &CancellationToken::new())
        .await?;
    assert!(
        !items.iter().any(|i| i.path.starts_with(&kept_a)),
        "whitelisted project must not appear in scan results: {items:?}"
    );
    assert!(
        items.iter().any(|i| i.path.starts_with(&stale_a)),
        "non-whitelisted stale project should still be scanned"
    );

    Ok(())
}
