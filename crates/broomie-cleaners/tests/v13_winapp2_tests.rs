#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use broomie_cleaners::{
    CleanerModule, RiskLevel, RuleCleaner, ScanContext, install_validated_winapp2_pack,
    lint_rule_definition, transpile_winapp2_ini, validate_winapp2_target_pattern,
    verify_and_install_winapp2_pack,
};
use broomie_platform::{
    ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel,
    StandardPaths, sha256_hex,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn test_profile(os: OsKind) -> PlatformProfile {
    PlatformProfile {
        os,
        arch: "x86_64".to_string(),
        hostname: "winapp2-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec],
    }
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, data).expect("write test file");
}

#[tokio::test]
async fn hostile_winapp2_user_folder_fixture_matches_zero_user_files() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());

    // Populate real user documents, desktop, downloads, keys, and synthetic C:\Users\alice tree.
    let protected_user_files = [
        home.join("Documents/tax_return_2025.pdf"),
        home.join("Documents/family_photo.jpg"),
        home.join("Desktop/project_notes.txt"),
        home.join("Downloads/archive.zip"),
        home.join(".ssh/id_ed25519"),
        home.join("user_root_secret.txt"),
        home.join("C/Users/alice/Documents/resume.docx"),
    ];
    for p in &protected_user_files {
        write_file(p, b"precious user data");
    }

    // Populate legitimate app binary + cache files + one ExcludeKey file.
    write_file(&home.join("AppData/Local/AcmeApp/acme.exe"), b"MZ");
    let cache_stale = home.join("AppData/Local/AcmeApp/Cache/stale.tmp");
    let cache_keep = home.join("AppData/Local/AcmeApp/Cache/keep.tmp");
    let cache_deep = home.join("AppData/Local/AcmeApp/Cache/nested/chunk.dat");
    write_file(&cache_stale, b"stale tmp payload");
    write_file(&cache_keep, b"excluded keep payload");
    write_file(&cache_deep, b"nested cache payload");

    // Direct strict-linter rejections across all prohibited broad/root/user-folder patterns.
    let hostile_patterns = [
        r"C:\Users\*",
        r"C:\Users\*.*",
        r"C:\Users\alice\*",
        r"C:\Users\alice\Documents\*",
        r"%UserProfile%\*",
        r"%UserProfile%\*.*",
        r"%UserProfile%|*.*|RECURSE",
        r"$HOME\*",
        r"$HOME/*",
        r"~/*",
        r"/*",
        r"%SystemDrive%\*",
        r"%WinDir%\*",
        r"%ProgramFiles%\*",
        r"%UserProfile%\Documents\*",
        r"%UserProfile%\Documents|*.*|RECURSE",
        r"%UserProfile%\Desktop\*",
        r"%UserProfile%\Downloads\*",
        r"*|*.*",
        r"%LocalAppData%\*",
        r"%AppData%\*",
        r"%Temp%\*",
        r"%UserProfile%\user_root_secret.txt",
        r"%UserProfile%\.cache|*.*",
    ];
    for bad in hostile_patterns {
        assert!(
            validate_winapp2_target_pattern(bad).is_err(),
            "expected validate_winapp2_target_pattern to reject '{bad}'"
        );
    }

    // Valid app/cache patterns must pass.
    for good in [
        r"%LocalAppData%\AcmeApp\Cache|*.tmp",
        r"%LocalAppData%\AcmeApp\Cache|*.*|RECURSE",
        r"%AppData%\AcmeApp\Logs|*.log",
        r"~/.cache/acme_tool|*.cache",
        r"C:\Users\alice\AppData\Local\AcmeApp\Cache|*.tmp",
    ] {
        let res = validate_winapp2_target_pattern(good);
        assert!(
            res.is_ok(),
            "expected validate_winapp2_target_pattern to accept '{good}', got {res:?}"
        );
    }

    let ini = r#"
; Hostile and mixed Winapp2.ini fixture
[Evil User Wipe *]
LangSecRef=3021
FileKey1=C:\Users\*
FileKey2=C:\Users\*.*
FileKey3=%UserProfile%\*
FileKey4=%UserProfile%\*.*
FileKey5=$HOME\*
FileKey6=~/*
FileKey7=/*
FileKey8=%SystemDrive%\*
FileKey9=%WinDir%\*
FileKey10=%ProgramFiles%\*
FileKey11=%UserProfile%\Documents|*.*|RECURSE
FileKey12=%UserProfile%\Desktop|*.*
FileKey13=%UserProfile%\Downloads|*.*
FileKey14=*|*.*
RegKey1=HKCU\Software\Evil\History
RegKey2=HKLM\Software\Evil\MRU

[Registry Only Cleaner *]
LangSecRef=3025
Detect=HKCU\Software\RegistryOnly
RegKey1=HKCU\Software\RegistryOnly\Cache

[Acme App Cache *]
LangSecRef=3021
DetectFile=%LocalAppData%\AcmeApp\acme.exe
Detect=HKCU\Software\AcmeApp
FileKey1=%LocalAppData%\AcmeApp\Cache|*.tmp
ExcludeKey1=FILE|%LocalAppData%\AcmeApp\Cache|keep.tmp

[Acme Recursive Cache *]
LangSecRef=3021
Warning=Clears all nested cache files.
FileKey1=%LocalAppData%\AcmeApp\Cache|*.*|RECURSE
ExcludeKey1=FILE|%LocalAppData%\AcmeApp\Cache|keep.tmp
"#;

    let report = transpile_winapp2_ini("hostile-fixture.ini", ini);
    assert_eq!(report.source_label, "hostile-fixture.ini");
    assert_eq!(report.sha256, sha256_hex(ini.as_bytes()));

    // Anti-scope: all 3 RegKey# entries skipped, zero registry cleaners generated.
    assert_eq!(report.skipped_regkeys_count, 3);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("Windows Registry cleaners")),
        "expected RegKey explanatory note in warnings: {:?}",
        report.warnings
    );

    // Every hostile FileKey# rejected; Registry Only Cleaner produced 0 rules.
    assert!(
        report.rejected_entries.len() >= 14,
        "expected >= 14 rejected entries, got: {:?}",
        report.rejected_entries
    );
    assert_eq!(
        report.imported_rules.len(),
        2,
        "only the 2 safe Acme rules should import: {:?}",
        report.imported_rules
    );
    assert!(
        !report
            .imported_rules
            .iter()
            .any(|r| r.name.contains("Evil") || r.name.contains("Registry Only")),
        "evil and registry-only sections must never import"
    );

    // Every imported rule passes lint_rule_definition, and recursive/broad rule is Caution.
    for rule in &report.imported_rules {
        assert!(
            lint_rule_definition(rule).is_ok(),
            "imported rule '{}' failed lint_rule_definition",
            rule.id
        );
    }
    let recursive_rule = report
        .imported_rules
        .iter()
        .find(|r| r.id == "winapp2.acme_recursive_cache")
        .expect("recursive rule");
    assert_eq!(recursive_rule.risk, RiskLevel::Caution);

    // Scan imported rules against the synthetic home tree and verify 0 user files match!
    let profile = test_profile(OsKind::Linux(LinuxDistro::Ubuntu));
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
        let cleaner = RuleCleaner::new(rule.clone());
        let items = cleaner.scan(&ctx, &cancel).await.expect("scan rule");
        for item in items {
            matched_paths.push(item.path);
        }
    }

    assert!(
        matched_paths.contains(&cache_stale),
        "expected stale cache file to match: {matched_paths:?}"
    );
    assert!(
        matched_paths.contains(&cache_deep),
        "expected nested recursive cache file to match: {matched_paths:?}"
    );
    assert!(
        !matched_paths.contains(&cache_keep),
        "ExcludeKey1 file must never be matched: {matched_paths:?}"
    );
    for user_file in &protected_user_files {
        assert!(
            !matched_paths.contains(user_file),
            "user file '{}' must NEVER be matched by Winapp2 rules",
            user_file.display()
        );
        assert!(
            user_file.is_file(),
            "user file '{}' must remain intact on disk",
            user_file.display()
        );
    }
}

#[test]
fn winapp2_sha256_verification_and_opt_in_install() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());

    let ini = r#"
[Sample App *]
LangSecRef=3021
FileKey1=%LocalAppData%\SampleApp\Cache|*.tmp
"#;
    let valid_sha = sha256_hex(ini.as_bytes());
    let dest = paths.data_dir.join("data/Winapp2.ini");

    // 1. Dry-run never writes to disk.
    let dry_report = verify_and_install_winapp2_pack(&paths, ini, Some(&valid_sha), true)
        .expect("dry-run install");
    assert_eq!(dry_report.sha256, valid_sha);
    assert_eq!(dry_report.imported_rules.len(), 1);
    assert!(!dest.exists(), "dry_run must not write Winapp2.ini");

    // 2. Wrong SHA-256 or malformed SHA-256 fails closed without writing.
    let wrong_sha = "0".repeat(64);
    assert!(verify_and_install_winapp2_pack(&paths, ini, Some(&wrong_sha), false).is_err());
    assert!(verify_and_install_winapp2_pack(&paths, ini, Some("not-hex"), false).is_err());
    assert!(!dest.exists());

    // 3. Valid SHA-256 with dry_run=false installs atomically under data_dir/data/Winapp2.ini.
    let installed = install_validated_winapp2_pack(&paths, ini, Some(&valid_sha), false)
        .expect("opt-in install");
    assert_eq!(installed.sha256, valid_sha);
    assert!(
        dest.is_file(),
        "Winapp2.ini must be persisted under data/Winapp2.ini"
    );
    assert_eq!(fs::read_to_string(&dest).expect("read installed"), ini);

    // 4. Symlinked destination is rejected.
    #[cfg(unix)]
    {
        fs::remove_file(&dest).expect("remove dest");
        let outside = tmp.path().join("outside.ini");
        fs::write(&outside, b"outside").expect("write outside");
        std::os::unix::fs::symlink(&outside, &dest).expect("symlink dest");
        assert!(verify_and_install_winapp2_pack(&paths, ini, Some(&valid_sha), false).is_err());
        assert_eq!(
            fs::read_to_string(&outside).expect("read outside"),
            "outside"
        );
    }
}
