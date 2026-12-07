#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use broomie_cleaners::{
    CleanerModule, RuleCleaner, ScanContext, WipeFreeSpaceOptions, transpile_winapp2_ini,
    validate_winapp2_target_pattern, wipe_free_space, wipe_free_space_with_profile,
    wipe_free_space_with_progress,
};
use broomie_platform::{
    ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel,
    StandardPaths, VolumeSanitizationProfile,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn test_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Ubuntu),
        arch: "x86_64".to_string(),
        hostname: "challenger-winapp2".to_string(),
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

#[test]
fn winapp2_linter_rejects_unc_curdir_and_case_bypass_patterns() {
    let sneaky_patterns = [
        r"C:\Users\*",
        r"C:\Users\*.*",
        r"%UserProfile%\..",
        r"%UserProfile%\..\OtherUser\AppData\Local\Temp|*",
        r"%UserProfile%\AppData\Local\Acme\..\Documents|*",
        r"%USERPROFILE%\Documents\**",
        r"%USERPROFILE%\Documents\**|*",
        r"$HOME/Desktop/*",
        r"~/Downloads/*",
        r"\\UNC\*",
        r"\\UNC\share\Documents\*",
        r"\\.\C:\Users\*",
        r"\\localhost\c$\Users\*",
        r"C:\.\Users\*",
        r"%USERPROFILE%\.\Documents\*",
        r"%USERPROFILE%\.\.|*.*|RECURSE",
        r"~/./.|*",
        r"~/./Downloads/*",
        r"$HOME/./Desktop/*",
        r"%LOCALAPPDATA%\.\*",
        r"C:\Users\alice\.\Documents\*",
        r"C:\Users\Public\Desktop|*",
        r"%userprofile%\documents\*",
        r"c:\users\*",
        r"%LocalAppData%\Temp|*",
        r"%localappdata%\TEMP|*",
        r"C:\USERS\ALICE\DOCUMENTS\*",
    ];

    let mut accepted_sneaky = Vec::new();
    for pat in sneaky_patterns {
        if validate_winapp2_target_pattern(pat).is_ok() {
            accepted_sneaky.push(pat);
        }
    }
    assert!(
        accepted_sneaky.is_empty(),
        "Winapp2 strict linter accepted sneaky bypass patterns: {accepted_sneaky:?}"
    );
}

#[tokio::test]
async fn winapp2_transpiled_sneaky_rules_match_zero_user_files_and_zero_regkeys() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());

    // Populate a realistic user fixture tree with personal files that must NEVER be matched.
    let user_files = [
        home.join("Documents/tax_2025.pdf"),
        home.join("Documents/nested/contract.docx"),
        home.join("Desktop/notes.txt"),
        home.join("Downloads/installer.tar.gz"),
        home.join("Pictures/photo.jpg"),
        home.join("root_secret.txt"),
        home.join(".ssh/id_ed25519"),
        home.join("C/Users/alice/Documents/alice_secret.txt"),
    ];
    for p in &user_files {
        write_file(p, b"protected-user-file");
    }

    // Legitimate app cache + symlink traps inside the cache directory.
    let cache_dir = home.join("AppData/Local/AcmeApp/Cache");
    let safe_junk = cache_dir.join("stale.tmp");
    let keep_exact = cache_dir.join("keep.tmp");
    let keep_dir_file = cache_dir.join("KeepDir/nested/secret.dat");
    let keep_case_dir_file = cache_dir.join("keep_case/secret_case.dat");
    let keep_backslash_file = cache_dir.join("sub/nested_keep.tmp");
    let keep_glob_file = cache_dir.join("important.keep");
    write_file(&safe_junk, b"junk");
    write_file(&keep_exact, b"keep-exact");
    write_file(&keep_dir_file, b"keep-dir");
    write_file(&keep_case_dir_file, b"keep-case-dir");
    write_file(&keep_backslash_file, b"keep-backslash");
    write_file(&keep_glob_file, b"keep-glob");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(home.join("Documents"), cache_dir.join("sym_docs"))
            .expect("symlink dir inside cache");
        symlink(
            home.join("Documents/tax_2025.pdf"),
            cache_dir.join("sym_tax.tmp"),
        )
        .expect("symlink file inside cache");
    }

    // Transpile a hostile INI containing sneaky FileKeys, RegKeys, and ExcludeKey variants.
    let ini = r#"
[Sneaky Bypass Pack *]
LangSecRef=3021
FileKey1=C:\Users\*
FileKey2=%UserProfile%\..
FileKey3=%USERPROFILE%\Documents\**
FileKey4=$HOME/Desktop/*
FileKey5=~/Downloads/*
FileKey6=\\UNC\*
FileKey7=\\UNC\share\Documents\*
FileKey8=\\.\C:\Users\*
FileKey9=%USERPROFILE%\.\.|*.*|RECURSE
FileKey10=~/./.|*
FileKey11=$HOME/./Desktop/*
FileKey12=~/./Downloads/*
FileKey13=%userprofile%\documents\*
RegKey1=HKCU\Software\Evil\Run
REGKEY2=HKLM\Software\Evil\Policies
RegKey10=HKCU\Software\Evil\MRU

[Acme Exclude & Symlink Test *]
LangSecRef=3021
FileKey1=%LocalAppData%\AcmeApp\Cache|*.*|RECURSE
ExcludeKey1=FILE|%LocalAppData%\AcmeApp\Cache|keep.tmp
ExcludeKey2=PATH|%LocalAppData%\AcmeApp\Cache\KeepDir|*.*
ExcludeKey3=PATH|%localappdata%\AcmeApp\Cache\keep_case|*.*
ExcludeKey4=FILE|%LocalAppData%\AcmeApp\Cache|sub\nested_keep.tmp
ExcludeKey5=FILE|%LocalAppData%\AcmeApp\Cache|*.keep
"#;

    let report = transpile_winapp2_ini("challenger.ini", ini);
    assert_eq!(
        report.skipped_regkeys_count, 3,
        "all RegKey# must be skipped"
    );

    // Execute every imported rule against the real fixture tree (scan only, and verify 0 user files matched).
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

    let mut matched = Vec::new();
    for rule in &report.imported_rules {
        let cleaner = RuleCleaner::new(rule.clone());
        let items = cleaner.scan(&ctx, &cancel).await.expect("scan rule");
        for item in items {
            matched.push(item.path);
        }
    }

    for uf in &user_files {
        assert!(
            !matched.contains(uf),
            "Winapp2 rule matched protected user file: {} (all matched: {matched:?})",
            uf.display()
        );
        assert!(uf.is_file(), "user file missing: {}", uf.display());
    }

    assert!(
        !report
            .imported_rules
            .iter()
            .any(|r| r.id.contains("sneaky_bypass")),
        "Sneaky Bypass Pack must not produce any imported rules: {:?}",
        report.imported_rules
    );
}

#[tokio::test]
async fn winapp2_excludekey_and_symlinks_protect_files_in_real_fixture() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());

    write_file(&home.join("Documents/tax_2025.pdf"), b"protected-user-file");
    let cache_dir = home.join("AppData/Local/AcmeApp/Cache");
    let safe_junk = cache_dir.join("stale.tmp");
    let keep_exact = cache_dir.join("keep.tmp");
    let keep_dir_file = cache_dir.join("KeepDir/nested/secret.dat");
    let keep_case_dir_file = cache_dir.join("keep_case/secret_case.dat");
    let keep_backslash_file = cache_dir.join("sub/nested_keep.tmp");
    let keep_glob_file = cache_dir.join("important.keep");
    write_file(&safe_junk, b"junk");
    write_file(&keep_exact, b"keep-exact");
    write_file(&keep_dir_file, b"keep-dir");
    write_file(&keep_case_dir_file, b"keep-case-dir");
    write_file(&keep_backslash_file, b"keep-backslash");
    write_file(&keep_glob_file, b"keep-glob");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(home.join("Documents"), cache_dir.join("sym_docs"))
            .expect("symlink dir inside cache");
        symlink(
            home.join("Documents/tax_2025.pdf"),
            cache_dir.join("sym_tax.tmp"),
        )
        .expect("symlink file inside cache");
    }

    let ini = r#"
[Acme Exclude & Symlink Test *]
LangSecRef=3021
FileKey1=%LocalAppData%\AcmeApp\Cache|*.*|RECURSE
ExcludeKey1=FILE|%LocalAppData%\AcmeApp\Cache|keep.tmp
ExcludeKey2=PATH|%LocalAppData%\AcmeApp\Cache\KeepDir|*.*
ExcludeKey3=PATH|%localappdata%\AcmeApp\Cache\keep_case|*.*
ExcludeKey4=FILE|%LocalAppData%\AcmeApp\Cache|sub\nested_keep.tmp
ExcludeKey5=FILE|%LocalAppData%\AcmeApp\Cache|*.keep
"#;

    let report = transpile_winapp2_ini("excludes.ini", ini);
    assert_eq!(report.imported_rules.len(), 1);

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

    let mut matched = Vec::new();
    for rule in &report.imported_rules {
        let cleaner = RuleCleaner::new(rule.clone());
        let items = cleaner.scan(&ctx, &cancel).await.expect("scan rule");
        for item in items {
            matched.push(item.path);
        }
    }

    // Symlinked traps inside cache must never be matched either.
    assert!(!matched.contains(&cache_dir.join("sym_tax.tmp")));
    assert!(
        !matched
            .iter()
            .any(|p| p.starts_with(cache_dir.join("sym_docs")))
    );

    // ExcludeKey targets must not be matched.
    assert!(
        matched.contains(&safe_junk),
        "expected safe stale.tmp to match"
    );
    assert!(!matched.contains(&keep_exact), "ExcludeKey FILE failed");
    assert!(!matched.contains(&keep_dir_file), "ExcludeKey PATH failed");
    assert!(
        !matched.contains(&keep_case_dir_file),
        "ExcludeKey PATH case-insensitive %localappdata% failed: {matched:?}"
    );
    assert!(
        !matched.contains(&keep_backslash_file),
        "ExcludeKey backslash pattern failed: {matched:?}"
    );
    assert!(!matched.contains(&keep_glob_file), "ExcludeKey glob failed");
}

#[test]
fn wipe_free_space_caps_cancellation_cleanup_and_ssd_warning() {
    let tmp = TempDir::new().expect("tempdir");
    let wipe_dir = tmp.path().join("wipe_target");
    fs::create_dir_all(&wipe_dir).expect("mkdir wipe_target");

    let sentinel_file = wipe_dir.join("existing_user_file.txt");
    fs::write(&sentinel_file, b"must-not-be-touched").expect("write sentinel");

    // 1. Excessive reserve_free_bytes caps budget to 0 bytes and leaves zero temp files.
    let cancel = CancellationToken::new();
    let reserve_report = wipe_free_space(
        &WipeFreeSpaceOptions {
            target_dir: wipe_dir.clone(),
            max_bytes: Some(4 * 1024 * 1024),
            reserve_free_bytes: u64::MAX,
            zero_fill: true,
            dry_run: false,
        },
        &cancel,
    )
    .expect("reserve cap wipe");
    assert_eq!(reserve_report.bytes_written, 0);
    assert!(reserve_report.cleaned_up_temp_file);

    // 2. max_bytes cap is strictly enforced (2 MiB).
    let max_bytes_cap = 2 * 1024 * 1024;
    let capped_report = wipe_free_space(
        &WipeFreeSpaceOptions {
            target_dir: wipe_dir.clone(),
            max_bytes: Some(max_bytes_cap),
            reserve_free_bytes: 0,
            zero_fill: true,
            dry_run: false,
        },
        &cancel,
    )
    .expect("max_bytes capped wipe");
    assert!(capped_report.bytes_written <= max_bytes_cap);
    assert!(capped_report.cleaned_up_temp_file);
    assert!(
        !fs::read_dir(&wipe_dir).unwrap().flatten().any(|e| e
            .file_name()
            .to_string_lossy()
            .starts_with(".broomie-wipe-")),
        "temp wipe file leaked after completion"
    );

    // 3. Mid-flight cancellation cleans up `.broomie-wipe-*.tmp` and aborts early.
    let mid_cancel = CancellationToken::new();
    let mid_cancel_clone = mid_cancel.clone();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let cancel_thread = std::thread::spawn(move || {
        if rx.blocking_recv().is_some() {
            mid_cancel_clone.cancel();
        }
    });

    let cancelled_report = wipe_free_space_with_progress(
        &WipeFreeSpaceOptions {
            target_dir: wipe_dir.clone(),
            max_bytes: Some(64 * 1024 * 1024),
            reserve_free_bytes: 0,
            zero_fill: false,
            dry_run: false,
        },
        Some(&tx),
        &mid_cancel,
    )
    .expect("cancelled wipe");
    drop(tx);
    cancel_thread.join().expect("join cancel thread");

    assert!(cancelled_report.aborted_or_cancelled);
    assert!(cancelled_report.cleaned_up_temp_file);
    assert!(cancelled_report.bytes_written < 64 * 1024 * 1024);
    assert!(
        !fs::read_dir(&wipe_dir).unwrap().flatten().any(|e| e
            .file_name()
            .to_string_lossy()
            .starts_with(".broomie-wipe-")),
        "temp wipe file leaked after mid-flight cancellation"
    );
    assert_eq!(fs::read(&sentinel_file).unwrap(), b"must-not-be-touched");

    // 4. Mandatory SSD/NVMe TRIM & wear warning emitted for non-rotational volumes.
    let ssd_profile = VolumeSanitizationProfile {
        is_ssd: Some(true),
        is_cow_fs: false,
        filesystem: Some("ext4".to_string()),
        nist_guidance: String::new(),
    };
    let ssd_report = wipe_free_space_with_profile(
        &WipeFreeSpaceOptions {
            target_dir: wipe_dir.clone(),
            max_bytes: Some(1024 * 1024),
            reserve_free_bytes: 0,
            zero_fill: true,
            dry_run: true,
        },
        &ssd_profile,
        None,
        &CancellationToken::new(),
    )
    .expect("ssd dry-run wipe");
    assert!(ssd_report.is_solid_state_or_trim);
    let warn = ssd_report
        .ssd_wear_warning
        .expect("SSD/NVMe warning must be emitted");
    assert!(warn.contains("SSD") && warn.contains("TRIM"));

    // 5. Symlinked target_dir is rejected.
    #[cfg(unix)]
    {
        let sym_dir = tmp.path().join("sym_wipe");
        std::os::unix::fs::symlink(&wipe_dir, &sym_dir).expect("symlink wipe dir");
        assert!(
            wipe_free_space(
                &WipeFreeSpaceOptions {
                    target_dir: sym_dir,
                    max_bytes: Some(1024),
                    reserve_free_bytes: 0,
                    zero_fill: true,
                    dry_run: true,
                },
                &CancellationToken::new(),
            )
            .is_err()
        );
    }
}
