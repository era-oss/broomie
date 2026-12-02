use std::fs;
use std::path::{Path, PathBuf};

use broomie_cleaners::dev::JvmMobileDevCleaner;
use broomie_cleaners::{
    CleanMethod, CleanerCategory, CleanerError, CleanerModule, CleanerRegistry,
    PROTECTED_SW_DOMAINS, RiskLevel, ScanContext, ScanFilter, ServiceWorkerCacheCleaner,
    SimulatorDeviceInfo, is_protected_sw_origin, load_rules, parse_simulator_device_plist,
    scan_external_volume,
};
use broomie_platform::{
    DevToolchain, ElevationTool, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel,
    ProcessInfo, ProcessStatus, StandardPaths,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn fake_profile(os: OsKind) -> PlatformProfile {
    let elevation_tools = match &os {
        OsKind::Linux(_) => vec![ElevationTool::Pkexec, ElevationTool::Sudo],
        OsKind::MacOs { .. } => vec![ElevationTool::Osascript, ElevationTool::Sudo],
        OsKind::Windows { .. } => vec![ElevationTool::WindowsUac],
    };
    PlatformProfile {
        os,
        arch: "x86_64".to_string(),
        hostname: "wave2-test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: vec![DevToolchain::XcodeBuild],
        elevation_tools,
    }
}

fn make_proc(pid: u32, name: &str, cmd: Vec<&str>) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: cmd.into_iter().map(str::to_string).collect(),
        exe: None,
        cwd: None,
        status: ProcessStatus::Running,
        cpu_percent: 0.2,
        memory_bytes: 1024 * 1024,
        written_bytes: 0,
        start_time_secs: 100,
        run_time_secs: 10,
        listening_ports: Vec::new(),
    }
}

#[allow(clippy::expect_used)]
fn write_bytes(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write test file");
}

#[test]
fn is_protected_sw_origin_protects_offline_apps_and_allows_ads() {
    for domain in PROTECTED_SW_DOMAINS {
        assert!(
            is_protected_sw_origin(domain),
            "expected domain {domain} to be protected"
        );
        assert!(
            is_protected_sw_origin(&format!("https://{domain}/workspace")),
            "expected URL for {domain} to be protected"
        );
        assert!(
            is_protected_sw_origin(&format!("https_sub.{domain}_0")),
            "expected Chromium folder for sub.{domain} to be protected"
        );
    }

    assert!(is_protected_sw_origin("https_docs.google.com_0"));
    assert!(is_protected_sw_origin("https_notion.so_0"));
    assert!(is_protected_sw_origin("https_app.figma.com_443"));
    assert!(is_protected_sw_origin("https___github.com_0"));
    assert!(is_protected_sw_origin("https://MAIL.GOOGLE.COM/mail/u/0"));

    // Non-protected and lookalike domains must NOT be protected
    for allowed in [
        "https_ads.example.com_0",
        "https_news.tracker.net_0",
        "https://evilgithub.com",
        "https://github.com.evil.com",
        "https://not-notion.so",
        "https://google.com",
        "https://ads.google.com",
        "chrome-extension_abcdefghijklmnop_0",
        "",
    ] {
        assert!(
            !is_protected_sw_origin(allowed),
            "origin '{allowed}' should NOT be protected"
        );
    }
}

#[tokio::test]
async fn browser_toml_rules_never_target_service_worker_or_mv3_and_cleaner_prunes_per_origin() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. Verify TOML rules no longer have wholesale Service Worker/CacheStorage targets
    //    and never target ScriptCache, Database, or Extension Settings.
    let rules = load_rules(&paths).expect("load_rules");
    for rule in &rules {
        for target in &rule.targets {
            for tmpl in &target.paths {
                assert!(
                    !tmpl.contains("Service Worker/CacheStorage")
                        && !tmpl.contains("ScriptCache")
                        && !tmpl.contains("Service Worker/Database")
                        && !tmpl.contains("Extension Settings"),
                    "TOML rule {} must not target '{tmpl}'",
                    rule.id
                );
            }
        }
    }

    // 2. Populate Chromium-family Service Worker CacheStorage + forbidden sibling dirs
    let chrome_cs = root.join(".config/google-chrome/Default/Service Worker/CacheStorage");
    write_bytes(
        &chrome_cs.join("https_docs.google.com_0/cache.bin"),
        b"docs",
    );
    write_bytes(&chrome_cs.join("https_notion.so_0/cache.bin"), b"notion");
    write_bytes(&chrome_cs.join("https_figma.com_0/cache.bin"), b"figma");
    write_bytes(&chrome_cs.join("https_github.com_0/cache.bin"), b"github");
    write_bytes(
        &chrome_cs.join("deadbeef0001/index.txt"),
        b"\x0a\x18https://docs.google.com/\x12\x04v1",
    );
    write_bytes(&chrome_cs.join("deadbeef0001/blob.bin"), b"hashed-docs");

    // User-excluded via whitelist_domains and excludes
    write_bytes(
        &chrome_cs.join("https_custom-pwa.dev_0/cache.bin"),
        b"whitelisted-pwa",
    );
    write_bytes(
        &chrome_cs.join("https_excluded-site.org_0/cache.bin"),
        b"excluded-site",
    );

    // Ad/news origins that SHOULD be emitted
    write_bytes(
        &chrome_cs.join("https_ads.news-portal.example_0/ad.bin"),
        b"ad-cache",
    );
    write_bytes(
        &chrome_cs.join("abcd1234/index.txt"),
        b"\x0a\x18https://tracker.news.example/\x12\x04ads",
    );
    write_bytes(&chrome_cs.join("abcd1234/ad_payload.bin"), b"tracker-cache");

    // Forbidden sibling dirs that must NEVER be emitted
    let chrome_sw = root.join(".config/google-chrome/Default/Service Worker");
    write_bytes(&chrome_sw.join("ScriptCache/script.js"), b"sw-script");
    write_bytes(&chrome_sw.join("Database/000003.log"), b"sw-db");
    write_bytes(
        &root.join(".config/google-chrome/Default/Extension Settings/ext1/000003.log"),
        b"mv3-ext",
    );

    // Edge profile on macOS-style or XDG path
    let edge_cs = root.join(".config/microsoft-edge/Profile 1/Service Worker/CacheStorage");
    write_bytes(
        &edge_cs.join("https_adnetwork.example_0/banner.bin"),
        b"edge-ad",
    );
    write_bytes(
        &edge_cs.join("https_outlook.office.com_0/mail.bin"),
        b"edge-outlook",
    );

    // Running `chrome` only guards Chrome, not Edge
    let profile = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    let inspector =
        MockProcessBackend::new(vec![make_proc(8080, "google-chrome", vec!["chrome"])], 1);
    let excludes = vec!["excluded-site.org".to_string()];
    let whitelist = vec!["custom-pwa.dev".to_string()];
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &excludes,
        whitelist_domains: &whitelist,
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };

    let registry = CleanerRegistry::with_builtins(&paths).expect("registry");
    let items = registry
        .scan_all(
            &ctx,
            &ScanFilter {
                categories: Some(vec![CleanerCategory::Browser]),
                only_ids: Some(vec!["browser.service_worker".to_string()]),
                include_elevation_locked: false,
            },
            &CancellationToken::new(),
        )
        .await
        .expect("service worker scan");

    let emitted_paths: Vec<&Path> = items.iter().map(|i| i.path.as_path()).collect();
    assert_eq!(
        emitted_paths.len(),
        3,
        "expected only 3 ad/news origins, got: {emitted_paths:?}"
    );
    assert!(emitted_paths.contains(&chrome_cs.join("https_ads.news-portal.example_0").as_path()));
    assert!(emitted_paths.contains(&chrome_cs.join("abcd1234").as_path()));
    assert!(emitted_paths.contains(&edge_cs.join("https_adnetwork.example_0").as_path()));

    // Protected & forbidden dirs must never be emitted
    for forbidden in [
        chrome_cs.join("https_docs.google.com_0"),
        chrome_cs.join("https_notion.so_0"),
        chrome_cs.join("https_figma.com_0"),
        chrome_cs.join("https_github.com_0"),
        chrome_cs.join("deadbeef0001"),
        chrome_cs.join("https_custom-pwa.dev_0"),
        chrome_cs.join("https_excluded-site.org_0"),
        edge_cs.join("https_outlook.office.com_0"),
        chrome_sw.join("ScriptCache"),
        chrome_sw.join("Database"),
        root.join(".config/google-chrome/Default/Extension Settings"),
    ] {
        assert!(
            !emitted_paths.iter().any(|p| p.starts_with(&forbidden)),
            "protected/forbidden path {} must never be emitted",
            forbidden.display()
        );
    }

    for item in &items {
        assert_eq!(item.cleaner_id, "browser.service_worker");
        assert_eq!(item.category, CleanerCategory::Browser);
        assert_eq!(item.risk, RiskLevel::Moderate);
        assert!(!item.selected_by_default);
        assert_eq!(item.method, CleanMethod::FileDelete);
        if item.path.starts_with(&chrome_cs) {
            assert_eq!(item.allowed_root.as_deref(), Some(chrome_cs.as_path()));
            assert_eq!(item.active_pids, vec![8080]);
        } else {
            assert_eq!(item.allowed_root.as_deref(), Some(edge_cs.as_path()));
            assert!(item.active_pids.is_empty());
        }
    }

    // Direct module metadata sanity check
    assert_eq!(
        ServiceWorkerCacheCleaner.meta().id,
        "browser.service_worker"
    );
}

#[test]
fn parse_simulator_device_plist_distinguishes_shutdown_booted_and_deleted() {
    let shutdown_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>UDID</key>
    <string>AAAA-1111</string>
    <key>isDeleted</key>
    <false/>
    <key>name</key>
    <string>iPhone 16 Pro</string>
    <key>nested</key>
    <dict>
        <key>state</key>
        <integer>3</integer>
    </dict>
    <key>state</key>
    <integer>1</integer>
</dict>
</plist>"#;

    assert_eq!(
        parse_simulator_device_plist(shutdown_xml),
        Some(SimulatorDeviceInfo {
            name: "iPhone 16 Pro".to_string(),
            udid: "AAAA-1111".to_string(),
            is_shutdown: true,
            is_deleted: false,
        })
    );

    let booted_xml = r#"<plist version="1.0"><dict>
        <key>UDID</key><string>BBBB-2222</string>
        <key>name</key><string>iPad Air</string>
        <key>isDeleted</key><false/>
        <key>state</key><integer>3</integer>
    </dict></plist>"#;
    assert_eq!(
        parse_simulator_device_plist(booted_xml),
        Some(SimulatorDeviceInfo {
            name: "iPad Air".to_string(),
            udid: "BBBB-2222".to_string(),
            is_shutdown: false,
            is_deleted: false,
        })
    );

    let deleted_xml = r#"<plist version="1.0"><dict>
        <key>UDID</key><string>CCCC-3333</string>
        <key>name</key><string>Old Sim</string>
        <key>isDeleted</key><true/>
        <key>state</key><integer>1</integer>
    </dict></plist>"#;
    assert_eq!(
        parse_simulator_device_plist(deleted_xml),
        Some(SimulatorDeviceInfo {
            name: "Old Sim".to_string(),
            udid: "CCCC-3333".to_string(),
            is_shutdown: true,
            is_deleted: true,
        })
    );

    assert_eq!(parse_simulator_device_plist("bplist00binary"), None);
    assert_eq!(
        parse_simulator_device_plist("<plist><dict></dict></plist>"),
        None
    );
}

#[tokio::test]
async fn coresimulator_shutdown_leaves_and_xcode_archives_ib_support_scan() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Shutdown simulator (state == 1, isDeleted == false)
    let shutdown_dir = root.join("Library/Developer/CoreSimulator/Devices/SIM-SHUTDOWN");
    write_bytes(
        &shutdown_dir.join("device.plist"),
        br#"<plist><dict>
            <key>UDID</key><string>SIM-SHUTDOWN</string>
            <key>name</key><string>iPhone 16</string>
            <key>isDeleted</key><false/>
            <key>state</key><integer>1</integer>
        </dict></plist>"#,
    );
    write_bytes(
        &shutdown_dir.join("data/Library/Caches/com.app/c.bin"),
        b"sim-cache",
    );
    write_bytes(&shutdown_dir.join("data/Library/Logs/app.log"), b"sim-log");
    write_bytes(&shutdown_dir.join("data/tmp/scratch.tmp"), b"sim-tmp");
    // Non-cache/log user simulator data must NEVER be targeted
    write_bytes(
        &shutdown_dir.join("data/Library/Preferences/com.app.plist"),
        b"keep-prefs",
    );
    write_bytes(
        &shutdown_dir.join("data/Containers/Data/Application/app.sqlite"),
        b"keep-app-data",
    );

    // Booted simulator (state == 3) must NEVER be touched
    let booted_dir = root.join("Library/Developer/CoreSimulator/Devices/SIM-BOOTED");
    write_bytes(
        &booted_dir.join("device.plist"),
        br#"<plist><dict>
            <key>UDID</key><string>SIM-BOOTED</string>
            <key>name</key><string>iPhone Booted</string>
            <key>isDeleted</key><false/>
            <key>state</key><integer>3</integer>
        </dict></plist>"#,
    );
    write_bytes(
        &booted_dir.join("data/Library/Caches/c.bin"),
        b"booted-cache",
    );
    write_bytes(&booted_dir.join("data/Library/Logs/l.log"), b"booted-log");
    write_bytes(&booted_dir.join("data/tmp/t.tmp"), b"booted-tmp");

    // Deleted simulator (isDeleted == true) must be skipped
    let deleted_dir = root.join("Library/Developer/CoreSimulator/Devices/SIM-DELETED");
    write_bytes(
        &deleted_dir.join("device.plist"),
        br#"<plist><dict>
            <key>UDID</key><string>SIM-DELETED</string>
            <key>name</key><string>Deleted Sim</string>
            <key>isDeleted</key><true/>
            <key>state</key><integer>1</integer>
        </dict></plist>"#,
    );
    write_bytes(&deleted_dir.join("data/Library/Caches/c.bin"), b"del-cache");

    // Xcode Archives & IB Support
    write_bytes(
        &root.join("Library/Developer/Xcode/Archives/2026-01-01/MyApp.xcarchive/dSYMs/MyApp.dSYM"),
        b"dsym",
    );
    write_bytes(
        &root.join("Library/Developer/Xcode/UserData/IB Support/Simulator/cache.bin"),
        b"ib",
    );

    let profile = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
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

    let items = JvmMobileDevCleaner
        .scan(&ctx, &CancellationToken::new())
        .await
        .expect("jvm_mobile scan");
    let found_paths: Vec<&Path> = items.iter().map(|i| i.path.as_path()).collect();

    assert!(found_paths.contains(&shutdown_dir.join("data/Library/Caches").as_path()));
    assert!(found_paths.contains(&shutdown_dir.join("data/Library/Logs").as_path()));
    assert!(found_paths.contains(&shutdown_dir.join("data/tmp").as_path()));

    assert!(!found_paths.contains(&shutdown_dir.join("data/Library/Preferences").as_path()));
    assert!(!found_paths.contains(&shutdown_dir.join("data/Containers").as_path()));
    assert!(!found_paths.iter().any(|p| p.starts_with(&booted_dir)));
    assert!(!found_paths.iter().any(|p| p.starts_with(&deleted_dir)));

    let archives = items
        .iter()
        .find(|i| i.path == root.join("Library/Developer/Xcode/Archives"))
        .expect("Xcode Archives");
    assert_eq!(archives.risk, RiskLevel::Caution);
    assert!(!archives.selected_by_default);
    assert!(
        archives
            .notes
            .as_deref()
            .is_some_and(|n| n.contains("dSYMs"))
    );

    let ib_support = items
        .iter()
        .find(|i| i.path == root.join("Library/Developer/Xcode/UserData/IB Support"))
        .expect("Xcode IB Support");
    assert_eq!(ib_support.risk, RiskLevel::Safe);
    assert!(ib_support.selected_by_default);
}

#[test]
fn scan_external_volume_guards_os_roots_and_finds_metadata_only() {
    let cancel = CancellationToken::new();

    // Refuse OS roots & $HOME
    let mut forbidden_roots: Vec<PathBuf> = vec![
        PathBuf::from("/"),
        PathBuf::from(r"C:\"),
        PathBuf::from("/usr"),
        PathBuf::from("/etc"),
        PathBuf::from("/var"),
        PathBuf::from("/System"),
        PathBuf::from("/Windows"),
        PathBuf::from(r"C:\Windows"),
    ];
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        forbidden_roots.push(PathBuf::from(home));
    }

    for forbidden in forbidden_roots {
        let res = scan_external_volume(&forbidden, &cancel);
        assert!(
            matches!(res, Err(CleanerError::InvalidTarget(_))),
            "expected InvalidTarget for '{}', got: {res:?}",
            forbidden.display()
        );
    }

    // Build synthetic mounted USB/external volume
    let tmp = TempDir::new().expect("tempdir");
    let vol = tmp.path();
    let canon_vol = fs::canonicalize(vol).expect("canonicalize tempdir");

    // OS metadata debris
    write_bytes(&vol.join(".DS_Store"), b"ds1");
    write_bytes(&vol.join("Photos/.DS_Store"), b"ds2");
    write_bytes(&vol.join("Photos/._vacation.jpg"), b"appledouble");
    write_bytes(&vol.join("Docs/Thumbs.db"), b"thumbs");
    write_bytes(&vol.join("Docs/desktop.ini"), b"desktopini");
    write_bytes(&vol.join(".Spotlight-V100/Store-V2/index"), b"spotlight");
    write_bytes(&vol.join(".Trashes/501/old.txt"), b"trashed");
    write_bytes(&vol.join(".fseventsd/00000001"), b"fsevents");

    // Nested .DS_Store inside .Trashes must NOT be emitted separately (parent .Trashes is emitted)
    write_bytes(&vol.join(".Trashes/.DS_Store"), b"nested-in-trashes");

    // Real user files must NEVER be emitted
    write_bytes(&vol.join("Photos/vacation.jpg"), b"real-jpeg");
    write_bytes(&vol.join("Docs/notes.txt"), b"real-notes");
    write_bytes(&vol.join("._"), b"too-short-not-appledouble");

    // Depth > 12 must not be traversed
    let mut deep = vol.to_path_buf();
    for i in 0..13 {
        deep.push(format!("d{i}"));
    }
    write_bytes(&deep.join(".DS_Store"), b"too-deep");

    // Symlink inside volume must be skipped
    #[cfg(unix)]
    {
        let outside = TempDir::new().expect("outside tempdir");
        write_bytes(&outside.path().join(".DS_Store"), b"outside-ds");
        std::os::unix::fs::symlink(outside.path(), vol.join("linked_dir")).expect("symlink dir");
    }

    let items = scan_external_volume(vol, &cancel).expect("external volume scan");
    let paths: Vec<&Path> = items.iter().map(|i| i.path.as_path()).collect();

    assert!(paths.contains(&canon_vol.join(".DS_Store").as_path()));
    assert!(paths.contains(&canon_vol.join("Photos/.DS_Store").as_path()));
    assert!(paths.contains(&canon_vol.join("Photos/._vacation.jpg").as_path()));
    assert!(paths.contains(&canon_vol.join("Docs/Thumbs.db").as_path()));
    assert!(paths.contains(&canon_vol.join("Docs/desktop.ini").as_path()));
    assert!(paths.contains(&canon_vol.join(".Spotlight-V100").as_path()));
    assert!(paths.contains(&canon_vol.join(".Trashes").as_path()));
    assert!(paths.contains(&canon_vol.join(".fseventsd").as_path()));

    assert!(!paths.contains(&canon_vol.join(".Trashes/.DS_Store").as_path()));
    assert!(!paths.contains(&canon_vol.join("Photos/vacation.jpg").as_path()));
    assert!(!paths.contains(&canon_vol.join("Docs/notes.txt").as_path()));
    assert!(!paths.contains(&canon_vol.join("._").as_path()));
    assert!(!paths.iter().any(|p| p.ends_with("d12/.DS_Store")));
    assert!(
        !paths
            .iter()
            .any(|p| p.to_string_lossy().contains("linked_dir"))
    );

    for item in &items {
        assert_eq!(item.cleaner_id, "system.external");
        assert_eq!(item.method, CleanMethod::FileDelete);
        assert_eq!(item.allowed_root.as_deref(), Some(canon_vol.as_path()));
        let fname = item
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if matches!(fname, ".Spotlight-V100" | ".Trashes" | ".fseventsd") {
            assert_eq!(item.risk, RiskLevel::Moderate);
            assert!(!item.selected_by_default);
        } else {
            assert_eq!(item.risk, RiskLevel::Safe);
            assert!(item.selected_by_default);
        }
    }

    // Cancellation
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        scan_external_volume(vol, &cancelled),
        Err(CleanerError::Cancelled)
    ));
}
