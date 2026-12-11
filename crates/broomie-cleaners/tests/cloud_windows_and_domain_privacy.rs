use std::fs::{self, OpenOptions};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use broomie_cleaners::system::windows::{
    WinSxSComponentStoreInfo, collect_windows_candidates_with_roots,
    parse_dism_component_store_output, probe_winsxs_component_store,
};
use broomie_cleaners::{
    BrowserPrivacyCleaner, CleanMethod, CleanerCategory, CleanerModule, CleanerRegistry,
    CloudDehydrationCleaner, DEFAULT_CLOUD_DEHYDRATE_MIN_AGE_DAYS,
    DEFAULT_CLOUD_DEHYDRATE_MIN_BYTES, RiskLevel, ScanContext, ScanFilter,
    execute_sqlite_domain_prune, inspect_browser_domain_storage, load_rules,
    scan_cloud_storage_summary,
};
use broomie_platform::{
    CloudProvider, ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile,
    PrivilegeLevel, StandardPaths, SupportStatus,
};
use rusqlite::Connection;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn fake_profile(os: OsKind, privilege: PrivilegeLevel) -> PlatformProfile {
    let elevation_tools = match &os {
        OsKind::Linux(_) => vec![ElevationTool::Pkexec, ElevationTool::Sudo],
        OsKind::MacOs { .. } => vec![ElevationTool::Osascript, ElevationTool::Sudo],
        OsKind::Windows { .. } => vec![ElevationTool::WindowsUac],
    };
    PlatformProfile {
        os,
        arch: "x86_64".to_string(),
        hostname: "test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools,
    }
}

#[allow(clippy::expect_used)]
fn write_bytes(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write test file");
}

#[allow(clippy::expect_used)]
fn write_sized_file(path: &Path, size: usize) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    // Write real non-zero bytes rather than `File::set_len` so APFS allocates
    // physical blocks (`st_blocks() > 0`) instead of classifying sparse files
    // as dataless iCloud placeholders.
    fs::write(path, vec![0x42u8; size]).expect("write sized file");
}

#[allow(clippy::expect_used)]
fn set_age_days(path: &Path, days: u64) {
    let target = SystemTime::now() - Duration::from_secs(days * 86_400);
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open file for mtime");
    file.set_modified(target).expect("set modified time");
}

#[allow(clippy::expect_used)]
fn set_dir_and_children_age_days(dir: &Path, days: u64) {
    let mut stack = vec![dir.to_path_buf()];
    let mut all = Vec::new();
    while let Some(d) = stack.pop() {
        all.push(d.clone());
        if let Ok(entries) = fs::read_dir(&d) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    all.push(p);
                }
            }
        }
    }
    // Set children before parent directories so dir mtime isn't overwritten.
    all.reverse();
    let target = SystemTime::now() - Duration::from_secs(days * 86_400);

    #[cfg(unix)]
    {
        let stamp = chrono::DateTime::<chrono::Utc>::from(target)
            .format("%Y%m%d%H%M.%S")
            .to_string();
        for p in all {
            let status = std::process::Command::new("touch")
                .env("TZ", "UTC")
                .args(["-t", &stamp])
                .arg(&p)
                .status()
                .expect("run touch");
            assert!(status.success(), "touch -t failed on {}", p.display());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        for p in all {
            let file = OpenOptions::new()
                .access_mode(FILE_WRITE_ATTRIBUTES)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&p)
                .expect("open path for mtime");
            file.set_modified(target).expect("set modified time");
        }
    }
}

#[tokio::test]
async fn f02_cloud_dehydrator_and_summary_scan_synthetic_roots() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let cancel = CancellationToken::new();

    // iCloud Drive: one large old file (eligible), one small old file, one large fresh file
    let icloud_root = home.join("Library/Mobile Documents/com~apple~CloudDocs");
    let icloud_old_big = icloud_root.join("Videos/archive.mov");
    let icloud_old_small = icloud_root.join("Notes/small.txt");
    let icloud_fresh_big = icloud_root.join("Recent/fresh.bin");
    write_sized_file(
        &icloud_old_big,
        (DEFAULT_CLOUD_DEHYDRATE_MIN_BYTES + 4096) as usize,
    );
    set_age_days(&icloud_old_big, DEFAULT_CLOUD_DEHYDRATE_MIN_AGE_DAYS + 5);
    write_sized_file(&icloud_old_small, 1024);
    set_age_days(&icloud_old_small, 30);
    write_sized_file(
        &icloud_fresh_big,
        (DEFAULT_CLOUD_DEHYDRATE_MIN_BYTES + 4096) as usize,
    );

    // OneDrive via CloudStorage and ~/OneDrive
    let onedrive_mac = home.join("Library/CloudStorage/OneDrive-Work/deck.pptx");
    write_sized_file(
        &onedrive_mac,
        (DEFAULT_CLOUD_DEHYDRATE_MIN_BYTES + 2048) as usize,
    );
    set_age_days(&onedrive_mac, 21);

    let onedrive_win = home.join("OneDrive/backup.iso");
    write_sized_file(
        &onedrive_win,
        (DEFAULT_CLOUD_DEHYDRATE_MIN_BYTES + 8192) as usize,
    );
    set_age_days(&onedrive_win, 20);

    // Non-placeholder internal caches: Dropbox .dropbox.cache & Google DriveFS content_cache
    let dropbox_user = home.join("Dropbox/project.zip");
    let dropbox_cache = home.join("Dropbox/.dropbox.cache/temp_chunk.bin");
    let gdrive_cache = home.join("AppData/Local/Google/DriveFS/12345/content_cache/blob0");
    write_bytes(&dropbox_user, b"user-synced-file");
    write_bytes(&dropbox_cache, b"dropbox-internal-cache-data");
    write_bytes(&gdrive_cache, b"gdrive-content-cache-data");

    // 1. Read-only summary across all providers
    let summary = scan_cloud_storage_summary(&paths, &cancel);
    assert!(summary.total_hydrated_files >= 5);
    assert!(summary.total_cache_bytes > 0);
    let icloud_sum = summary
        .providers
        .iter()
        .find(|p| p.provider == CloudProvider::ICloud)
        .expect("iCloud summary");
    assert_eq!(icloud_sum.hydrated_files, 3);
    let dropbox_sum = summary
        .providers
        .iter()
        .find(|p| p.provider == CloudProvider::Dropbox)
        .expect("Dropbox summary");
    // .dropbox.cache must NOT be double-counted as a hydrated user file
    assert_eq!(dropbox_sum.hydrated_files, 1);
    #[cfg(unix)]
    let alloc_len = |p: &std::path::Path| -> u64 {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(p)
            .expect("meta")
            .blocks()
            .saturating_mul(512)
    };
    #[cfg(not(unix))]
    let alloc_len =
        |p: &std::path::Path| -> u64 { std::fs::symlink_metadata(p).expect("meta").len() };
    assert_eq!(dropbox_sum.hydrated_bytes, b"user-synced-file".len() as u64);
    assert_eq!(dropbox_sum.cache_bytes, alloc_len(&dropbox_cache));

    // 2. macOS scan emits CloudDehydrate for aged >=10 MiB files + FileDelete for internal caches
    let mac_profile = fake_profile(
        OsKind::MacOs {
            version: "15.2".to_string(),
        },
        PrivilegeLevel::User,
    );
    let inspector = MockProcessBackend::default();
    let mac_ctx = ScanContext {
        profile: &mac_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let cleaner = CloudDehydrationCleaner::new();
    assert_eq!(cleaner.meta().category, CleanerCategory::System);
    assert_eq!(
        cleaner.support_status(&mac_profile),
        SupportStatus::Supported
    );

    let mac_items = cleaner.scan(&mac_ctx, &cancel).await.expect("mac scan");
    assert!(mac_items.iter().all(|i| !i.selected_by_default));

    let dehydrate_paths: Vec<&Path> = mac_items
        .iter()
        .filter(|i| i.method == CleanMethod::CloudDehydrate)
        .map(|i| i.path.as_path())
        .collect();
    assert!(dehydrate_paths.contains(&icloud_old_big.as_path()));
    assert!(dehydrate_paths.contains(&onedrive_mac.as_path()));
    assert!(!dehydrate_paths.contains(&icloud_old_small.as_path()));
    assert!(!dehydrate_paths.contains(&icloud_fresh_big.as_path()));

    let cache_paths: Vec<&Path> = mac_items
        .iter()
        .filter(|i| i.method == CleanMethod::FileDelete)
        .map(|i| i.path.as_path())
        .collect();
    assert!(cache_paths.contains(&home.join("Dropbox/.dropbox.cache").as_path()));
    assert!(
        cache_paths.contains(
            &home
                .join("AppData/Local/Google/DriveFS/12345/content_cache")
                .as_path()
        )
    );

    // 3. Windows scan emits OneDrive backup.iso as CloudDehydrate
    let win_profile = fake_profile(
        OsKind::Windows {
            build: "26100".to_string(),
        },
        PrivilegeLevel::User,
    );
    let win_ctx = ScanContext {
        profile: &win_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let win_items = cleaner.scan(&win_ctx, &cancel).await.expect("win scan");
    assert!(win_items.iter().any(|i| {
        i.path == onedrive_win
            && i.method == CleanMethod::CloudDehydrate
            && i.risk == RiskLevel::Moderate
            && !i.selected_by_default
    }));

    // 4. Registered in CleanerRegistry::with_builtins
    let registry = CleanerRegistry::with_builtins(&paths).expect("registry");
    assert!(
        registry
            .modules()
            .iter()
            .any(|m| m.meta().id == "system.cloud_dehydrate")
    );
}

#[test]
fn f10_windows_deep_storage_rules_and_dism_parser() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let home = root.join("Users/Alice");
    fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());

    let windir = root.join("Windows");
    let system_drive = root.join("CDrive");

    // GPU Shader caches
    let nvidia_dx = home.join("AppData/Local/NVIDIA/DXCache");
    let nvidia_gl = home.join("AppData/Local/NVIDIA/GLCache");
    let nvidia_optix = home.join("AppData/Local/NVIDIA/OptixCache");
    let amd_dx = home.join("AppData/Local/AMD/DxCache");
    let amd_gl = home.join("AppData/Local/AMD/GLCache");
    let intel_sc = home.join("AppData/Local/Intel/ShaderCache");
    let d3d_sc = home.join("AppData/Local/D3DSCache");

    for dir in [
        &nvidia_dx,
        &nvidia_gl,
        &nvidia_optix,
        &amd_dx,
        &amd_gl,
        &intel_sc,
        &d3d_sc,
    ] {
        write_bytes(&dir.join("shader.bin"), b"compiled-shader");
    }
    // Age only NVIDIA DXCache >= 14 days to verify stale default-selection behavior
    set_dir_and_children_age_days(&nvidia_dx, 20);

    // Modern NetworkService Delivery Optimization Cache
    let do_service = windir.join(
        "ServiceProfiles/NetworkService/AppData/Local/Microsoft/Windows/DeliveryOptimization/Cache",
    );
    write_bytes(&do_service.join("pkg.bin"), b"do-payload");

    // Windows.old
    let windows_old = system_drive.join("Windows.old");
    write_bytes(
        &windows_old.join("Windows/System32/ntoskrnl.exe"),
        b"old-os",
    );

    let user_win = fake_profile(
        OsKind::Windows {
            build: "26100".to_string(),
        },
        PrivilegeLevel::User,
    );
    let user_cands =
        collect_windows_candidates_with_roots(&user_win, &paths, &windir, &system_drive);

    for expected_suffix in [
        "gpu_shader:nvidia_dxcache",
        "gpu_shader:nvidia_glcache",
        "gpu_shader:nvidia_optixcache",
        "gpu_shader:amd_dxcache",
        "gpu_shader:amd_glcache",
        "gpu_shader:intel_shadercache",
        "gpu_shader:directx_d3dscache",
        "delivery_optimization_service",
        "windows_old",
    ] {
        assert!(
            user_cands.iter().any(|c| c.id_suffix == expected_suffix),
            "missing Windows candidate {expected_suffix}"
        );
    }

    let dx_cand = user_cands
        .iter()
        .find(|c| c.id_suffix == "gpu_shader:nvidia_dxcache")
        .expect("nvidia dxcache");
    assert_eq!(dx_cand.risk, RiskLevel::Safe);
    assert_eq!(dx_cand.method, CleanMethod::FileDelete);
    #[cfg(unix)]
    assert!(
        dx_cand.selected_by_default,
        "stale shader cache defaults true"
    );

    let gl_cand = user_cands
        .iter()
        .find(|c| c.id_suffix == "gpu_shader:nvidia_glcache")
        .expect("nvidia glcache");
    assert!(
        !gl_cand.selected_by_default,
        "fresh shader cache defaults false"
    );

    let do_cand = user_cands
        .iter()
        .find(|c| c.id_suffix == "delivery_optimization_service")
        .expect("do service");
    assert_eq!(do_cand.risk, RiskLevel::Safe);
    assert!(do_cand.requires_elevation.is_some());
    assert!(matches!(do_cand.method, CleanMethod::CliCommand { .. }));

    let old_cand = user_cands
        .iter()
        .find(|c| c.id_suffix == "windows_old")
        .expect("windows.old");
    assert_eq!(old_cand.risk, RiskLevel::Caution);
    assert!(!old_cand.selected_by_default);
    assert!(old_cand.requires_elevation.is_some());
    assert!(
        old_cand
            .notes
            .as_deref()
            .is_some_and(|n| n.to_ascii_lowercase().contains("rolling back"))
    );

    // Admin profile drops elevation gate on Delivery Optimization & Windows.old, keeps Windows.old unselected
    let admin_win = fake_profile(
        OsKind::Windows {
            build: "26100".to_string(),
        },
        PrivilegeLevel::Administrator,
    );
    let admin_cands =
        collect_windows_candidates_with_roots(&admin_win, &paths, &windir, &system_drive);
    let admin_old = admin_cands
        .iter()
        .find(|c| c.id_suffix == "windows_old")
        .expect("admin windows.old");
    assert!(admin_old.requires_elevation.is_none());
    assert!(!admin_old.selected_by_default);

    // DISM /AnalyzeComponentStore parser
    let dism_sample = "\
Deployment Image Servicing and Management tool
Version: 10.0.22621.1

Component Store (WinSxS) information:

Windows Explorer Reported Size of Component Store : 12.50 GB

Actual Size of Component Store : 11.75 GB

    Shared with Windows : 6.25 GB
    Backups and Disabled Features : 3.50 GB
    Cache and Temporary Data : 2.00 GB

Date of Last Cleanup : 2025-11-10 08:15:00

Number of Reclaimable Packages : 4
Component Store Cleanup Recommended : Yes
";
    let parsed: WinSxSComponentStoreInfo =
        parse_dism_component_store_output(dism_sample).expect("parse dism");
    assert_eq!(parsed.reclaimable_packages, Some(4));
    assert!(parsed.cleanup_recommended);
    assert_eq!(parsed.last_cleanup.as_deref(), Some("2025-11-10 08:15:00"));
    let expected_reclaimable = (5.5 * 1024.0 * 1024.0 * 1024.0_f64).round() as u64;
    assert_eq!(parsed.reclaimable_bytes, expected_reclaimable);

    assert!(parse_dism_component_store_output("unrelated output").is_none());

    // Probe returns None on non-Windows profiles
    let linux = fake_profile(OsKind::Linux(LinuxDistro::Arch), PrivilegeLevel::User);
    assert!(probe_winsxs_component_store(&linux).is_none());
}

#[tokio::test]
async fn f14_modern_browser_rules_cookies_and_domain_storage_inspector() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let cancel = CancellationToken::new();

    // 1. Verify Edge, Vivaldi, Opera, Arc, Zen, Safari TOML rules load and scan caches safely
    let rules = load_rules(&paths).expect("load rules");
    for expected in [
        "browser.edge",
        "browser.vivaldi",
        "browser.opera",
        "browser.arc",
        "browser.zen",
        "browser.safari",
    ] {
        assert!(
            rules.iter().any(|r| r.id == expected),
            "missing browser rule {expected}"
        );
    }

    // Create synthetic browser caches & protected paths
    write_bytes(
        &home.join(".cache/microsoft-edge/Default/Cache/data_0"),
        b"edge-cache",
    );
    write_bytes(
        &home.join(".cache/vivaldi/Default/Cache/data_0"),
        b"vivaldi-cache",
    );
    write_bytes(&home.join(".cache/opera/Cache/data_0"), b"opera-cache");
    write_bytes(
        &home.join(".cache/zen/prof1.default/cache2/entry"),
        b"zen-cache",
    );
    write_bytes(
        &home.join("Library/Caches/Arc/Default/Cache/data_0"),
        b"arc-cache",
    );
    write_bytes(
        &home.join("Library/Caches/com.apple.WebKit.Networking/cache.db"),
        b"safari-webkit",
    );
    // Protected MV3 / Service Worker ScriptCache & Extension Settings must never be emitted by rules
    write_bytes(
        &home.join(".config/microsoft-edge/Default/Service Worker/ScriptCache/s.js"),
        b"sw-script",
    );
    write_bytes(
        &home.join(".config/microsoft-edge/Default/Extension Settings/ext/0001.ldb"),
        b"ext-settings",
    );

    let linux_profile = fake_profile(OsKind::Linux(LinuxDistro::Arch), PrivilegeLevel::User);
    let mac_profile = fake_profile(
        OsKind::MacOs {
            version: "15.2".to_string(),
        },
        PrivilegeLevel::User,
    );
    let inspector = MockProcessBackend::default();
    let linux_ctx = ScanContext {
        profile: &linux_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &["github.com".to_string()],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };

    let registry = CleanerRegistry::with_builtins(&paths).expect("registry");
    let browser_items = registry
        .scan_all(
            &linux_ctx,
            &ScanFilter {
                categories: Some(vec![CleanerCategory::Browser]),
                only_ids: None,
                include_elevation_locked: false,
            },
            &cancel,
        )
        .await
        .expect("scan browsers");

    assert!(browser_items.iter().any(|i| i.cleaner_id == "browser.edge"));
    assert!(
        browser_items
            .iter()
            .any(|i| i.cleaner_id == "browser.vivaldi")
    );
    assert!(
        browser_items
            .iter()
            .any(|i| i.cleaner_id == "browser.opera")
    );
    assert!(browser_items.iter().any(|i| i.cleaner_id == "browser.zen"));
    assert!(!browser_items.iter().any(|i| {
        i.path.to_string_lossy().contains("ScriptCache")
            || i.path.to_string_lossy().contains("Extension Settings")
    }));

    // Verify Safari & Arc on macOS
    let mac_ctx = ScanContext {
        profile: &mac_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let mac_browser_items = registry
        .scan_all(
            &mac_ctx,
            &ScanFilter {
                categories: Some(vec![CleanerCategory::Browser]),
                only_ids: None,
                include_elevation_locked: false,
            },
            &cancel,
        )
        .await
        .expect("scan mac browsers");
    assert!(
        mac_browser_items
            .iter()
            .any(|i| i.cleaner_id == "browser.arc")
    );
    assert!(
        mac_browser_items
            .iter()
            .any(|i| i.cleaner_id == "browser.safari")
    );

    // 2. Modern Chromium Network/Cookies + Legacy Cookies + Zen SQLite discovery in BrowserPrivacyCleaner
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("unix epoch")
        .as_secs() as i64;
    let long_lived_unix = now_unix + 60 * 86_400;
    let long_lived_webkit = (long_lived_unix + 11_644_473_600) * 1_000_000;

    // Edge modern Network/Cookies on Windows-style path
    let edge_cookies = home.join("AppData/Local/Microsoft/Edge/User Data/Default/Network/Cookies");
    fs::create_dir_all(edge_cookies.parent().expect("parent")).expect("mkdir");
    {
        let conn = Connection::open(&edge_cookies).expect("open edge cookies");
        conn.execute_batch(
            "CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, expires_utc INTEGER);",
        )
        .expect("schema");
        conn.execute(
            "INSERT INTO cookies VALUES (?1, ?2, 'v1', ?3), (?4, ?5, 'v2', ?6), (?7, ?8, 'v3', ?9)",
            rusqlite::params![
                ".github.com",
                "user_session",
                long_lived_webkit,
                ".custom-auth.example",
                "app_session",
                long_lived_webkit,
                ".tracker.adnet.test",
                "_ga",
                long_lived_webkit,
            ],
        )
        .expect("insert edge cookies");
    }

    // Chrome History + IndexedDB + Service Worker CacheStorage + LocalStorage on Linux XDG
    let chrome_profile = home.join(".config/google-chrome/Default");
    let chrome_history = chrome_profile.join("History");
    fs::create_dir_all(&chrome_profile).expect("mkdir chrome");
    {
        let conn = Connection::open(&chrome_history).expect("open chrome history");
        conn.execute_batch("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT);")
            .expect("schema");
        conn.execute(
            "INSERT INTO urls (url, title) VALUES ('https://github.com/settings', 'GH'), ('https://tracker.adnet.test/px', 'PX')",
            [],
        )
        .expect("insert history");
    }
    write_bytes(
        &chrome_profile.join("IndexedDB/https_github.com_0.indexeddb.leveldb/000001.ldb"),
        b"github-idb-bytes",
    );
    write_bytes(
        &chrome_profile.join("Local Storage/https_slack.com_0.localstorage"),
        b"slack-localstorage",
    );
    write_bytes(
        &chrome_profile.join("Service Worker/CacheStorage/abcd1234/index.txt"),
        b"https://linear.app/\n",
    );
    write_bytes(
        &chrome_profile.join("Service Worker/CacheStorage/abcd1234/payload.bin"),
        b"linear-sw-cache",
    );

    // Zen Browser (Gecko) cookies.sqlite + places.sqlite + storage/default
    let zen_profile = home.join(".zen/default-release");
    fs::create_dir_all(&zen_profile).expect("mkdir zen");
    {
        let conn = Connection::open(zen_profile.join("cookies.sqlite")).expect("open zen cookies");
        conn.execute_batch("CREATE TABLE moz_cookies (host TEXT, name TEXT, expiry INTEGER);")
            .expect("schema");
        conn.execute(
            "INSERT INTO moz_cookies VALUES ('.github.com', 'logged_in', ?1), ('.notion.so', 'token_v2', ?2)",
            rusqlite::params![long_lived_unix, long_lived_unix],
        )
        .expect("insert zen cookies");
    }
    {
        let conn = Connection::open(zen_profile.join("places.sqlite")).expect("open zen places");
        conn.execute_batch(
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT);",
        )
        .expect("schema");
        conn.execute(
            "INSERT INTO moz_places (url, title) VALUES ('https://notion.so/workspace', 'Notion'), ('about:config', 'Internal')",
            [],
        )
        .expect("insert zen places");
    }
    write_bytes(
        &zen_profile.join("storage/default/https+++notion.so/ls/data.sqlite"),
        b"notion-ls",
    );
    write_bytes(
        &zen_profile.join("storage/default/https+++notion.so/idb/data.sqlite"),
        b"notion-idb",
    );

    // BrowserPrivacyCleaner discovers Network/Cookies and Zen SQLite DBs
    let priv_items = BrowserPrivacyCleaner
        .scan(&linux_ctx, &cancel)
        .await
        .expect("privacy scan");
    assert!(priv_items.iter().any(|i| i.path == edge_cookies));
    assert!(
        priv_items
            .iter()
            .any(|i| i.path == zen_profile.join("cookies.sqlite"))
    );
    assert!(
        priv_items
            .iter()
            .any(|i| i.path == zen_profile.join("places.sqlite"))
    );

    // 3. Domain Storage Inspector aggregation & suggested login detection
    let allowlist = vec!["github.com".to_string()];
    let entries = inspect_browser_domain_storage(&paths, &allowlist);

    let gh = entries
        .iter()
        .find(|e| e.domain == "github.com")
        .expect("github.com entry");
    assert!(gh.is_allowlisted);
    assert!(gh.is_suggested_login);
    assert_eq!(gh.cookie_count, 2); // Edge + Zen
    assert_eq!(gh.history_count, 1);
    #[cfg(unix)]
    let expected_gh_idb = {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(
            chrome_profile.join("IndexedDB/https_github.com_0.indexeddb.leveldb/000001.ldb"),
        )
        .expect("meta")
        .blocks()
        .saturating_mul(512)
    };
    #[cfg(not(unix))]
    let expected_gh_idb = b"github-idb-bytes".len() as u64;
    assert_eq!(gh.indexed_db_bytes, expected_gh_idb);
    assert_eq!(gh.total_bytes, gh.indexed_db_bytes);
    assert_eq!(gh.browsers, vec!["Chrome", "Edge", "Zen"]);

    let custom_auth = entries
        .iter()
        .find(|e| e.domain == "custom-auth.example")
        .expect("custom-auth.example entry");
    assert!(!custom_auth.is_allowlisted);
    assert!(
        custom_auth.is_suggested_login,
        "long-lived auth/session cookie should flag is_suggested_login"
    );

    let tracker = entries
        .iter()
        .find(|e| e.domain == "tracker.adnet.test")
        .expect("tracker entry");
    assert!(!tracker.is_allowlisted);
    assert!(
        !tracker.is_suggested_login,
        "non-auth _ga cookie must not flag is_suggested_login"
    );
    assert_eq!(tracker.cookie_count, 1);
    assert_eq!(tracker.history_count, 1);

    let linear = entries
        .iter()
        .find(|e| e.domain == "linear.app")
        .expect("linear.app entry");
    assert!(linear.is_suggested_login);
    assert!(linear.service_worker_bytes > 0);

    let slack = entries
        .iter()
        .find(|e| e.domain == "slack.com")
        .expect("slack.com entry");
    assert!(slack.is_suggested_login);
    assert_eq!(
        slack.local_storage_bytes,
        b"slack-localstorage".len() as u64
    );

    let notion = entries
        .iter()
        .find(|e| e.domain == "notion.so")
        .expect("notion.so entry");
    assert!(notion.is_suggested_login);
    #[cfg(unix)]
    let alloc_len = |p: &std::path::Path| -> u64 {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(p)
            .expect("meta")
            .blocks()
            .saturating_mul(512)
    };
    #[cfg(not(unix))]
    let alloc_len =
        |p: &std::path::Path| -> u64 { std::fs::symlink_metadata(p).expect("meta").len() };
    let expected_notion_ls =
        alloc_len(&zen_profile.join("storage/default/https+++notion.so/ls/data.sqlite"));
    let expected_notion_idb =
        alloc_len(&zen_profile.join("storage/default/https+++notion.so/idb/data.sqlite"));
    assert_eq!(notion.local_storage_bytes, expected_notion_ls);
    assert_eq!(notion.indexed_db_bytes, expected_notion_idb);
    assert_eq!(
        notion.total_bytes,
        expected_notion_ls.saturating_add(expected_notion_idb)
    );

    // Verify DomainPrune on Network/Cookies preserves allowlisted github.com and removes tracker
    execute_sqlite_domain_prune(&edge_cookies, &["cookies".to_string()], &allowlist)
        .expect("prune edge cookies");
    let check_conn = Connection::open(&edge_cookies).expect("reopen edge cookies");
    let remaining_hosts: Vec<String> = check_conn
        .prepare("SELECT host_key FROM cookies")
        .expect("prep")
        .query_map([], |r| r.get(0))
        .expect("query")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(remaining_hosts, vec![".github.com"]);
}
