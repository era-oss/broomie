use std::fs;
use std::path::{Path, PathBuf};

use broomie_cleaners::dev::{
    AiDevCleaner, GoDevCleaner, JvmMobileDevCleaner, NodeDevCleaner, OtherLangsDevCleaner,
    PythonDevCleaner, RustDevCleaner, docker::parse_docker_system_df,
};
use broomie_cleaners::privacy::{BrowserPrivacyCleaner, SqliteVacuumCleaner};
use broomie_cleaners::rule_engine::RuleCleaner;
use broomie_cleaners::system::CommonSystemCleaner;
use broomie_cleaners::system::linux::collect_linux_candidates;
use broomie_cleaners::system::macos::collect_macos_candidates;
use broomie_cleaners::system::windows::collect_windows_candidates;
use broomie_cleaners::{
    CleanMethod, CleanerCategory, CleanerModule, CleanerRegistry, HomeProjectScanner,
    ProjectActivityStatus, RiskLevel, ScanContext, ScanFilter, execute_sqlite_domain_prune,
    execute_sqlite_vacuum, load_rules,
};
use broomie_platform::{
    DevToolchain, ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PackageManager,
    PlatformProfile, PrivilegeLevel, ProcessInfo, ProcessStatus, StandardPaths, SupportStatus,
};
use rusqlite::Connection;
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
        hostname: "test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: vec![
            PackageManager::Pacman,
            PackageManager::Yay,
            PackageManager::Apt,
            PackageManager::Dnf,
            PackageManager::Brew,
            PackageManager::Winget,
            PackageManager::Scoop,
            PackageManager::Choco,
        ],
        toolchains: vec![
            DevToolchain::Rust,
            DevToolchain::Go,
            DevToolchain::Node,
            DevToolchain::Npm,
            DevToolchain::Pnpm,
            DevToolchain::Yarn,
            DevToolchain::Bun,
            DevToolchain::Python,
            DevToolchain::Pip,
            DevToolchain::Uv,
            DevToolchain::Poetry,
            DevToolchain::Docker,
            DevToolchain::Gradle,
            DevToolchain::Maven,
        ],
        elevation_tools,
    }
}

fn make_proc(
    pid: u32,
    name: &str,
    cmd: Vec<&str>,
    exe: Option<&str>,
    cwd: Option<&Path>,
) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: cmd.into_iter().map(str::to_string).collect(),
        exe: exe.map(PathBuf::from),
        cwd: cwd.map(Path::to_path_buf),
        status: ProcessStatus::Running,
        cpu_percent: 1.0,
        memory_bytes: 1024 * 1024,
        written_bytes: 0,
        start_time_secs: 100,
        run_time_secs: 10,
        listening_ports: Vec::new(),
    }
}

fn write_bytes(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent()
        && let Err(err) = fs::create_dir_all(parent)
    {
        panic!("create parent dirs {}: {err}", parent.display());
    }
    if let Err(err) = fs::write(path, content) {
        panic!("write test file {}: {err}", path.display());
    }
}

fn set_old_mtime(path: &Path) {
    #[cfg(unix)]
    {
        match std::process::Command::new("touch")
            .args(["-t", "202001010000"])
            .arg(path)
            .status()
        {
            Ok(status) => assert!(status.success(), "touch -t failed for {}", path.display()),
            Err(err) => panic!("invoke touch: {err}"),
        }
    }
    #[cfg(windows)]
    {
        let escaped = path.to_string_lossy().replace('\'', "''");
        let cmd = format!("(Get-Item -LiteralPath '{escaped}').LastWriteTime = '2020-01-01'");
        match std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &cmd])
            .status()
        {
            Ok(status) => assert!(status.success(), "powershell set LastWriteTime failed"),
            Err(err) => panic!("invoke powershell: {err}"),
        }
    }
}

#[tokio::test]
async fn embedded_rules_load_and_user_overrides_work() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());

    let builtin_rules = load_rules(&paths).expect("load builtin rules");
    assert_eq!(
        builtin_rules.len(),
        43,
        "expected 10 browsers + 10 apps + 23 agent rules"
    );

    let ids: Vec<&str> = builtin_rules.iter().map(|r| r.id.as_str()).collect();
    for expected in [
        "browser.chrome",
        "browser.chromium",
        "browser.brave",
        "browser.edge",
        "browser.vivaldi",
        "browser.opera",
        "browser.arc",
        "browser.firefox",
        "browser.zen",
        "browser.safari",
        "app.vscode",
        "app.cursor",
        "app.jetbrains",
        "app.slack",
        "app.discord",
        "app.spotify",
        "app.cloud_office",
        "app.virtualization",
        "app.editors_gaming",
        "agent.aider",
        "agent.caches",
        "agent.claude",
        "agent.codex",
        "agent.opencode",
        "agent.copilot",
        "agent.gemini",
        "agent.orca",
        "agent.devin",
    ] {
        assert!(ids.contains(&expected), "missing rule {expected}");
    }

    // Write user override replacing browser.firefox and adding app.custom
    let rules_dir = paths.broomie_user_rules_dir();
    fs::create_dir_all(&rules_dir).expect("create user rules dir");

    write_bytes(
        &rules_dir.join("01-firefox.toml"),
        br#"
id = "browser.firefox"
name = "Custom Firefox Override"
description = "User overridden Firefox rule"
category = "Browser"
risk = "Safe"
os = ["linux", "macos", "windows"]
process_names = ["firefox"]

[[targets]]
label = "Custom Firefox Cache"
paths = ["~/.cache/custom-ff-cache"]
risk = "Safe"
"#,
    );

    write_bytes(
        &rules_dir.join("02-custom.toml"),
        br#"
id = "app.custom"
name = "Custom App"
description = "User added app rule"
category = "App"
risk = "Safe"
os = ["linux", "macos", "windows"]

[[targets]]
label = "Custom App Cache"
paths = ["~/.cache/my-custom-app"]
"#,
    );

    write_bytes(
        &paths.home.join(".cache/custom-ff-cache/blob.bin"),
        b"123456",
    );
    write_bytes(&paths.home.join(".cache/my-custom-app/data.bin"), b"abcdef");

    let merged = load_rules(&paths).expect("load merged rules");
    assert_eq!(merged.len(), 44);
    let ff = merged
        .iter()
        .find(|r| r.id == "browser.firefox")
        .expect("firefox rule present");
    assert_eq!(ff.name, "Custom Firefox Override");

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::new(Vec::new(), 1);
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

    let custom_rule = merged
        .iter()
        .find(|r| r.id == "app.custom")
        .cloned()
        .expect("custom rule");
    let custom_items = RuleCleaner::new(custom_rule)
        .scan(&ctx, &cancel)
        .await
        .expect("scan custom rule");
    assert_eq!(custom_items.len(), 1);
    #[cfg(unix)]
    let expected_custom_bytes = {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(paths.home.join(".cache/my-custom-app/data.bin"))
            .expect("meta")
            .blocks()
            .saturating_mul(512)
    };
    #[cfg(not(unix))]
    let expected_custom_bytes = 6u64;
    assert_eq!(custom_items[0].size_bytes, expected_custom_bytes);

    let ff_items = RuleCleaner::new(ff.clone())
        .scan(&ctx, &cancel)
        .await
        .expect("scan overridden firefox");
    assert_eq!(ff_items.len(), 1);
    assert_eq!(ff_items[0].label, "Custom Firefox Cache");

    // Safari rule should be Unavailable on Linux and Supported on macOS.
    let safari = merged
        .iter()
        .find(|r| r.id == "browser.safari")
        .cloned()
        .expect("safari rule");
    let safari_cleaner = RuleCleaner::new(safari);
    assert!(matches!(
        safari_cleaner.support_status(&profile),
        SupportStatus::Unavailable { .. }
    ));
    let mac_profile = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    assert_eq!(
        safari_cleaner.support_status(&mac_profile),
        SupportStatus::Supported
    );
}

#[tokio::test]
async fn active_process_guard_protects_running_browser() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let cache_dir = paths.home.join(".cache/mozilla/firefox/xyz.default/cache2");
    write_bytes(&cache_dir.join("entries/item1"), b"cached-data");

    let rules = load_rules(&paths).expect("load rules");
    let ff_rule = rules
        .into_iter()
        .find(|r| r.id == "browser.firefox")
        .expect("firefox rule");
    let cleaner = RuleCleaner::new(ff_rule);

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let cancel = CancellationToken::new();

    // No running browser -> selected_by_default = true
    let idle_inspector = MockProcessBackend::new(Vec::new(), 100);
    let ctx_idle = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &idle_inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let items_idle = cleaner.scan(&ctx_idle, &cancel).await.expect("idle scan");
    assert_eq!(items_idle.len(), 1);
    assert!(items_idle[0].active_pids.is_empty());
    assert!(items_idle[0].selected_by_default);

    // Running firefox -> active_pids populated and selected_by_default = false
    let running_inspector = MockProcessBackend::new(
        vec![make_proc(
            4242,
            "firefox",
            vec!["/usr/lib/firefox/firefox"],
            Some("/usr/lib/firefox/firefox"),
            Some(&paths.home),
        )],
        100,
    );
    let ctx_running = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &running_inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let items_running = cleaner
        .scan(&ctx_running, &cancel)
        .await
        .expect("running scan");
    assert_eq!(items_running.len(), 1);
    assert_eq!(items_running[0].active_pids, vec![4242]);
    assert!(!items_running[0].selected_by_default);
}

#[tokio::test]
async fn home_project_scanner_detects_prunes_and_classifies() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. Stale Rust project (>14d)
    let stale_rust = root.join("projects/stale-rust");
    write_bytes(
        &stale_rust.join("Cargo.toml"),
        b"[package]\nname=\"stale\"\n",
    );
    write_bytes(&stale_rust.join("target/debug/stale"), b"binary-bytes-here");
    // Nested Cargo.toml inside target/ must NOT be scanned because target/ recursion is skipped
    write_bytes(&stale_rust.join("target/nested/Cargo.toml"), b"[package]");
    write_bytes(&stale_rust.join("target/nested/target/x.bin"), b"ignored");
    set_old_mtime(&stale_rust.join("target/debug/stale"));
    set_old_mtime(&stale_rust.join("target"));
    set_old_mtime(&stale_rust.join("Cargo.toml"));
    set_old_mtime(&stale_rust);

    // 2. Recent Node project (<=14d)
    let recent_node = root.join("projects/recent-node");
    write_bytes(&recent_node.join("package.json"), b"{}");
    write_bytes(
        &recent_node.join("node_modules/left-pad/index.js"),
        b"module.exports={};",
    );
    write_bytes(&recent_node.join(".next/cache/chunk.js"), b"chunk");

    // 3. Active Python project (>14d on disk, but active pytest process)
    let active_py = root.join("projects/active-py");
    write_bytes(
        &active_py.join("pyproject.toml"),
        b"[project]\nname=\"app\"\n",
    );
    write_bytes(&active_py.join(".venv/lib/site.py"), b"print('hi')");
    write_bytes(
        &active_py.join("src/pkg/__pycache__/mod.cpython-312.pyc"),
        b"pyc",
    );
    set_old_mtime(&active_py.join(".venv/lib/site.py"));
    set_old_mtime(&active_py.join(".venv"));
    set_old_mtime(&active_py.join("src/pkg/__pycache__/mod.cpython-312.pyc"));
    set_old_mtime(&active_py.join("src/pkg/__pycache__"));
    set_old_mtime(&active_py.join("pyproject.toml"));
    set_old_mtime(&active_py);

    // 4. Pruned directories that must NEVER appear
    write_bytes(&root.join(".git/Cargo.toml"), b"[package]");
    write_bytes(&root.join(".git/target/ignored.bin"), b"ignored");
    write_bytes(&root.join(".cache/proj/package.json"), b"{}");
    write_bytes(&root.join(".cache/proj/node_modules/x.js"), b"ignored");
    write_bytes(&root.join("Library/proj/Cargo.toml"), b"[package]");
    write_bytes(&root.join("Library/proj/target/x.bin"), b"ignored");
    write_bytes(&root.join(".local/share/proj/Cargo.toml"), b"[package]");
    write_bytes(&root.join(".local/share/proj/target/x.bin"), b"ignored");

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::new(
        vec![make_proc(
            7777,
            "pytest",
            vec!["pytest", "-q"],
            Some("/usr/bin/pytest"),
            Some(&active_py),
        )],
        100,
    );
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();

    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: Some(tx),
    };
    let cancel = CancellationToken::new();

    let scanner = HomeProjectScanner::with_root(root);
    let items = scanner.scan(&ctx, &cancel).await.expect("project scan");

    // Verify progress events arrived
    let mut progress_count = 0usize;
    while rx.try_recv().is_ok() {
        progress_count += 1;
    }
    assert!(progress_count > 0, "expected CleanerProgress events");

    let found_paths: Vec<&Path> = items.iter().map(|i| i.path.as_path()).collect();
    assert!(found_paths.contains(&stale_rust.join("target").as_path()));
    assert!(!found_paths.contains(&stale_rust.join("target/nested/target").as_path()));
    assert!(found_paths.contains(&recent_node.join("node_modules").as_path()));
    assert!(found_paths.contains(&recent_node.join(".next").as_path()));
    assert!(found_paths.contains(&active_py.join(".venv").as_path()));
    assert!(found_paths.contains(&active_py.join("src/pkg/__pycache__").as_path()));

    // Verify pruned dirs were skipped
    assert!(!found_paths.iter().any(|p| p.starts_with(root.join(".git"))));
    assert!(
        !found_paths
            .iter()
            .any(|p| p.starts_with(root.join(".cache")))
    );
    assert!(
        !found_paths
            .iter()
            .any(|p| p.starts_with(root.join("Library")))
    );
    assert!(
        !found_paths
            .iter()
            .any(|p| p.starts_with(root.join(".local")))
    );

    // Verify Stale classification
    let rust_item = items
        .iter()
        .find(|i| i.path == stale_rust.join("target"))
        .expect("rust target item");
    assert!(rust_item.selected_by_default);
    assert_eq!(
        rust_item.allowed_root.as_deref(),
        Some(stale_rust.as_path())
    );
    assert!(matches!(
        rust_item.activity,
        Some(ProjectActivityStatus::Stale { idle_days }) if idle_days > 14
    ));

    // Verify Recent classification (unselected by default, still emitted and selectable)
    let node_item = items
        .iter()
        .find(|i| i.path == recent_node.join("node_modules"))
        .expect("node_modules item");
    assert!(!node_item.selected_by_default);
    assert!(matches!(
        node_item.activity,
        Some(ProjectActivityStatus::Recent { idle_days }) if idle_days <= 14
    ));

    // Verify Active classification
    let py_item = items
        .iter()
        .find(|i| i.path == active_py.join(".venv"))
        .expect("python venv item");
    assert!(!py_item.selected_by_default);
    assert_eq!(py_item.active_pids, vec![7777]);
    assert!(matches!(
        &py_item.activity,
        Some(ProjectActivityStatus::Active { pids }) if pids == &vec![7777]
    ));

    // Verify include_recent_projects = true selects recent projects
    let ctx_include_recent = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: true,
        progress_tx: None,
    };
    let items_recent = scanner
        .scan(&ctx_include_recent, &cancel)
        .await
        .expect("scan with include_recent_projects");
    let node_item_recent = items_recent
        .iter()
        .find(|i| i.path == recent_node.join("node_modules"))
        .expect("node_modules item");
    assert!(node_item_recent.selected_by_default);
}

#[test]
fn sqlite_domain_prune_and_vacuum_preserve_whitelisted_domains() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("places_and_cookies.sqlite");
    let payload = "x".repeat(4096);

    {
        let conn = Connection::open(&db_path).expect("open sqlite");
        conn.execute_batch(
            "
            CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, host TEXT, value TEXT);
            CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
            ",
        )
        .expect("create tables");

        for (host, val) in [
            ("github.com", "keep-exact"),
            (".github.com", "keep-dot"),
            ("gist.github.com", "keep-sub"),
            ("evilgithub.com", &payload),
            ("tracker.example.com", &payload),
            (".adnetwork.net", &payload),
        ] {
            conn.execute(
                "INSERT INTO moz_cookies (host, value) VALUES (?1, ?2)",
                [host, val],
            )
            .expect("insert cookie");
        }

        for (url, title) in [
            ("https://github.com/rust-lang/rust", "Rust"),
            ("https://docs.github.com/en/get-started", "Docs"),
            ("https://ads.tracker.example/pixel?id=1", &payload),
        ] {
            conn.execute(
                "INSERT INTO moz_places (url, title) VALUES (?1, ?2)",
                [url, title],
            )
            .expect("insert place");
        }
    }

    let reclaimed = execute_sqlite_domain_prune(
        &db_path,
        &["moz_cookies".to_string(), "moz_places".to_string()],
        &["github.com".to_string()],
    )
    .expect("domain prune");
    assert!(db_path.is_file(), "DB file itself must not be deleted");
    assert!(
        reclaimed > 0,
        "expected VACUUM to reclaim bytes after pruning"
    );

    let conn = Connection::open(&db_path).expect("reopen sqlite");
    let remaining_hosts: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT host FROM moz_cookies ORDER BY id")
            .expect("prep cookies");
        stmt.query_map([], |r| r.get(0))
            .expect("query cookies")
            .map(|r| r.expect("row"))
            .collect()
    };
    assert_eq!(
        remaining_hosts,
        vec!["github.com", ".github.com", "gist.github.com"]
    );

    let remaining_urls: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT url FROM moz_places ORDER BY id")
            .expect("prep places");
        stmt.query_map([], |r| r.get(0))
            .expect("query places")
            .map(|r| r.expect("row"))
            .collect()
    };
    assert_eq!(
        remaining_urls,
        vec![
            "https://github.com/rust-lang/rust",
            "https://docs.github.com/en/get-started",
        ]
    );

    // Also test standalone execute_sqlite_vacuum after manual DELETE
    conn.execute("DELETE FROM moz_cookies WHERE host = 'gist.github.com'", [])
        .expect("delete one row");
    drop(conn);

    let _vac_reclaimed = execute_sqlite_vacuum(&db_path).expect("vacuum");
    assert!(db_path.is_file());
}

#[tokio::test]
async fn privacy_cleaners_scan_and_guard_processes() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let cookies_db = paths.home.join(".mozilla/firefox/prof1/cookies.sqlite");
    fs::create_dir_all(cookies_db.parent().expect("parent")).expect("mkdir");
    {
        let conn = Connection::open(&cookies_db).expect("create cookies db");
        conn.execute_batch("CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, host TEXT);")
            .expect("create table");
        for i in 0..100 {
            conn.execute(
                "INSERT INTO moz_cookies (host) VALUES (?1)",
                [format!("stale-{i}-{}.example.net", "x".repeat(128))],
            )
            .expect("insert stale");
        }
        conn.execute("DELETE FROM moz_cookies WHERE id > 1", [])
            .expect("free pages for vacuum");
        conn.execute(
            "UPDATE moz_cookies SET host = 'example.com' WHERE id = 1",
            [],
        )
        .expect("set host");
    }

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::new(Vec::new(), 1);
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &["github.com".to_string()],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let cancel = CancellationToken::new();

    let vacuum_items = SqliteVacuumCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("vacuum scan");
    assert_eq!(vacuum_items.len(), 1);
    assert_eq!(vacuum_items[0].method, CleanMethod::SqliteVacuum);
    assert!(vacuum_items[0].selected_by_default);

    let priv_items = BrowserPrivacyCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("privacy scan");
    assert_eq!(priv_items.len(), 1);
    assert_eq!(
        priv_items[0].method,
        CleanMethod::SqliteDomainPrune {
            tables: vec!["moz_cookies".to_string()],
            whitelist_domains: vec!["github.com".to_string()],
        }
    );
    assert!(!priv_items[0].selected_by_default);
}

#[tokio::test]
async fn system_and_dev_cleaners_and_registry_filters_work() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());

    // Common system caches
    let scratch_tmp = paths.temp_dir.join("scratch.tmp");
    write_bytes(&scratch_tmp, b"tmp");
    set_old_mtime(&scratch_tmp);
    write_bytes(&paths.home.join(".cache/thumbnails/normal/a.png"), b"png");
    write_bytes(&paths.home.join(".cache/fontconfig/cache-1"), b"font");
    write_bytes(
        &paths.home.join(".local/share/Trash/info/old.trashinfo"),
        b"info",
    );

    // Global dev caches
    write_bytes(
        &paths.home.join(".cargo/registry/cache/idx/foo.crate"),
        b"crate",
    );
    write_bytes(&paths.home.join(".cache/go-build/ab/cd"), b"gobuild");
    write_bytes(&paths.home.join(".npm/_cacache/index-v5/x"), b"npm");
    write_bytes(&paths.home.join(".cache/pip/http/x"), b"pip");
    write_bytes(&paths.home.join(".gradle/caches/modules-2/a"), b"gradle");
    write_bytes(&paths.home.join(".cache/ccache/a/b"), b"ccache");
    write_bytes(
        &paths.home.join(".cache/huggingface/hub/model.bin"),
        b"weights",
    );

    // macOS & Windows fixture dirs for pure helper tests
    write_bytes(
        &paths.home.join("Library/Caches/com.example.app/data"),
        b"mac",
    );
    write_bytes(
        &paths.home.join("Library/Logs/DiagnosticReports/app.crash"),
        b"crash",
    );
    write_bytes(&paths.home.join("Desktop/.DS_Store"), b"ds");
    write_bytes(&paths.home.join("AppData/Local/CrashDumps/app.dmp"), b"dmp");
    write_bytes(&paths.home.join("scoop/cache/tool.zip"), b"scoop");

    let linux_profile = fake_profile(OsKind::Linux(LinuxDistro::Omarchy));
    let mac_profile = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    let win_profile = fake_profile(OsKind::Windows {
        build: "26100".to_string(),
    });

    // Pure cross-platform candidate helpers run cleanly on Linux
    let linux_cands = collect_linux_candidates(&linux_profile, &paths);
    assert!(linux_cands.iter().all(|c| c.requires_elevation.is_some()
        || matches!(
            c.risk,
            RiskLevel::Safe | RiskLevel::Moderate | RiskLevel::Caution
        )));
    let mac_cands = collect_macos_candidates(&mac_profile, &paths);
    assert!(
        mac_cands
            .iter()
            .any(|c| c.label.contains("DiagnosticReports"))
    );
    assert!(mac_cands.iter().any(|c| c.label.contains(".DS_Store")));
    assert!(mac_cands.iter().any(|c| c.label.contains("Homebrew")));

    let win_cands = collect_windows_candidates(&win_profile, &paths);
    assert!(win_cands.iter().any(|c| c.label.contains("CrashDumps")));
    assert!(win_cands.iter().any(|c| c.label.contains("Scoop")));

    // Docker df parser
    let df_out = r#"{"Active":"1","Reclaimable":"1.5GB (50%)","Size":"3GB","TotalCount":"3","Type":"Images"}
{"Active":"0","Reclaimable":"512MiB (100%)","Size":"512MiB","TotalCount":"5","Type":"Build Cache"}"#;
    assert_eq!(
        parse_docker_system_df(df_out),
        1_500_000_000 + 512 * 1024 * 1024
    );

    // Individual dev/common module scans
    let inspector = MockProcessBackend::new(Vec::new(), 1);
    let ctx = ScanContext {
        profile: &linux_profile,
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

    let common_items = CommonSystemCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("common");
    assert_eq!(common_items.len(), 4);
    assert!(
        !common_items
            .iter()
            .any(|item| item.path.ends_with("Trash/info")),
        "Trash/info must not be targeted via FileDelete/Trash"
    );
    let trash_item = common_items
        .iter()
        .find(|item| item.label == "Empty User Trash")
        .expect("empty trash item");
    assert_eq!(trash_item.risk, RiskLevel::Moderate);
    assert!(!trash_item.selected_by_default);
    assert!(matches!(trash_item.method, CleanMethod::CliCommand { .. }));
    assert_eq!(
        RustDevCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("rust")
            .len(),
        1
    );
    assert_eq!(GoDevCleaner.scan(&ctx, &cancel).await.expect("go").len(), 1);
    assert_eq!(
        NodeDevCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("node")
            .len(),
        1
    );
    assert_eq!(
        PythonDevCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("python")
            .len(),
        1
    );
    assert_eq!(
        JvmMobileDevCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("jvm")
            .len(),
        1
    );
    assert_eq!(
        OtherLangsDevCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("other")
            .len(),
        1
    );
    assert_eq!(AiDevCleaner.scan(&ctx, &cancel).await.expect("ai").len(), 1);

    // Registry with_builtins & filtering
    let registry = CleanerRegistry::with_builtins(&paths).expect("with_builtins");
    let dev_only = registry
        .scan_all(
            &ctx,
            &ScanFilter {
                categories: Some(vec![CleanerCategory::DevGlobal]),
                only_ids: Some(vec!["dev.rust".to_string()]),
                include_elevation_locked: false,
            },
            &cancel,
        )
        .await
        .expect("registry scan_all");
    assert_eq!(dev_only.len(), 1);
    assert_eq!(dev_only[0].cleaner_id, "dev.rust");
}

#[tokio::test]
async fn cancellation_excludes_jvm_dotnet_composer_and_cross_os_modules() {
    use broomie_cleaners::RuleDefinition;
    use broomie_cleaners::system::{MacosSystemCleaner, WindowsSystemCleaner};

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // JVM, Composer, .NET projects
    let jvm = root.join("work/jvm-app");
    write_bytes(&jvm.join("build.gradle"), b"plugins {}");
    write_bytes(&jvm.join("build/classes/Main.class"), b"class");
    set_old_mtime(&jvm.join("build/classes/Main.class"));
    set_old_mtime(&jvm.join("build"));
    set_old_mtime(&jvm.join("build.gradle"));
    set_old_mtime(&jvm);

    let php = root.join("work/php-app");
    write_bytes(&php.join("composer.json"), b"{}");
    write_bytes(&php.join("vendor/autoload.php"), b"<?php");

    let dotnet = root.join("work/dotnet-app");
    write_bytes(&dotnet.join("App.csproj"), b"<Project />");
    write_bytes(&dotnet.join("bin/Debug/App.dll"), b"dll");
    write_bytes(&dotnet.join("obj/Debug/App.obj"), b"obj");

    // Excluded project
    let excluded = root.join("work/excluded-proj");
    write_bytes(&excluded.join("Cargo.toml"), b"[package]");
    write_bytes(&excluded.join("target/debug/a"), b"123");

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::new(
        vec![make_proc(
            9001,
            "dotnet",
            vec![
                "dotnet",
                "build",
                &dotnet.join("App.csproj").to_string_lossy(),
            ],
            None,
            None,
        )],
        1,
    );
    let excludes = vec!["excluded-proj".to_string()];
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &excludes,
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: None,
    };

    let cancel = CancellationToken::new();
    let items = HomeProjectScanner::with_root(root)
        .scan(&ctx, &cancel)
        .await
        .expect("scan work projects");
    let item_paths: Vec<&Path> = items.iter().map(|i| i.path.as_path()).collect();
    assert!(item_paths.contains(&jvm.join("build").as_path()));
    assert!(item_paths.contains(&php.join("vendor").as_path()));
    assert!(item_paths.contains(&dotnet.join("bin").as_path()));
    assert!(item_paths.contains(&dotnet.join("obj").as_path()));
    assert!(!item_paths.iter().any(|p| p.starts_with(&excluded)));

    let dotnet_bin = items
        .iter()
        .find(|i| i.path == dotnet.join("bin"))
        .expect("dotnet bin");
    assert_eq!(dotnet_bin.active_pids, vec![9001]);
    assert!(!dotnet_bin.selected_by_default);

    // Cancelled scan returns CleanerError::Cancelled
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(
        HomeProjectScanner::with_root(root)
            .scan(&ctx, &cancelled)
            .await
            .is_err()
    );

    // macOS & Windows CleanerModule::scan on fake profiles
    write_bytes(&paths.home.join("Library/Caches/com.test/a"), b"123");
    write_bytes(&paths.home.join("AppData/Local/CrashDumps/d.dmp"), b"456");
    let mac_profile = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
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
    let mac_items = MacosSystemCleaner
        .scan(&mac_ctx, &cancel)
        .await
        .expect("macos scan");
    assert!(!mac_items.is_empty());

    let win_profile = fake_profile(OsKind::Windows {
        build: "26100".to_string(),
    });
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
    let win_items = WindowsSystemCleaner
        .scan(&win_ctx, &cancel)
        .await
        .expect("windows scan");
    assert!(!win_items.is_empty());

    // Missing SQLite DB must fail without creating an empty file
    let missing_db = root.join("does-not-exist.sqlite");
    assert!(execute_sqlite_vacuum(&missing_db).is_err());
    assert!(execute_sqlite_domain_prune(&missing_db, &[], &[]).is_err());
    assert!(!missing_db.exists());

    // Invalid rule validation
    assert!(
        RuleDefinition::from_toml_str(
            "id = \"\"\nname = \"x\"\ndescription = \"d\"\ncategory = \"App\"\nrisk = \"Safe\""
        )
        .is_err()
    );
}

#[test]
fn docker_full_and_granular_prune_options_and_deduplication() {
    use broomie_cleaners::dev::docker::{
        DOCKER_BUILDER_ALL_PRUNE_ID, DOCKER_BUILDER_PRUNE_ID, DOCKER_CONTAINER_PRUNE_ID,
        DOCKER_DANGLING_IMAGE_PRUNE_ID, DOCKER_IMAGE_PRUNE_ID, DOCKER_SYSTEM_PRUNE_ID,
        DOCKER_VOLUME_PRUNE_ID, PODMAN_CONTAINER_PRUNE_ID, PODMAN_IMAGE_PRUNE_ID,
        PODMAN_SYSTEM_PRUNE_ID, PODMAN_VOLUME_PRUNE_ID, build_docker_items, build_podman_items,
        conflicting_prune_item_ids, deduplicate_overlapping_prune_items,
        parse_docker_system_df_breakdown,
    };

    let df_ndjson = r#"{"Active":"1","Reclaimable":"1.5GB (50%)","Size":"3GB","TotalCount":"3","Type":"Images"}
{"Active":"0","Reclaimable":"120MB (100%)","Size":"120MB","TotalCount":"4","Type":"Containers"}
{"Active":"1","Reclaimable":"450MB (75%)","Size":"600MB","TotalCount":"3","Type":"Local Volumes"}
{"Active":"0","Reclaimable":"512MiB (100%)","Size":"512MiB","TotalCount":"5","Type":"Build Cache"}"#;

    let breakdown = parse_docker_system_df_breakdown(df_ndjson);
    assert_eq!(breakdown.images_bytes, 1_500_000_000);
    assert_eq!(breakdown.containers_bytes, 120_000_000);
    assert_eq!(breakdown.volumes_bytes, 450_000_000);
    assert_eq!(breakdown.build_cache_bytes, 512 * 1024 * 1024);
    assert_eq!(
        breakdown.system_prune_bytes(),
        1_500_000_000 + 120_000_000 + 512 * 1024 * 1024
    );
    assert_eq!(
        breakdown.total_bytes(),
        breakdown.system_prune_bytes() + 450_000_000
    );

    // JSON array format (Podman style)
    let df_array = r#"[{"Type":"Images","Reclaimable":"2GB (100%)"},{"Type":"Containers","Reclaimable":"50MB"},{"Type":"Local Volumes","Reclaimable":"300MB"}]"#;
    let podman_bd = parse_docker_system_df_breakdown(df_array);
    assert_eq!(podman_bd.images_bytes, 2_000_000_000);
    assert_eq!(podman_bd.containers_bytes, 50_000_000);
    assert_eq!(podman_bd.volumes_bytes, 300_000_000);

    // Docker emits 1 full prune + 6 granular options (indices 0..=4 preserved for TUI compatibility)
    let mut docker_items = build_docker_items(&breakdown);
    assert_eq!(docker_items.len(), 7);
    assert_eq!(docker_items[0].id, DOCKER_SYSTEM_PRUNE_ID);
    assert_eq!(docker_items[1].id, DOCKER_BUILDER_PRUNE_ID);
    assert_eq!(docker_items[2].id, DOCKER_IMAGE_PRUNE_ID);
    assert_eq!(docker_items[3].id, DOCKER_CONTAINER_PRUNE_ID);
    assert_eq!(docker_items[4].id, DOCKER_VOLUME_PRUNE_ID);
    assert_eq!(docker_items[5].id, DOCKER_BUILDER_ALL_PRUNE_ID);
    assert_eq!(docker_items[6].id, DOCKER_DANGLING_IMAGE_PRUNE_ID);

    let full = docker_items
        .iter()
        .find(|i| i.id == DOCKER_SYSTEM_PRUNE_ID)
        .expect("full prune");
    assert_eq!(full.size_bytes, breakdown.system_prune_bytes());
    assert_eq!(full.risk, RiskLevel::Caution);
    assert_eq!(
        full.method,
        CleanMethod::CliCommand {
            program: "docker".to_string(),
            args: vec![
                "system".to_string(),
                "prune".to_string(),
                "-a".to_string(),
                "-f".to_string(),
            ],
        }
    );

    let builder = docker_items
        .iter()
        .find(|i| i.id == DOCKER_BUILDER_PRUNE_ID)
        .expect("builder prune");
    assert_eq!(builder.size_bytes, breakdown.build_cache_bytes);
    assert_eq!(builder.risk, RiskLevel::Safe);
    assert_eq!(
        builder.method,
        CleanMethod::CliCommand {
            program: "docker".to_string(),
            args: vec!["builder".to_string(), "prune".to_string(), "-f".to_string()],
        }
    );

    let image = docker_items
        .iter()
        .find(|i| i.id == DOCKER_IMAGE_PRUNE_ID)
        .expect("image prune");
    assert_eq!(image.size_bytes, breakdown.images_bytes);
    assert_eq!(image.risk, RiskLevel::Moderate);

    let container = docker_items
        .iter()
        .find(|i| i.id == DOCKER_CONTAINER_PRUNE_ID)
        .expect("container prune");
    assert_eq!(container.size_bytes, breakdown.containers_bytes);
    assert_eq!(container.risk, RiskLevel::Moderate);

    let volume = docker_items
        .iter()
        .find(|i| i.id == DOCKER_VOLUME_PRUNE_ID)
        .expect("volume prune");
    assert_eq!(volume.size_bytes, breakdown.volumes_bytes);
    assert_eq!(volume.risk, RiskLevel::Caution);

    // Mutual exclusion rules: volumes remain independent from system prune
    assert!(conflicting_prune_item_ids(DOCKER_SYSTEM_PRUNE_ID).contains(&DOCKER_BUILDER_PRUNE_ID));
    assert!(
        conflicting_prune_item_ids(DOCKER_SYSTEM_PRUNE_ID).contains(&DOCKER_BUILDER_ALL_PRUNE_ID)
    );
    assert!(conflicting_prune_item_ids(DOCKER_SYSTEM_PRUNE_ID).contains(&DOCKER_IMAGE_PRUNE_ID));
    assert!(
        conflicting_prune_item_ids(DOCKER_SYSTEM_PRUNE_ID)
            .contains(&DOCKER_DANGLING_IMAGE_PRUNE_ID)
    );
    assert!(
        conflicting_prune_item_ids(DOCKER_SYSTEM_PRUNE_ID).contains(&DOCKER_CONTAINER_PRUNE_ID)
    );
    assert!(!conflicting_prune_item_ids(DOCKER_SYSTEM_PRUNE_ID).contains(&DOCKER_VOLUME_PRUNE_ID));
    assert!(conflicting_prune_item_ids(DOCKER_VOLUME_PRUNE_ID).is_empty());

    // Deduplication keeps full prune + volume prune, drops redundant covered granular prunes
    deduplicate_overlapping_prune_items(&mut docker_items);
    let ids: Vec<&str> = docker_items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, vec![DOCKER_SYSTEM_PRUNE_ID, DOCKER_VOLUME_PRUNE_ID]);

    // Podman emits 1 full prune + 3 granular options and deduplicates identically
    let mut podman_items = build_podman_items(PathBuf::from("/var/lib/containers"), &podman_bd);
    assert_eq!(podman_items.len(), 4);
    assert!(podman_items.iter().any(|i| i.id == PODMAN_IMAGE_PRUNE_ID));
    assert!(
        podman_items
            .iter()
            .any(|i| i.id == PODMAN_CONTAINER_PRUNE_ID)
    );
    deduplicate_overlapping_prune_items(&mut podman_items);
    let podman_ids: Vec<&str> = podman_items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(
        podman_ids,
        vec![PODMAN_SYSTEM_PRUNE_ID, PODMAN_VOLUME_PRUNE_ID]
    );

    // Multi-line JSON array and Podman structured dfReport JSON parsing
    let multiline_json = r#"[
      {"Type": "Images", "Reclaimable": "1GiB (50%)"},
      {"Type": "Containers", "Reclaimable": "64MiB"}
    ]"#;
    let ml_bd = parse_docker_system_df_breakdown(multiline_json);
    assert_eq!(ml_bd.images_bytes, 1024 * 1024 * 1024);
    assert_eq!(ml_bd.containers_bytes, 64 * 1024 * 1024);

    let podman_report = r#"{
      "Images": [{"Size": 2000, "Containers": 0}, {"Size": 5000, "Containers": 2}],
      "Containers": [{"Size": 300, "RWSize": 120, "Status": "exited"}, {"Size": 999, "RWSize": 50, "Status": "running"}],
      "Volumes": [{"Size": 400, "Links": 0}, {"Size": 700, "Links": 1}]
    }"#;
    let rep_bd = parse_docker_system_df_breakdown(podman_report);
    assert_eq!(rep_bd.images_bytes, 2000);
    assert_eq!(rep_bd.containers_bytes, 120);
    assert_eq!(rep_bd.volumes_bytes, 400);
}

#[tokio::test]
async fn audit_fixes_regression_suite() {
    use broomie_cleaners::RuleDefinition;
    use broomie_platform::{PlatformError, ProcessInspector};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. User rules dir with signatures.toml, subdir override, unsafe relative path, and invalid glob
    let rules_dir = paths.broomie_user_rules_dir();
    write_bytes(
        &rules_dir.join("signatures.toml"),
        b"[[harnesses]]\nid = \"custom\"\nname = \"Custom\"\n",
    );
    write_bytes(
        &rules_dir.join("agents/signatures.toml"),
        b"[[helpers]]\nid = \"h\"\nrole = \"Helper\"\n",
    );
    write_bytes(
        &rules_dir.join("browsers/chrome.toml"),
        br#"
id = "browser.chrome"
name = "Subdir Override Chrome"
description = "Loaded from subdir"
category = "Browser"
risk = "Safe"
"#,
    );
    let loaded = load_rules(&paths).expect("load_rules must ignore signatures.toml");
    assert_eq!(
        loaded
            .iter()
            .find(|r| r.id == "browser.chrome")
            .expect("chrome")
            .name,
        "Subdir Override Chrome"
    );

    let bad_rule = RuleDefinition::from_toml_str(
        r#"
id = "app.unsafe_test"
name = "Unsafe Path Test"
description = "Should skip relative, parent-traversal, and invalid globs"
category = "App"
risk = "Safe"

[[targets]]
label = "Bad Targets"
paths = ["*", "../outside", "~/.cache/bad[glob"]
risk = "Safe"
"#,
    )
    .expect("parse rule");
    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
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
    let unsafe_items = RuleCleaner::new(bad_rule)
        .scan(&ctx, &CancellationToken::new())
        .await
        .expect("unsafe/invalid rule targets must not abort scan");
    assert!(unsafe_items.is_empty());

    // 2. macOS ~/Library/Caches/* skips Homebrew, com.apple.*, and dedicated app/browser caches
    write_bytes(&root.join("Library/Caches/Homebrew/pkg.tar.gz"), b"brew");
    write_bytes(
        &root.join("Library/Caches/com.apple.Safari/cache"),
        b"safari",
    );
    write_bytes(
        &root.join("Library/Caches/com.spotify.client/data"),
        b"spot",
    );
    write_bytes(
        &root.join("Library/Caches/Google/Chrome/Cache/0"),
        b"chrome",
    );
    write_bytes(&root.join("Library/Caches/com.custom.tool/blob"), b"keep");
    let mac_profile = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    let mac_cands = collect_macos_candidates(&mac_profile, &paths);
    let mac_ids: Vec<&str> = mac_cands.iter().map(|c| c.id_suffix.as_str()).collect();
    assert!(mac_ids.contains(&"cache:com.custom.tool"));
    assert!(mac_ids.contains(&"brew"));
    assert!(!mac_ids.contains(&"cache:Homebrew"));
    assert!(!mac_ids.contains(&"cache:com.apple.Safari"));
    assert!(!mac_ids.contains(&"cache:com.spotify.client"));
    assert!(!mac_ids.contains(&"cache:Google"));

    // 3. Windows %TEMP%/chocolatey not duplicated; Admin delivery_optimization/windows_update use CliCommand
    let choco_pkg = paths.temp_dir.join("chocolatey/pkg.nupkg");
    let other_tmp = paths.temp_dir.join("other.tmp");
    write_bytes(&choco_pkg, b"choco");
    write_bytes(&other_tmp, b"tmp");
    set_old_mtime(&other_tmp);
    let mut win_admin = fake_profile(OsKind::Windows {
        build: "26100".to_string(),
    });
    win_admin.privilege = PrivilegeLevel::Administrator;
    let win_cands = collect_windows_candidates(&win_admin, &paths);
    assert!(win_cands.iter().any(|c| c.id_suffix == "choco"));
    assert!(!win_cands.iter().any(|c| c.id_suffix == "temp:chocolatey"));
    for cand in &win_cands {
        if cand.id_suffix == "delivery_optimization" || cand.id_suffix == "windows_update" {
            assert!(matches!(cand.method, CleanMethod::CliCommand { .. }));
            assert!(cand.requires_elevation.is_none());
        }
    }

    // 4. Linux root coredump/snap use CliCommand (preserving directories)
    let mut linux_root = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    linux_root.privilege = PrivilegeLevel::Root;
    let linux_cands = collect_linux_candidates(&linux_root, &paths);
    for cand in &linux_cands {
        if cand.id_suffix == "coredump" || cand.id_suffix == "snap" {
            assert!(matches!(cand.method, CleanMethod::CliCommand { .. }));
            assert!(cand.requires_elevation.is_none());
        }
    }

    // 5. Firefox bookmark protection & Chrome dependent table cascade + WAL + extract_host
    let places_db = root.join("places_bookmarks.sqlite");
    let payload = "p".repeat(4096);
    {
        let conn = Connection::open(&places_db).expect("open");
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            CREATE TABLE moz_origins (id INTEGER PRIMARY KEY, host TEXT);
            CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, origin_id INTEGER);
            CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, fk INTEGER, title TEXT);
            CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER);
            CREATE TABLE moz_inputhistory (place_id INTEGER, input TEXT);
            CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
            CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER);
            CREATE TABLE visit_source (id INTEGER PRIMARY KEY, source INTEGER);
            CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT);
            CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
            ",
        )
        .expect("schema");
        conn.execute("INSERT INTO moz_origins (id, host) VALUES (1, 'github.com'), (2, 'tracker.bad'), (3, 'bookmark.org')", []).expect("origins");
        conn.execute(
            "INSERT INTO moz_places (id, url, title, origin_id) VALUES
             (10, 'https://github.com/a', 'GH', 1),
             (11, 'https://tracker.bad/ad', ?1, 2),
             (12, 'https://bookmark.org/saved', 'Saved Bookmark', 3),
             (13, 'place:type=6&sort=14', 'Smart', NULL)",
            [&payload],
        )
        .expect("places");
        conn.execute(
            "INSERT INTO moz_bookmarks (id, fk, title) VALUES (1, 12, 'My Bookmark')",
            [],
        )
        .expect("bm");
        conn.execute(
            "INSERT INTO moz_historyvisits (id, place_id) VALUES (100, 10), (101, 11)",
            [],
        )
        .expect("visits");
        conn.execute(
            "INSERT INTO moz_inputhistory (place_id, input) VALUES (11, 'secret')",
            [],
        )
        .expect("input");
        conn.execute("INSERT INTO urls (id, url, title) VALUES (1, 'https://github.com/x', 'GH'), (2, 'https://tracker.bad/u', ?1)", [&payload]).expect("urls");
        conn.execute("INSERT INTO visits (id, url) VALUES (50, 1), (51, 2)", [])
            .expect("chrome visits");
        conn.execute(
            "INSERT INTO visit_source (id, source) VALUES (50, 0), (51, 1)",
            [],
        )
        .expect("visit_source");
        conn.execute("INSERT INTO keyword_search_terms (keyword_id, url_id, term) VALUES (1, 2, 'private query')", []).expect("kw");
        conn.execute("INSERT INTO downloads_url_chains (id, chain_index, url) VALUES (1, 0, 'https://tracker.bad/dl.zip')", []).expect("dl");
    }
    let reclaimed = execute_sqlite_domain_prune(
        &places_db,
        &["moz_places".to_string(), "urls".to_string()],
        &["github.com".to_string()],
    )
    .expect("prune");
    assert!(reclaimed > 0);
    {
        let conn = Connection::open(&places_db).expect("reopen");
        let place_ids: Vec<i64> = conn
            .prepare("SELECT id FROM moz_places ORDER BY id")
            .expect("prep")
            .query_map([], |r| r.get(0))
            .expect("q")
            .map(|r| r.expect("row"))
            .collect();
        // Kept: github.com (10), bookmarked bookmark.org (12), and internal place: (13); deleted tracker (11).
        assert_eq!(place_ids, vec![10, 12, 13]);
        let visit_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM moz_historyvisits WHERE place_id = 11",
                [],
                |r| r.get(0),
            )
            .expect("cnt");
        assert_eq!(visit_cnt, 0);
        let input_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM moz_inputhistory", [], |r| r.get(0))
            .expect("cnt");
        assert_eq!(input_cnt, 0);
        let chrome_visit_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM visits", [], |r| r.get(0))
            .expect("cnt");
        assert_eq!(chrome_visit_cnt, 1);
        let kw_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM keyword_search_terms", [], |r| {
                r.get(0)
            })
            .expect("cnt");
        assert_eq!(kw_cnt, 0);
        let dl_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM downloads_url_chains", [], |r| {
                r.get(0)
            })
            .expect("cnt");
        assert_eq!(dl_cnt, 0);
    }

    // 6. HomeProjectScanner: active src/ edit prevents Stale; monorepo root build protects subpackages
    let active_src_proj = root.join("work/active-src");
    write_bytes(&active_src_proj.join("Cargo.toml"), b"[package]");
    write_bytes(&active_src_proj.join("target/debug/bin"), b"bin");
    set_old_mtime(&active_src_proj.join("target/debug/bin"));
    set_old_mtime(&active_src_proj.join("target"));
    set_old_mtime(&active_src_proj.join("Cargo.toml"));
    set_old_mtime(&active_src_proj);
    // Recent edit inside src/
    write_bytes(&active_src_proj.join("src/main.rs"), b"fn main() {}");

    let monorepo = root.join("work/monorepo");
    write_bytes(&monorepo.join("package.json"), b"{\"private\":true}");
    write_bytes(&monorepo.join("packages/web/package.json"), b"{}");
    write_bytes(&monorepo.join("packages/web/node_modules/a.js"), b"a");
    let mono_inspector = MockProcessBackend::new(
        vec![make_proc(
            8080,
            "vite",
            vec!["vite"],
            Some("/usr/bin/vite"),
            Some(&monorepo),
        )],
        1,
    );
    let mono_ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &mono_inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: None,
    };
    let proj_items = HomeProjectScanner::with_root(root)
        .scan(&mono_ctx, &CancellationToken::new())
        .await
        .expect("project scan");
    let src_item = proj_items
        .iter()
        .find(|i| i.path == active_src_proj.join("target"))
        .expect("active-src target");
    assert!(matches!(
        src_item.activity,
        Some(ProjectActivityStatus::Recent { .. })
    ));
    assert!(!src_item.selected_by_default);

    let mono_web = proj_items
        .iter()
        .find(|i| i.path == monorepo.join("packages/web/node_modules"))
        .expect("monorepo web node_modules");
    assert_eq!(mono_web.active_pids, vec![8080]);
    assert!(!mono_web.selected_by_default);

    // 7. CleanerRegistry::scan_all caches list_processes() to a single invocation
    struct CountingInspector {
        calls: AtomicUsize,
    }
    impl ProcessInspector for CountingInspector {
        fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }
        fn is_process_alive(&self, _pid: u32) -> bool {
            false
        }
        fn current_pid(&self) -> u32 {
            1
        }
        fn protected_ancestor_pids(&self) -> Vec<u32> {
            vec![1]
        }
    }
    let counting = CountingInspector {
        calls: AtomicUsize::new(0),
    };
    let registry = CleanerRegistry::with_builtins(&paths).expect("registry");
    let count_ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &counting,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let _ = registry
        .scan_all(
            &count_ctx,
            &ScanFilter::default(),
            &CancellationToken::new(),
        )
        .await
        .expect("scan_all");
    assert_eq!(counting.calls.load(Ordering::SeqCst), 1);

    // 8. JetBrains & ms-playwright non-overlap checks
    write_bytes(
        &root.join(".cache/JetBrains/RustRover2025/caches/idx"),
        b"idx",
    );
    write_bytes(
        &root.join(".cache/JetBrains/RustRover2025/log/idea.log"),
        b"log",
    );
    write_bytes(&root.join(".cache/ms-playwright/chromium-1/bin"), b"pw");
    let all_items = registry
        .scan_all(
            &count_ctx,
            &ScanFilter::default(),
            &CancellationToken::new(),
        )
        .await
        .expect("scan_all overlap");
    let jb_items: Vec<&Path> = all_items
        .iter()
        .filter(|i| i.cleaner_id == "app.jetbrains")
        .map(|i| i.path.as_path())
        .collect();
    assert_eq!(jb_items.len(), 1);
    assert!(jb_items.contains(&root.join(".cache/JetBrains/RustRover2025/log").as_path()));
    assert!(
        !all_items
            .iter()
            .any(|i| i.path == root.join(".cache/JetBrains/RustRover2025/caches"))
    );
    let pw_items: Vec<&str> = all_items
        .iter()
        .filter(|i| i.path == root.join(".cache/ms-playwright"))
        .map(|i| i.cleaner_id.as_str())
        .collect();
    assert_eq!(pw_items, vec!["dev.nodejs"]);
}

#[tokio::test]
async fn m0_five_newly_registered_engines_and_safe_ollama_orphan_blobs() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    let registry = CleanerRegistry::with_builtins(&paths).expect("with_builtins");
    let ids: Vec<String> = registry.modules().iter().map(|m| m.meta().id).collect();
    for expected in [
        "dev.ai_models",
        "dev.vm_compact",
        "dev.git_hygiene",
        "dev.toolchains",
        "os-activity-traces",
    ] {
        assert!(
            ids.iter().any(|id| id == expected),
            "CleanerRegistry::with_builtins must register '{expected}', got: {ids:?}"
        );
    }

    // Populate Ollama blobs (1 referenced + 1 orphan) to prove AiDevCleaner does NOT propose
    // whole-folder FileDelete on `~/.ollama/models/blobs` and AiModelsCleaner handles orphans safely.
    let blobs_dir = root.join(".ollama/models/blobs");
    let manifests_dir = root.join(".ollama/models/manifests/registry.ollama.ai/library/codellama");
    let ref_hex = "a".repeat(64);
    let orphan_hex = "b".repeat(64);
    let ref_blob = blobs_dir.join(format!("sha256-{ref_hex}"));
    let orphan_blob = blobs_dir.join(format!("sha256-{orphan_hex}"));
    write_bytes(&ref_blob, &vec![0x11; 8192]);
    write_bytes(&orphan_blob, &vec![0x22; 8192]);
    write_bytes(
        &manifests_dir.join("latest"),
        format!(r#"{{"layers":[{{"digest":"sha256:{ref_hex}","size":8192}}]}}"#).as_bytes(),
    );

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let inspector = MockProcessBackend::new(Vec::new(), 1);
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
    let items = registry
        .scan_all(&ctx, &ScanFilter::default(), &CancellationToken::new())
        .await
        .expect("scan_all");

    assert!(
        !items.iter().any(|i| i.path == blobs_dir),
        "must never propose whole-folder FileDelete on ~/.ollama/models/blobs"
    );
    assert!(
        !items.iter().any(|i| i.path == ref_blob),
        "referenced Ollama model blob must not be emitted for deletion"
    );
    let orphan_items: Vec<_> = items.iter().filter(|i| i.path == orphan_blob).collect();
    assert_eq!(orphan_items.len(), 1);
    assert_eq!(orphan_items[0].cleaner_id, "dev.ai_models");
}
