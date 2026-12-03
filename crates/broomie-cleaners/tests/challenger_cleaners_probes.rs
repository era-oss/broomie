use std::fs::{self, File, FileTimes};
use std::path::Path;
use std::time::{Duration, SystemTime};

use broomie_cleaners::rule_engine::RuleCleaner;
use broomie_cleaners::{
    CleanerCategory, CleanerModule, CleanerRegistry, HomeProjectScanner, ProjectActivityStatus,
    ScanContext, ScanFilter, execute_sqlite_domain_prune, load_rules,
};
use broomie_platform::{
    ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel,
    StandardPaths, SupportStatus,
};
use rusqlite::Connection;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn fake_linux_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "challenger-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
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
fn set_mtime(path: &Path, target: SystemTime) {
    #[cfg(unix)]
    {
        if path.is_dir() {
            let stamp = chrono::DateTime::<chrono::Utc>::from(target)
                .format("%Y%m%d%H%M.%S")
                .to_string();
            let status = std::process::Command::new("touch")
                .env("TZ", "UTC")
                .args(["-t", &stamp])
                .arg(path)
                .status()
                .expect("invoke touch");
            assert!(status.success(), "touch -t failed on {}", path.display());
            return;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let file = File::options()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .expect("open path for mtime");
        let times = FileTimes::new().set_modified(target);
        file.set_times(times).expect("set_times");
    }
    #[cfg(not(windows))]
    {
        let file = File::options().write(true).open(path).expect("open file");
        let times = FileTimes::new().set_modified(target);
        file.set_times(times).expect("set_times");
    }
}

#[tokio::test]
async fn nested_projects_and_node_modules_pruning_behave_correctly() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. Node project whose node_modules contains nested package.json + nested node_modules
    let top_node = root.join("workspace/top-node");
    write_bytes(&top_node.join("package.json"), b"{}");
    write_bytes(
        &top_node.join("node_modules/nested-pkg/package.json"),
        b"{\"name\":\"nested\"}",
    );
    write_bytes(
        &top_node.join("node_modules/nested-pkg/node_modules/deep/index.js"),
        b"module.exports=1;",
    );

    // 2. Stray node_modules in a folder WITHOUT package.json containing another package.json + node_modules
    let stray_dir = root.join("workspace/stray-vendor");
    write_bytes(&stray_dir.join("node_modules/sub-app/package.json"), b"{}");
    write_bytes(
        &stray_dir.join("node_modules/sub-app/node_modules/mod/a.js"),
        b"a",
    );

    // 3. Legitimate monorepo: root package.json + nested packages/web/package.json + packages/rust/Cargo.toml
    let monorepo = root.join("workspace/monorepo");
    write_bytes(&monorepo.join("package.json"), b"{\"private\":true}");
    write_bytes(&monorepo.join("node_modules/root-dep/a.js"), b"root");
    write_bytes(&monorepo.join("packages/web/package.json"), b"{}");
    write_bytes(
        &monorepo.join("packages/web/node_modules/web-dep/b.js"),
        b"web",
    );
    write_bytes(
        &monorepo.join("packages/core/Cargo.toml"),
        b"[package]\nname=\"core\"\n",
    );
    write_bytes(&monorepo.join("packages/core/target/debug/core"), b"elf");

    // 4. Nested Cargo.toml inside target/ and nested pyproject.toml inside .venv/ must be pruned
    write_bytes(
        &monorepo.join("packages/core/target/vendor-src/Cargo.toml"),
        b"[package]",
    );
    write_bytes(
        &monorepo.join("packages/core/target/vendor-src/target/inner.bin"),
        b"ignored",
    );
    let py_proj = root.join("workspace/py-app");
    write_bytes(&py_proj.join("pyproject.toml"), b"[project]\nname=\"py\"\n");
    write_bytes(
        &py_proj.join(".venv/lib/site-packages/pkg/pyproject.toml"),
        b"[project]",
    );
    write_bytes(
        &py_proj.join(".venv/lib/site-packages/pkg/.venv/ignored.py"),
        b"ignored",
    );

    let profile = fake_linux_profile();
    let inspector = MockProcessBackend::default();
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: None,
    };

    let items = HomeProjectScanner::with_root(root)
        .scan(&ctx, &CancellationToken::new())
        .await
        .expect("scan succeeds");
    let found: Vec<&Path> = items.iter().map(|i| i.path.as_path()).collect();

    // Expected top-level and legitimate monorepo nested artifacts
    assert!(found.contains(&top_node.join("node_modules").as_path()));
    assert!(found.contains(&monorepo.join("node_modules").as_path()));
    assert!(found.contains(&monorepo.join("packages/web/node_modules").as_path()));
    assert!(found.contains(&monorepo.join("packages/core/target").as_path()));
    assert!(found.contains(&py_proj.join(".venv").as_path()));

    // Must NOT recurse into node_modules, target, or .venv
    assert!(
        !found.contains(
            &top_node
                .join("node_modules/nested-pkg/node_modules")
                .as_path()
        ),
        "pruning must stop inside node_modules"
    );
    assert!(
        !found.contains(
            &stray_dir
                .join("node_modules/sub-app/node_modules")
                .as_path()
        ),
        "stray node_modules must also be pruned"
    );
    assert!(
        !found.contains(
            &monorepo
                .join("packages/core/target/vendor-src/target")
                .as_path()
        ),
        "pruning must stop inside target/"
    );
    assert!(
        !found.contains(&py_proj.join(".venv/lib/site-packages/pkg/.venv").as_path()),
        "pruning must stop inside .venv/"
    );

    // 5. Symlink loops and symlinked node_modules must never cause infinite recursion or match
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_proj = root.join("workspace/sym-proj");
        write_bytes(&sym_proj.join("package.json"), b"{}");
        let external_dir = root.join("workspace/external-deps");
        write_bytes(&external_dir.join("x.js"), b"x");
        symlink(&external_dir, sym_proj.join("node_modules")).expect("symlink node_modules");
        symlink(&sym_proj, sym_proj.join("loop")).expect("symlink loop");

        let sym_items = HomeProjectScanner::with_root(&sym_proj)
            .scan(&ctx, &CancellationToken::new())
            .await
            .expect("symlink loop scan must terminate cleanly");
        assert!(
            !sym_items
                .iter()
                .any(|i| i.path == sym_proj.join("node_modules")),
            "symlinked node_modules must not be treated as a real artifact dir"
        );
    }
}

#[tokio::test]
async fn idle_days_boundary_14_is_recent_and_15_is_stale() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    let proj_14 = root.join("proj-14d");
    let proj_15 = root.join("proj-15d");

    write_bytes(&proj_14.join("Cargo.toml"), b"[package]\nname=\"p14\"\n");
    write_bytes(&proj_14.join("target/debug/p14"), b"14days");
    write_bytes(&proj_15.join("Cargo.toml"), b"[package]\nname=\"p15\"\n");
    write_bytes(&proj_15.join("target/debug/p15"), b"15days");

    let now = SystemTime::now();
    // 14 days + 2 hours -> num_days() == 14 (still <= 14 threshold -> Recent)
    let ts_14d = now - Duration::from_secs(14 * 86_400 + 7_200);
    // 15 days + 2 hours -> num_days() == 15 (> 14 threshold -> Stale)
    let ts_15d = now - Duration::from_secs(15 * 86_400 + 7_200);

    for p in [
        proj_14.join("target/debug/p14"),
        proj_14.join("target/debug"),
        proj_14.join("target"),
        proj_14.join("Cargo.toml"),
        proj_14.clone(),
    ] {
        set_mtime(&p, ts_14d);
    }

    for p in [
        proj_15.join("target/debug/p15"),
        proj_15.join("target/debug"),
        proj_15.join("target"),
        proj_15.join("Cargo.toml"),
        proj_15.clone(),
    ] {
        set_mtime(&p, ts_15d);
    }

    let profile = fake_linux_profile();
    let inspector = MockProcessBackend::default();
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: None,
    };

    let items = HomeProjectScanner::with_root(root)
        .scan(&ctx, &CancellationToken::new())
        .await
        .expect("scan");

    let item_14 = items
        .iter()
        .find(|i| i.path == proj_14.join("target"))
        .expect("14d item");
    assert!(
        matches!(
            item_14.activity,
            Some(ProjectActivityStatus::Recent { idle_days: 14 })
        ),
        "14 days must classify as Recent, got {:?}",
        item_14.activity
    );
    assert!(
        !item_14.selected_by_default,
        "14d Recent project must NOT be selected by default"
    );

    let item_15 = items
        .iter()
        .find(|i| i.path == proj_15.join("target"))
        .expect("15d item");
    assert!(
        matches!(
            item_15.activity,
            Some(ProjectActivityStatus::Stale { idle_days: 15 })
        ),
        "15 days must classify as Stale, got {:?}",
        item_15.activity
    );
    assert!(
        item_15.selected_by_default,
        "15d Stale project MUST be selected by default"
    );
}

#[tokio::test]
async fn user_rule_override_shadows_embedded_id_and_excludes_glob_filters() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Create default chrome cache AND a custom override cache target
    write_bytes(
        &root.join(".cache/google-chrome/Default/Cache/data_0"),
        b"embedded-chrome",
    );
    write_bytes(
        &root.join(".cache/custom-chrome/keep-me.tmp"),
        b"excluded-by-glob",
    );
    write_bytes(
        &root.join(".cache/custom-chrome/drop-me.bin"),
        b"included-cache",
    );

    // Also override browser.brave with disabled = true
    let rules_dir = paths.broomie_user_rules_dir();
    fs::create_dir_all(&rules_dir).expect("mkdir rules");
    write_bytes(
        &root.join(".config/BraveSoftware/Brave-Browser/Default/Cache/b0"),
        b"brave",
    );
    write_bytes(
        &rules_dir.join("override-chrome.toml"),
        br#"
id = "browser.chrome"
name = "Shadowed Chrome"
description = "User override shadowing embedded browser.chrome"
category = "Browser"
risk = "Safe"
os = ["linux"]

[[targets]]
label = "Custom Chrome Files"
paths = ["~/.cache/custom-chrome/*"]
risk = "Safe"
"#,
    );
    write_bytes(
        &rules_dir.join("disable-brave.toml"),
        br#"
id = "browser.brave"
name = "Disabled Brave"
description = "Disabled by user"
category = "Browser"
risk = "Safe"
disabled = true
"#,
    );

    let rules = load_rules(&paths).expect("load_rules");
    let chrome_rule = rules
        .iter()
        .find(|r| r.id == "browser.chrome")
        .cloned()
        .expect("browser.chrome present");
    assert_eq!(chrome_rule.name, "Shadowed Chrome");

    let brave_rule = rules
        .iter()
        .find(|r| r.id == "browser.brave")
        .cloned()
        .expect("browser.brave present");
    let profile = fake_linux_profile();
    assert!(matches!(
        RuleCleaner::new(brave_rule).support_status(&profile),
        SupportStatus::Unavailable { .. }
    ));

    // Verify excludes glob on both RuleCleaner and HomeProjectScanner via CleanerRegistry
    write_bytes(&root.join("code/keep-proj/Cargo.toml"), b"[package]");
    write_bytes(&root.join("code/keep-proj/target/debug/a"), b"keep");
    write_bytes(&root.join("code/clean-proj/Cargo.toml"), b"[package]");
    write_bytes(&root.join("code/clean-proj/target/debug/b"), b"clean");

    let registry = CleanerRegistry::with_builtins(&paths).expect("registry");
    let inspector = MockProcessBackend::default();
    let excludes = vec!["*.tmp".to_string(), "**/keep-*".to_string()];
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &excludes,
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: true,
        progress_tx: None,
    };

    let browser_items = registry
        .scan_all(
            &ctx,
            &ScanFilter {
                categories: Some(vec![CleanerCategory::Browser]),
                only_ids: Some(vec![
                    "browser.chrome".to_string(),
                    "browser.brave".to_string(),
                ]),
                include_elevation_locked: false,
            },
            &CancellationToken::new(),
        )
        .await
        .expect("browser scan");

    // Disabled browser.brave must return nothing; shadowed browser.chrome must only return
    // drop-me.bin (embedded google-chrome path shadowed out, keep-me.tmp excluded by *.tmp glob).
    assert_eq!(browser_items.len(), 1);
    assert_eq!(
        browser_items[0].path,
        root.join(".cache/custom-chrome/drop-me.bin")
    );

    let proj_items = HomeProjectScanner::with_root(root)
        .scan(&ctx, &CancellationToken::new())
        .await
        .expect("project scan");
    assert!(
        proj_items
            .iter()
            .any(|i| i.path == root.join("code/clean-proj/target"))
    );
    assert!(
        !proj_items
            .iter()
            .any(|i| i.path.starts_with(root.join("code/keep-proj"))),
        "**/keep-* glob must exclude keep-proj"
    );
}

#[test]
fn sqlite_domain_prune_adversarial_domains_quotes_and_multi_table() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("adversarial_privacy.sqlite");

    {
        let conn = Connection::open(&db_path).expect("open sqlite");
        conn.execute_batch(
            "
            CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, host TEXT, val TEXT);
            CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
            CREATE TABLE cookies (id INTEGER PRIMARY KEY, host_key TEXT, name TEXT);
            ",
        )
        .expect("create tables");

        for host in [
            "google.com",
            ".google.com",
            "mail.google.com",
            "GOOGLE.COM",
            "not-google.com",
            "evil.com",
            "google.com.evil.com",
            "mygoogle.com",
            "a'b.com",
            "sub.a'b.com",
            "a'b.com.evil.org",
            "",
        ] {
            conn.execute(
                "INSERT INTO moz_cookies (host, val) VALUES (?1, 'v')",
                [host],
            )
            .expect("insert cookie");
        }
        conn.execute("INSERT INTO moz_cookies (host, val) VALUES (NULL, 'v')", [])
            .expect("insert null host");

        for url in [
            "https://docs.google.com:8443/document?id=1#top",
            "https://evil.com/https://google.com",
            "https://google.com@evil.com/login",
            "https://not-google.com/search?q=google.com",
            "https://a'b.com/account",
            "https://evil.com/' OR '1'='1",
        ] {
            conn.execute(
                "INSERT INTO moz_places (url, title) VALUES (?1, 't')",
                [url],
            )
            .expect("insert place");
        }

        for host_key in [
            ".google.com",
            "not-google.com",
            "o'reilly.org",
            "fake-o'reilly.org",
        ] {
            conn.execute(
                "INSERT INTO cookies (host_key, name) VALUES (?1, 'sid')",
                [host_key],
            )
            .expect("insert chrome cookie");
        }
    }

    let whitelist = vec![
        "google.com".to_string(),
        "a'b.com".to_string(),
        "O'Reilly.org".to_string(),
        "'; DROP TABLE moz_cookies; --".to_string(),
    ];
    let tables = vec![
        "moz_cookies".to_string(),
        "moz_places".to_string(),
        "cookies".to_string(),
        "missing_table".to_string(),
    ];

    let _reclaimed =
        execute_sqlite_domain_prune(&db_path, &tables, &whitelist).expect("prune succeeds");
    assert!(db_path.is_file(), "SQLite DB file must remain on disk");

    let conn = Connection::open(&db_path).expect("reopen pruned");
    let kept_cookies: Vec<String> = conn
        .prepare("SELECT host FROM moz_cookies ORDER BY id")
        .expect("prep")
        .query_map([], |r| r.get(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(
        kept_cookies,
        vec![
            "google.com",
            ".google.com",
            "mail.google.com",
            "GOOGLE.COM",
            "a'b.com",
            "sub.a'b.com",
        ]
    );

    let kept_places: Vec<String> = conn
        .prepare("SELECT url FROM moz_places ORDER BY id")
        .expect("prep")
        .query_map([], |r| r.get(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(
        kept_places,
        vec![
            "https://docs.google.com:8443/document?id=1#top",
            "https://a'b.com/account",
        ]
    );

    let kept_chrome: Vec<String> = conn
        .prepare("SELECT host_key FROM cookies ORDER BY id")
        .expect("prep")
        .query_map([], |r| r.get(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(kept_chrome, vec![".google.com", "o'reilly.org"]);

    // Empty whitelist prunes all rows across all tables without dropping tables or file
    let _reclaimed2 = execute_sqlite_domain_prune(&db_path, &tables, &[]).expect("empty wl prune");
    let remaining: i64 = conn
        .query_row("SELECT COUNT(*) FROM moz_cookies", [], |r| r.get(0))
        .expect("count");
    assert_eq!(remaining, 0);
}
