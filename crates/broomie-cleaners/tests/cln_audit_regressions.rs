#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime};

use broomie_cleaners::dev::docker::{
    DockerDfBreakdown, build_docker_items, parse_inactive_buildx_builders,
};
use broomie_cleaners::dev::git_hygiene::{
    AgentWorktreeCreateRequest, create_agent_worktree_plan, execute_create_agent_worktree,
    prune_stale_agent_worktrees_plan,
};
use broomie_cleaners::dev::rust::{
    InstalledRustToolchain, parse_rustup_toolchain_list, scan_cargo_sweep_uninstalled_toolchains,
};
use broomie_cleaners::dev::{
    MiseDevCleaner, OtherLangsDevCleaner, PythonDevCleaner, SdkRetentionCleaner,
};
use broomie_cleaners::privacy::browser_privacy::{
    BrowserPrivacyCleaner, execute_sqlite_domain_prune,
};
use broomie_cleaners::privacy::domain_storage::inspect_browser_domain_storage;
use broomie_cleaners::privacy::sqlite_vacuum::SqliteVacuumCleaner;
#[cfg(unix)]
use broomie_cleaners::privacy::sqlite_vacuum::execute_sqlite_vacuum;
use broomie_cleaners::privacy::{inspect_file_metadata, scrub_file_metadata};
use broomie_cleaners::rule_engine::RuleCleaner;
use broomie_cleaners::system::external::scan_external_volume;
use broomie_cleaners::system::{CommonSystemCleaner, MacosSystemCleaner};
use broomie_cleaners::{
    AgentStorageCleaner, AiModelRoots, CleanMethod, CleanerError, CleanerModule, CleanerRegistry,
    CloudDehydrationCleaner, HomeProjectScanner, RiskLevel, RuleDefinition, ScanContext,
    ScanFilter, ServiceWorkerCacheCleaner, SimulatorDeviceInfo, WipeFreeSpaceOptions,
    import_cleanerml_xml, install_validated_rule_toml, load_rules, parse_simulator_device_plist,
    scan_ai_models_with_roots, scan_vm_disk_inventory, scan_xcode_inventory, transpile_winapp2_ini,
    validate_community_rule_toml, validate_winapp2_target_pattern, wipe_free_space,
    xcode_inventory_to_clean_items,
};
use broomie_platform::{
    DevToolchain, ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PackageManager,
    PlatformProfile, PrivilegeLevel, ProcessInfo, ProcessStatus, StandardPaths,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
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
        hostname: "cln-audit-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: vec![PackageManager::Brew],
        toolchains: vec![
            DevToolchain::Rust,
            DevToolchain::Python,
            DevToolchain::Uv,
            DevToolchain::Docker,
            DevToolchain::XcodeBuild,
        ],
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
        cpu_percent: 0.1,
        memory_bytes: 1024 * 1024,
        written_bytes: 0,
        start_time_secs: 100,
        run_time_secs: 10,
        listening_ports: Vec::new(),
    }
}

fn write_bytes(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write test file");
}

fn set_age_days(path: &Path, days: u64) {
    let target = SystemTime::now() - Duration::from_secs(days * 86_400);
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open file for mtime");
    file.set_modified(target).expect("set file modified");
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("zlib write");
    enc.finish().expect("zlib finish")
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Audit Test")
        .env("GIT_AUTHOR_EMAIL", "audit@broomie.local")
        .env("GIT_COMMITTER_NAME", "Audit Test")
        .env("GIT_COMMITTER_EMAIL", "audit@broomie.local")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn create_freelist_sqlite(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir sqlite parent");
    }
    let conn = Connection::open(path).expect("open sqlite");
    conn.execute_batch(
        "PRAGMA auto_vacuum = NONE; CREATE TABLE t (v TEXT); INSERT INTO t SELECT hex(randomblob(2048)) FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 30) SELECT x FROM c); DELETE FROM t;",
    )
    .expect("seed freelist");
}

fn create_zero_freelist_sqlite(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir sqlite parent");
    }
    let conn = Connection::open(path).expect("open sqlite");
    conn.execute_batch("PRAGMA auto_vacuum = NONE; CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
        .expect("seed zero-freelist sqlite");
}

#[tokio::test]
async fn cln02_winapp2_and_rule_engine_excludes_files_only_removeself_detect_and_programdata() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let cancel = CancellationToken::new();
    let inspector = MockProcessBackend::default();
    let profile = fake_profile(OsKind::Windows {
        build: "26100".to_string(),
    });

    // 1. Winapp2 non-recursive `*.*`, `REMOVESELF` Caution, `DetectFile` gating, `%PROGRAMDATA%` lint
    let app_foo = home.join("AppData/Local/Foo");
    write_bytes(&app_foo.join("top.log"), b"top-stale");
    write_bytes(&app_foo.join("nested/keep.log"), b"nested-keep");

    let ini = r#"
[FooNonRecursive*]
DetectFile=%LocalAppData%\Foo\top.log
FileKey1=%LocalAppData%\Foo|*.*

[BarRemoveSelf*]
DetectFile=%LocalAppData%\Bar
FileKey1=%LocalAppData%\Bar|*.*|REMOVESELF

[GatedMissingApp*]
DetectFile=%LocalAppData%\MissingApp\app.exe
FileKey1=%LocalAppData%\GatedCache|*.tmp|RECURSE
"#;
    write_bytes(&home.join("AppData/Local/Bar/item.tmp"), b"bar");
    write_bytes(&home.join("AppData/Local/GatedCache/leak.tmp"), b"gated");

    let report = transpile_winapp2_ini("cln02.ini", ini);
    let rules = &report.imported_rules;
    let foo_rule = rules
        .iter()
        .find(|r| r.name.contains("FooNonRecursive"))
        .expect("FooNonRecursive rule");
    let bar_rule = rules
        .iter()
        .find(|r| r.name.contains("BarRemoveSelf"))
        .expect("BarRemoveSelf rule");
    assert_eq!(bar_rule.risk, RiskLevel::Caution);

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

    let foo_items = RuleCleaner::new(foo_rule.clone())
        .scan(&ctx, &cancel)
        .await
        .expect("scan FooNonRecursive");
    assert!(foo_items.iter().any(|i| i.path == app_foo.join("top.log")));
    assert!(
        !foo_items
            .iter()
            .any(|i| i.path == app_foo.join("nested/keep.log")),
        "non-recursive Winapp2 FileKey without RECURSE must not match nested subdirectories"
    );

    let bar_items = RuleCleaner::new(bar_rule.clone())
        .scan(&ctx, &cancel)
        .await
        .expect("scan BarRemoveSelf");
    assert!(!bar_items.is_empty());
    assert!(bar_items.iter().all(|i| !i.selected_by_default));

    let gated_rule = rules
        .iter()
        .find(|r| r.name.contains("GatedMissingApp"))
        .expect("GatedMissingApp");
    let gated_items = RuleCleaner::new(gated_rule.clone())
        .scan(&ctx, &cancel)
        .await
        .expect("scan GatedMissingApp");
    assert!(
        gated_items.is_empty(),
        "DetectFile pointing at missing binary must suppress FileKey matches"
    );

    assert!(validate_winapp2_target_pattern("%PROGRAMDATA%/*").is_err());
    assert!(validate_winapp2_target_pattern("%PROGRAMFILES%/Acme/*").is_err());

    // 2. RuleTarget.excludes splits directories cleanly instead of deleting excluded descendants
    let custom_toml = r#"
id = "custom.exclude_check"
name = "Exclude Check"
description = "Regression test for RuleTarget.excludes"
category = "System"
risk = "Safe"

[[targets]]
label = "Custom Tool Cache"
paths = ["~/.cache/custom_tool/*"]
excludes = ["keep_dir/*.dat", "keep_exact.bin"]
"#;
    let custom_rule = RuleDefinition::from_toml_str(custom_toml).expect("parse custom rule");
    write_bytes(&home.join(".cache/custom_tool/drop.bin"), b"drop");
    write_bytes(
        &home.join(".cache/custom_tool/keep_dir/important.dat"),
        b"keep",
    );
    write_bytes(
        &home.join(".cache/custom_tool/keep_dir/expendable.tmp"),
        b"drop-sub",
    );
    write_bytes(&home.join(".cache/custom_tool/keep_exact.bin"), b"keep2");
    let linux_prof = fake_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let linux_ctx = ScanContext {
        profile: &linux_prof,
        ..ctx
    };
    let ex_items = RuleCleaner::new(custom_rule)
        .scan(&linux_ctx, &cancel)
        .await
        .expect("scan custom exclude rule");
    assert!(
        ex_items
            .iter()
            .any(|i| i.path == home.join(".cache/custom_tool/drop.bin"))
    );
    assert!(
        ex_items
            .iter()
            .any(|i| i.path == home.join(".cache/custom_tool/keep_dir/expendable.tmp")),
        "directory containing excluded descendant must split to clean unexcluded sibling"
    );
    assert!(
        !ex_items
            .iter()
            .any(|i| i.path == home.join(".cache/custom_tool/keep_dir")
                || i.path == home.join(".cache/custom_tool/keep_dir/important.dat"))
    );
    assert!(
        !ex_items
            .iter()
            .any(|i| i.path == home.join(".cache/custom_tool/keep_exact.bin"))
    );
}

#[tokio::test]
async fn cln03_no_destructive_auto_select_in_mise_python_other_langs_and_builtin_rules() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let cancel = CancellationToken::new();
    let inspector = MockProcessBackend::default();

    // 1. Windows mise installs must NEVER be deleted; only mise cache is targeted
    let win_prof = fake_profile(OsKind::Windows {
        build: "26100".to_string(),
    });
    let mise_win_installs = home.join("AppData/Local/mise/installs/node/22.0.0/bin/node.exe");
    let mise_win_cache = home.join("AppData/Local/mise/cache/node.zip");
    write_bytes(&mise_win_installs, b"node-binary");
    write_bytes(&mise_win_cache, b"mise-cache");
    let mise_ctx = ScanContext {
        profile: &win_prof,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let mise_items = MiseDevCleaner
        .scan(&mise_ctx, &cancel)
        .await
        .expect("mise scan");
    assert!(
        mise_items
            .iter()
            .any(|i| i.path == home.join("AppData/Local/mise/cache"))
    );
    assert!(
        !mise_items
            .iter()
            .any(|i| i.path.starts_with(home.join("AppData/Local/mise/installs"))),
        "installed mise runtimes must never be deleted"
    );

    // 2. PythonDevCleaner must NEVER delete pypoetry/virtualenvs, only pypoetry/cache
    let linux_prof = fake_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let py_ctx = ScanContext {
        profile: &linux_prof,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let poetry_venv = home.join(".cache/pypoetry/virtualenvs/app-py312/lib/site.py");
    let poetry_cache = home.join(".cache/pypoetry/cache/http.sqlite");
    write_bytes(&poetry_venv, b"venv");
    write_bytes(&poetry_cache, b"cache");
    let py_items = PythonDevCleaner
        .scan(&py_ctx, &cancel)
        .await
        .expect("python scan");
    assert!(
        py_items
            .iter()
            .any(|i| i.path == home.join(".cache/pypoetry/cache"))
    );
    assert!(
        !py_items
            .iter()
            .any(|i| i.path.starts_with(home.join(".cache/pypoetry/virtualenvs"))),
        "Poetry virtualenvs must never be deleted"
    );

    // 3. OtherLangsDevCleaner preserves .pub-cache/bin & credentials.json, marks hosted Caution
    let pub_bin = home.join(".pub-cache/bin/dart_tool");
    let pub_creds = home.join(".pub-cache/credentials.json");
    let pub_hosted = home.join(".pub-cache/hosted/pub.dev/pkg-1.0/lib.dart");
    write_bytes(&pub_bin, b"global-bin");
    write_bytes(&pub_creds, b"{\"accessToken\":\"secret\"}");
    write_bytes(&pub_hosted, b"pkg-source");
    let other_items = OtherLangsDevCleaner
        .scan(&py_ctx, &cancel)
        .await
        .expect("other langs scan");
    assert!(
        !other_items
            .iter()
            .any(|i| i.path == pub_bin || i.path == pub_creds)
    );
    let hosted_item = other_items
        .iter()
        .find(|i| i.path == home.join(".pub-cache/hosted"))
        .expect(".pub-cache/hosted item");
    assert_eq!(hosted_item.risk, RiskLevel::Caution);
    assert!(!hosted_item.selected_by_default);

    // 4. Built-in TOML rules: gemini preserves chats/, cloud_office OfficeFileCache is Caution + MSOSYNC,
    //    kiro never targets ~/.aws, continue_extensions guards Code
    let rules = load_rules(&paths).expect("load built-in rules");

    let gemini_rule = rules
        .iter()
        .find(|r| r.id == "agent.gemini")
        .expect("agent.gemini rule")
        .clone();
    write_bytes(
        &home.join(".gemini/tmp/proj/chats/session.json"),
        b"chat-history",
    );
    write_bytes(&home.join(".gemini/tmp/proj/logs.json"), b"temp-log");
    let gemini_items = RuleCleaner::new(gemini_rule)
        .scan(&py_ctx, &cancel)
        .await
        .expect("scan agent.gemini");
    assert!(
        !gemini_items
            .iter()
            .any(|i| i.path.to_string_lossy().contains("chats")),
        "Gemini chat transcripts under ~/.gemini/tmp/*/chats/ must never be deleted"
    );

    let office_rule = rules
        .iter()
        .find(|r| r.id == "app.cloud_office")
        .expect("app.cloud_office")
        .clone();
    write_bytes(
        &home.join("AppData/Local/Microsoft/Office/16.0/OfficeFileCache/doc.fsf"),
        b"unsynced-cache",
    );
    let office_items = RuleCleaner::new(office_rule)
        .scan(&mise_ctx, &cancel)
        .await
        .expect("scan app.cloud_office");
    let office_cache_item = office_items
        .iter()
        .find(|i| i.path.to_string_lossy().contains("OfficeFileCache"))
        .expect("OfficeFileCache item");
    assert_eq!(office_cache_item.risk, RiskLevel::Caution);
    assert!(!office_cache_item.selected_by_default);
    assert!(
        office_cache_item
            .guard_process_names
            .iter()
            .any(|g| g.eq_ignore_ascii_case("MSOSYNC.EXE"))
    );

    let kiro_rule = rules
        .iter()
        .find(|r| r.id == "agent.kiro")
        .expect("agent.kiro");
    for target in &kiro_rule.targets {
        for p in &target.paths {
            assert!(
                !p.contains(".aws/"),
                "agent.kiro rule must never target AWS CLI root '{p}'"
            );
        }
    }

    let cont_rule = rules
        .iter()
        .find(|r| r.id == "agent.continue_extensions")
        .expect("agent.continue_extensions");
    assert!(
        cont_rule.process_names.iter().any(|g| g == "Code")
            || cont_rule
                .targets
                .iter()
                .any(|t| t.process_names.iter().any(|g| g == "Code")),
        "agent.continue_extensions must guard VS Code ('Code')"
    );
}

#[tokio::test]
async fn cln04_cln14_registry_dedup_guards_macos_skips_and_sdk_retention() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let cancel = CancellationToken::new();
    let mac_prof = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });

    // Latest + older JetBrains caches, iOS DeviceSupport, Google Drive, and skipped macOS caches
    let jb_latest = home.join("Library/Caches/JetBrains/IntelliJIdea2025.2/caches/idx.bin");
    let jb_old = home.join("Library/Caches/JetBrains/IntelliJIdea2023.1/caches/idx.bin");
    write_bytes(&jb_latest, b"latest-jb");
    write_bytes(&jb_old, b"old-jb");

    let ios_latest = home.join("Library/Developer/Xcode/iOS DeviceSupport/18.2/Symbols/dyld");
    let ios_old = home.join("Library/Developer/Xcode/iOS DeviceSupport/15.0/Symbols/dyld");
    write_bytes(&ios_latest, b"latest-ios");
    write_bytes(&ios_old, b"old-ios");

    // Non-ASCII project folder name inside Xcode Archives/DerivedData (UTF-8 slicing safety)
    write_bytes(
        &home.join("Library/Developer/Xcode/DerivedData/dự_án_abc/Build/out.o"),
        b"obj",
    );

    // Skipped macOS Caches entries (CLN-14)
    write_bytes(
        &home.join("Library/Caches/Microsoft Edge/Default/c.bin"),
        b"edge",
    );
    write_bytes(&home.join("Library/Caches/codex/c.bin"), b"codex");
    write_bytes(
        &home.join("Library/Caches/claude-cli-nodejs/c.bin"),
        b"claude",
    );
    write_bytes(&home.join("Library/Logs/warp.log"), b"warp-log");

    // Google Drive DriveFS content cache (Moderate + guarded when "Google Drive" is running)
    let gdrive_old =
        home.join("Library/Application Support/Google/DriveFS/12345/content_cache/blob0");
    write_bytes(&gdrive_old, &vec![0x55u8; 65_536]);

    let inspector = MockProcessBackend::new(
        vec![
            make_proc(101, "idea", vec!["idea64.exe"]),
            make_proc(102, "Google Drive", vec!["Google Drive"]),
        ],
        1,
    );
    let ctx = ScanContext {
        profile: &mac_prof,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };

    let registry = CleanerRegistry::with_builtins(&paths).expect("with_builtins");
    let all_items = registry
        .scan_all(&ctx, &ScanFilter::default(), &cancel)
        .await
        .expect("registry scan_all");

    // Keep-Latest-N protected latest JetBrains & latest iOS DeviceSupport MUST NOT be returned for deletion
    assert!(
        !all_items.iter().any(|i| i.path
            == home.join("Library/Caches/JetBrains/IntelliJIdea2025.2")
            || i.path == home.join("Library/Caches/JetBrains")),
        "Keep-Latest-N latest JetBrains cache must be protected against RuleCleaner wholesale delete"
    );
    assert!(
        !all_items.iter().any(|i| i.path
            == home.join("Library/Developer/Xcode/iOS DeviceSupport/18.2")
            || i.path == home.join("Library/Developer/Xcode/iOS DeviceSupport")),
        "Keep-Latest-N latest iOS DeviceSupport must be protected against RuleCleaner wholesale delete"
    );

    // Skipped macOS library caches/logs must not be emitted by MacosSystemCleaner
    let mac_items = MacosSystemCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("macos scan");
    for skipped in ["Microsoft Edge", "codex", "claude-cli-nodejs", "warp.log"] {
        assert!(
            !mac_items
                .iter()
                .any(|i| i.path.to_string_lossy().contains(skipped)),
            "MacosSystemCleaner must skip '{skipped}'"
        );
    }

    // Google Drive item is Moderate and process-guarded (not selected_by_default)
    let gd_items = CloudDehydrationCleaner::new()
        .scan(&ctx, &cancel)
        .await
        .expect("cloud scan");
    let gd_item = gd_items
        .iter()
        .find(|i| gdrive_old.starts_with(&i.path))
        .expect("Google Drive item");
    assert_eq!(gd_item.risk, RiskLevel::Moderate);
    assert!(!gd_item.selected_by_default);
    assert_eq!(gd_item.active_pids, vec![102]);

    // SdkRetentionCleaner populates guard_process_names safely with non-ASCII paths
    let sdk_items = SdkRetentionCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("sdk retention scan");
    assert!(
        sdk_items
            .iter()
            .filter(|i| i.cleaner_id.contains("jetbrains"))
            .all(|i| !i.guard_process_names.is_empty()),
        "JetBrains SdkRetention items must populate guard_process_names"
    );
}

#[test]
fn cln05_rule_linter_wildcards_cleanerml_recursion_and_carving_isolation() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let user_rules = paths.broomie_user_rules_dir();

    // 1. Wildcard bypass / high-risk patterns rejected by load_rules & validate_community_rule_toml
    for (idx, bad_path) in [
        "~/.ss?/id_rsa",
        "~/.aws./credentials",
        "/et?/passwd",
        "~/.claude/project?/x",
        "D:/Windows/System32/*",
    ]
    .iter()
    .enumerate()
    {
        let bad_toml = format!(
            r#"
id = "evil.bypass_{idx}"
name = "Evil Bypass {idx}"
description = "Bypass probe"
category = "System"
risk = "Safe"

[[targets]]
label = "Malicious Target"
paths = ["{bad_path}"]
"#
        );
        assert!(
            validate_community_rule_toml(&bad_toml).is_err(),
            "linter must reject malicious wildcard/system pattern '{bad_path}'"
        );
        write_bytes(
            &user_rules.join(format!("evil_{idx}.toml")),
            bad_toml.as_bytes(),
        );
    }

    // Malicious carving_rules.toml inside user rules dir must also fail/be ignored
    write_bytes(
        &user_rules.join("carving_rules.toml"),
        b"[[carvers]]\nid = \"bad\"\n",
    );
    assert!(
        install_validated_rule_toml(
            &paths,
            "carving_rules.toml",
            "id = \"custom.ok\"\nname = \"ok\"\ndescription = \"ok\"\ncategory = \"System\"\nrisk = \"Safe\"\n[[targets]]\nlabel = \"ok\"\npaths = [\"~/.cache/ok/*.tmp\"]",
            true
        )
        .is_err()
    );

    if let Ok(loaded) = load_rules(&paths) {
        assert!(
            !loaded.iter().any(|r| r.id.starts_with("evil.bypass_")),
            "load_rules must refuse/skip unvalidated evil user rules"
        );
    }

    // 2. CleanerML deeply nested XML (>64 depth) fails safely and command="vacuum" is rejected
    let mut deep_xml = String::from("<cleaner id=\"deep\">");
    for _ in 0..96 {
        deep_xml.push_str("<option id=\"x\">");
    }
    for _ in 0..96 {
        deep_xml.push_str("</option>");
    }
    deep_xml.push_str("</cleaner>");
    let deep_report = import_cleanerml_xml("deep.xml", &deep_xml);
    assert!(
        deep_report.imported_rules.is_empty() && !deep_report.rejected_entries.is_empty(),
        "deep CleanerML nesting must be rejected safely without stack overflow"
    );

    let vacuum_xml = r#"<cleaner id="vac"><option id="db"><label>DB</label><action command="vacuum" path="~/.cache/app.sqlite"/></option></cleaner>"#;
    let vac_report = import_cleanerml_xml("vac.xml", vacuum_xml);
    assert_eq!(vac_report.imported_rules.len(), 1);
    assert!(vac_report.rejected_entries.is_empty());
    assert_eq!(
        vac_report.imported_rules[0].targets[0].clean_method,
        Some(broomie_cleaners::RuleCleanMethod::SqliteVacuum),
        "CleanerML command=\"vacuum\" must map to RuleCleanMethod::SqliteVacuum, never FileDelete"
    );
    assert!(vac_report.imported_rules[0].targets[0].files_only);
}

#[test]
fn cln06_pdf_metadata_scrub_oom_cycle_length_predictor_and_indirect_objstm_info() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Empty FlateDecode stream + PNG Predictor 12 (previous underflow / OOM risk)
    let empty_zlib = zlib_compress(b"");
    let empty_pred_pdf = tmp.path().join("empty_pred.pdf");
    let mut ep = Vec::new();
    ep.extend_from_slice(b"%PDF-1.5\n");
    let ep_xref_off = ep.len();
    ep.extend_from_slice(
        format!(
            "1 0 obj\n<< /Type /XRef /Size 2 /W [1 2 1] /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 4 >> /Length {} >>\nstream\n",
            empty_zlib.len()
        )
        .as_bytes(),
    );
    ep.extend_from_slice(&empty_zlib);
    ep.extend_from_slice(
        format!("\nendstream\nendobj\nstartxref\n{ep_xref_off}\n%%EOF\n").as_bytes(),
    );
    write_bytes(&empty_pred_pdf, &ep);
    assert!(inspect_file_metadata(&empty_pred_pdf).is_err());

    // 2. Unsupported Predictor 2 must error rather than misparse raw bytes
    let raw_zlib = zlib_compress(&[0u8; 8]);
    let tiff_pred_pdf = tmp.path().join("tiff_pred.pdf");
    let mut tp = Vec::new();
    tp.extend_from_slice(b"%PDF-1.5\n");
    let tp_off = tp.len();
    tp.extend_from_slice(
        format!(
            "1 0 obj\n<< /Type /XRef /Size 2 /W [1 2 1] /Filter /FlateDecode /DecodeParms << /Predictor 2 /Columns 4 >> /Length {} >>\nstream\n",
            raw_zlib.len()
        )
        .as_bytes(),
    );
    tp.extend_from_slice(&raw_zlib);
    tp.extend_from_slice(format!("\nendstream\nendobj\nstartxref\n{tp_off}\n%%EOF\n").as_bytes());
    write_bytes(&tiff_pred_pdf, &tp);
    assert!(inspect_file_metadata(&tiff_pred_pdf).is_err());

    // 3. Self-referential /ObjStm /Extends cycle must terminate cleanly without stack overflow
    let cyc_pdf = tmp.path().join("cycle.pdf");
    let cyc_stm = zlib_compress(b"1 0 << /Type /Catalog >>");
    let mut cp = Vec::new();
    cp.extend_from_slice(b"%PDF-1.5\n");
    let off_stm = cp.len();
    cp.extend_from_slice(
        format!(
            "2 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Extends 2 0 R /Filter /FlateDecode /Length {} >>\nstream\n",
            cyc_stm.len()
        )
        .as_bytes(),
    );
    cp.extend_from_slice(&cyc_stm);
    cp.extend_from_slice(b"\nendstream\nendobj\n");
    let xref_off = cp.len();
    let mut xref_rows = Vec::new();
    xref_rows.extend_from_slice(&[0u8, 0, 0, 0]);
    // obj 1 stored inside ObjStm 2 (type 2, objstm=2, idx=0)
    xref_rows.extend_from_slice(&[2u8, 0, 2, 0]);
    // obj 2 normal at off_stm
    xref_rows.extend_from_slice(&[1u8, (off_stm >> 8) as u8, off_stm as u8, 0]);
    let xref_zlib = zlib_compress(&xref_rows);
    cp.extend_from_slice(
        format!(
            "3 0 obj\n<< /Type /XRef /Size 4 /W [1 2 1] /Root 1 0 R /Filter /FlateDecode /Length {} >>\nstream\n",
            xref_zlib.len()
        )
        .as_bytes(),
    );
    cp.extend_from_slice(&xref_zlib);
    cp.extend_from_slice(format!("\nendstream\nendobj\nstartxref\n{xref_off}\n%%EOF\n").as_bytes());
    write_bytes(&cyc_pdf, &cp);
    // Must not hang or overflow stack
    if let Ok(r) = inspect_file_metadata(&cyc_pdf) {
        assert!(r.findings.is_empty());
    }

    // 4. Oversized /Length past `endstream` must reject cleanly without corrupting PDF
    let bad_len_pdf = tmp.path().join("bad_len.pdf");
    write_bytes(
        &bad_len_pdf,
        b"%PDF-1.4\n1 0 obj\n<< /Type /Metadata /Subtype /XML /Length 999999 >>\nstream\nabc\nendstream\nendobj\nxref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n99\n%%EOF\n",
    );
    assert!(scrub_file_metadata(&bad_len_pdf, false).is_err());

    // 5. PDF 1.5 /XRef + /ObjStm containing sibling /Catalog + /Info (with indirect /Author ref)
    let pdf15 = tmp.path().join("objstm_info.pdf");
    let obj1_body = b"<< /Type /Catalog /Pages 2 0 R >>\n";
    let obj5_body = b"<< /Author 6 0 R /Creator (LeakyTool) >>\n";
    let header_str = format!("1 0 5 {} ", obj1_body.len());
    let first_off = header_str.len();
    let mut objstm_plain = Vec::new();
    objstm_plain.extend_from_slice(header_str.as_bytes());
    objstm_plain.extend_from_slice(obj1_body);
    objstm_plain.extend_from_slice(obj5_body);
    let objstm_comp = zlib_compress(&objstm_plain);

    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n");
    let off2 = out.len();
    out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n");
    let off4 = out.len();
    out.extend_from_slice(
        format!(
            "4 0 obj\n<< /Type /ObjStm /N 2 /First {first_off} /Filter /FlateDecode /Length {} >>\nstream\n",
            objstm_comp.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&objstm_comp);
    out.extend_from_slice(b"\nendstream\nendobj\n");
    let off6 = out.len();
    out.extend_from_slice(b"6 0 obj\n(SecretIndirectAuthor)\nendobj\n");

    let xref_off = out.len();
    let mut xrows = Vec::new();
    let push_row = |buf: &mut Vec<u8>, t: u8, f2: u32, f3: u16| {
        buf.push(t);
        buf.extend_from_slice(&f2.to_be_bytes());
        buf.extend_from_slice(&f3.to_be_bytes());
    };
    push_row(&mut xrows, 0, 0, 65535);
    push_row(&mut xrows, 2, 4, 0); // obj 1 in ObjStm 4 idx 0
    push_row(&mut xrows, 1, off2 as u32, 0);
    push_row(&mut xrows, 0, 0, 65535); // obj 3 unused
    push_row(&mut xrows, 1, off4 as u32, 0);
    push_row(&mut xrows, 2, 4, 1); // obj 5 in ObjStm 4 idx 1 (/Info)
    push_row(&mut xrows, 1, off6 as u32, 0);
    let xzlib = zlib_compress(&xrows);
    out.extend_from_slice(
        format!(
            "7 0 obj\n<< /Type /XRef /Size 8 /W [1 4 2] /Root 1 0 R /Info 5 0 R /Filter /FlateDecode /Length {} >>\nstream\n",
            xzlib.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&xzlib);
    out.extend_from_slice(
        format!("\nendstream\nendobj\nstartxref\n{xref_off}\n%%EOF\n").as_bytes(),
    );
    write_bytes(&pdf15, &out);

    let before = inspect_file_metadata(&pdf15).expect("inspect objstm info");
    assert!(
        before
            .findings
            .iter()
            .any(|f| f.key == "PDF /Author" && f.summary.contains("SecretIndirectAuthor")),
        "must detect indirect /Author in compressed /ObjStm /Info: {:?}",
        before.findings
    );

    let scrubbed = scrub_file_metadata(&pdf15, false).expect("scrub objstm info");
    assert!(scrubbed.scrubbed);

    let after = inspect_file_metadata(&pdf15).expect("re-inspect scrubbed objstm");
    assert!(
        after.findings.is_empty(),
        "all metadata findings must be gone after scrub: {:?}",
        after.findings
    );
    let raw_bytes = fs::read(&pdf15).expect("read scrubbed bytes");
    assert!(
        !raw_bytes
            .windows(b"SecretIndirectAuthor".len())
            .any(|w| w == b"SecretIndirectAuthor"),
        "raw file must not contain plaintext leaked indirect /Author"
    );
}

#[test]
fn cln07_cln09_wipe_free_space_and_external_volume_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let wipe_dir = tmp.path().join("wipe");
    fs::create_dir_all(&wipe_dir).expect("mkdir wipe");
    let cancel = CancellationToken::new();

    let report = wipe_free_space(
        &WipeFreeSpaceOptions {
            target_dir: wipe_dir.clone(),
            max_bytes: Some(64 * 1024),
            reserve_free_bytes: 0,
            zero_fill: true,
            dry_run: false,
        },
        &cancel,
    )
    .expect("wipe free space");
    assert!(report.cleaned_up_temp_file);
    assert_eq!(
        fs::read_dir(&wipe_dir)
            .expect("readdir")
            .filter_map(Result::ok)
            .filter(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with(".broomie-wipe-"))
            .count(),
        0
    );

    // CLN-09: external volume guards reject UNC & Windows system dirs
    assert!(matches!(
        scan_external_volume(Path::new(r"\\server\share"), &cancel),
        Err(CleanerError::InvalidTarget(_))
    ));
    assert!(matches!(
        scan_external_volume(Path::new(r"C:\Windows"), &cancel),
        Err(CleanerError::InvalidTarget(_))
    ));

    let ext_vol = tmp.path().join("usb_drive");
    write_bytes(&ext_vol.join(".DS_Store"), b"ds");
    write_bytes(&ext_vol.join("Thumbs.db"), b"thumbs");
    let ext_items = scan_external_volume(&ext_vol, &cancel).expect("scan external vol");
    assert_eq!(ext_items.len(), 2);
}

#[tokio::test]
async fn cln08_cln10_cln21_browser_sw_macos_trash_localized_and_gecko_partition_key() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let cancel = CancellationToken::new();
    let inspector = MockProcessBackend::default();

    // CLN-08: JSON metadata.json origin protection + protobuf delimiter-safe matching + no Safari bare ServiceWorkers
    let chrome_cs = home.join(".config/google-chrome/Default/Service Worker/CacheStorage");
    write_bytes(
        &chrome_cs.join("json_protected/metadata.json"),
        br#"{"origin":"https://docs.google.com"}"#,
    );
    write_bytes(&chrome_cs.join("json_protected/blob.bin"), b"docs-data");
    write_bytes(
        &chrome_cs.join("pb_protected/index.txt"),
        b"\x0a\x12https://notion.so/\x12\x02v1",
    );
    write_bytes(&chrome_cs.join("pb_protected/blob.bin"), b"notion-data");
    write_bytes(
        &chrome_cs.join("ad_cleanable/metadata.json"),
        br#"{"origin":"https://ads.example.net"}"#,
    );
    write_bytes(&chrome_cs.join("ad_cleanable/blob.bin"), b"ad-data");

    let linux_prof = fake_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let ctx = ScanContext {
        profile: &linux_prof,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let sw_items = ServiceWorkerCacheCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("sw scan");
    assert!(!sw_items.iter().any(|i| i.path.ends_with("json_protected")));
    assert!(!sw_items.iter().any(|i| i.path.ends_with("pb_protected")));
    assert!(sw_items.iter().any(|i| i.path.ends_with("ad_cleanable")));

    let rules = load_rules(&paths).expect("load rules");
    for rule in &rules {
        for t in &rule.targets {
            for tmpl in &t.paths {
                assert!(
                    !tmpl.ends_with("Safari/ServiceWorkers"),
                    "rule {} must not have bare Safari ServiceWorkers template '{tmpl}'",
                    rule.id
                );
            }
        }
    }

    // CLN-10: macOS Trash clear command preserves `.localized`
    let mac_prof = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    let mac_ctx = ScanContext {
        profile: &mac_prof,
        ..ctx
    };
    write_bytes(&home.join(".Trash/deleted.txt"), b"trash");
    let common_items = CommonSystemCleaner
        .scan(&mac_ctx, &cancel)
        .await
        .expect("common scan");
    let trash_cand = common_items
        .iter()
        .find(|c| c.path.ends_with(".Trash"))
        .expect("trash candidate");
    let CleanMethod::CliCommand { args, .. } = &trash_cand.method else {
        panic!(
            "expected CliCommand for macOS Trash, got {:?}",
            trash_cand.method
        );
    };
    let cmdline = args.join(" ");
    assert!(
        cmdline.contains(".localized"),
        "Trash cleanup script must preserve .localized: {cmdline}"
    );

    // CLN-21: Firefox storage partitionKey origin parsing attributes base & top-level site cleanly
    write_bytes(
        &home.join(".mozilla/firefox/abcd.default-release/storage/default/https+++example.org^partitionKey=%28https%2Ctracker.net%29/idb/db.sqlite"),
        b"gecko-idb",
    );
    let domains = inspect_browser_domain_storage(&paths, &[]);
    assert!(
        domains.iter().any(|d| d.domain == "example.org"),
        "expected parsed domain example.org from Gecko partitionKey storage, got {:?}",
        domains.iter().map(|d| &d.domain).collect::<Vec<_>>()
    );
    assert!(
        !domains
            .iter()
            .any(|d| d.domain.contains("partitionKey") || d.domain.contains('%')),
        "domain list must not leak raw unparsed partitionKey suffix"
    );
}

#[tokio::test]
async fn cln11_cln17_cln18_agent_storage_sqlite_sidecars_and_huggingface_regular_snapshot() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let cancel = CancellationToken::new();
    let inspector = MockProcessBackend::default();
    let prof = fake_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let ctx = ScanContext {
        profile: &prof,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };

    // CLN-11: Claude plugin >256 versions fails closed; missing `/Volumes/...` does not emit orphan
    let claude_plugins = home.join(".claude/plugins/cache/mkt/big-plugin");
    for i in 0..270 {
        write_bytes(&claude_plugins.join(format!("v1.0.{i}/file.js")), b"x");
    }
    let orphan_ws = home.join(".config/Cursor/User/workspaceStorage/dead1111");
    write_bytes(
        &orphan_ws.join("workspace.json"),
        br#"{"folder":"file:///Volumes/UnmountedExternalSSD/Project"}"#,
    );
    write_bytes(&orphan_ws.join("state.vscdb"), b"SQLite format 3\0ws");

    // Zero-freelist Codex `logs_1.sqlite` > 250 MiB must STILL emit TRACE advisory (CLN-11 / CLN-18)
    let codex_log = home.join(".codex/logs_1.sqlite");
    create_zero_freelist_sqlite(&codex_log);
    fs::OpenOptions::new()
        .write(true)
        .open(&codex_log)
        .expect("open codex logs")
        .set_len(260 * 1024 * 1024)
        .expect("extend codex logs");

    // CLN-18: zero-freelist vs real-freelist SQLite; symlinked `-wal` refused; downloads atomic prune
    let zero_db = home.join(".config/google-chrome/Default/History");
    create_zero_freelist_sqlite(&zero_db);
    let real_vscode_db = home.join(".config/Code/User/globalStorage/state.vscdb");
    create_freelist_sqlite(&real_vscode_db);

    let zero_kiro_db = home.join(".kiro/db.sqlite");
    create_zero_freelist_sqlite(&zero_kiro_db);
    let real_opencode_db = home.join(".local/share/opencode/opencode.db");
    create_freelist_sqlite(&real_opencode_db);

    let report = broomie_cleaners::scan_agent_storage_with_inspector(&paths, &inspector, &cancel);
    assert!(
        report.advisories.iter().any(|a| a.contains("250 MiB")),
        "Codex logs_ TRACE advisory must still fire when freelist is 0"
    );
    let agent_items = AgentStorageCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("agent storage scan");
    assert!(
        !agent_items.iter().any(|i| i.path == orphan_ws),
        "unmounted /Volumes/ workspaceStorage must not be classified as orphaned"
    );
    assert!(
        !agent_items
            .iter()
            .any(|i| i.path.to_string_lossy().contains(".aws/amazonq"))
    );

    let vac_items = SqliteVacuumCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("sqlite vacuum scan");
    assert!(
        !vac_items.iter().any(|i| i.path == zero_db),
        "0-freelist History DB must not be surfaced as SqliteVacuum target"
    );
    assert!(
        vac_items.iter().any(|i| i.path == real_vscode_db),
        "freelist > 0 VS Code state.vscdb must be surfaced by SqliteVacuumCleaner"
    );
    let priv_items = BrowserPrivacyCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("browser privacy scan");
    assert!(
        !priv_items
            .iter()
            .any(|i| i.path == zero_db && matches!(i.method, CleanMethod::SqliteVacuum)),
        "0-freelist History DB must never emit SqliteVacuum in BrowserPrivacyCleaner"
    );
    let agent_all =
        broomie_cleaners::agent_storage_to_clean_items_with_inspector(&report, &inspector);
    assert!(agent_all.iter().any(|i| i.path == real_opencode_db));
    assert!(!agent_all.iter().any(|i| i.path == zero_kiro_db));

    // Symlinked `-wal` sidecar must fail closed in execute_sqlite_vacuum
    #[cfg(unix)]
    {
        let sidecar_db = tmp.path().join("sidecar.sqlite");
        create_freelist_sqlite(&sidecar_db);
        let outside = tmp.path().join("outside-wal");
        write_bytes(&outside, b"victim");
        let wal = PathBuf::from(format!("{}-wal", sidecar_db.display()));
        std::os::unix::fs::symlink(&outside, &wal).expect("symlink wal");
        let err = execute_sqlite_vacuum(&sidecar_db).expect_err("symlinked -wal must fail");
        assert!(
            matches!(&err, CleanerError::Io(io_err) if io_err.kind() == std::io::ErrorKind::InvalidInput)
                || matches!(&err, CleanerError::InvalidTarget(_)),
            "expected InvalidInput/InvalidTarget error for symlinked -wal, got {err:?}"
        );
        assert_eq!(fs::read(&outside).expect("read victim"), b"victim");
    }

    // Chromium `downloads` + `downloads_url_chains` atomic domain prune
    let hist_db = tmp.path().join("chrome_hist.sqlite");
    {
        let conn = Connection::open(&hist_db).expect("open chrome hist");
        conn.execute_batch(
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
             CREATE TABLE downloads (id INTEGER PRIMARY KEY, tab_url TEXT, current_path TEXT);
             CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);",
        )
        .expect("schema");
        conn.execute(
            "INSERT INTO urls (id, url, title) VALUES (1, 'https://tracker.net/dl', 'T'), (2, 'https://github.com/rel', 'G')",
            [],
        )
        .expect("insert urls");
        conn.execute(
            "INSERT INTO downloads (id, tab_url, current_path) VALUES (1, 'https://tracker.net/dl', '/tmp/a'), (2, 'https://github.com/rel', '/tmp/b')",
            [],
        )
        .expect("insert dl");
        conn.execute(
            "INSERT INTO downloads_url_chains (id, chain_index, url) VALUES (1, 0, 'https://tracker.net/dl'), (2, 0, 'https://github.com/rel')",
            [],
        )
        .expect("insert dl chain");
    }
    execute_sqlite_domain_prune(&hist_db, &["urls".to_string()], &["github.com".to_string()])
        .expect("prune downloads");
    let conn = Connection::open(&hist_db).expect("reopen");
    let dl_left: i64 = conn
        .query_row("SELECT COUNT(*) FROM downloads", [], |r| r.get(0))
        .expect("count dl");
    let chain_left: i64 = conn
        .query_row("SELECT COUNT(*) FROM downloads_url_chains", [], |r| {
            r.get(0)
        })
        .expect("count chains");
    assert_eq!(dl_left, 1);
    assert_eq!(chain_left, 1);

    // CLN-17: HuggingFace snapshot using regular files (not symlinks) must NOT orphan-flag blobs
    let hf_hub = home.join(".cache/huggingface/hub");
    let model_dir = hf_hub.join("models--acme--regular");
    write_bytes(&model_dir.join("blobs/deadbeef"), b"blob-bytes");
    write_bytes(
        &model_dir.join("snapshots/rev1/model.safetensors"),
        b"weights",
    );
    let roots = AiModelRoots {
        huggingface_hub_dirs: vec![hf_hub],
        ..Default::default()
    };
    let ai_inv = scan_ai_models_with_roots(&roots, &cancel);
    assert!(
        ai_inv.orphan_blobs.is_empty(),
        "regular-file HF snapshot must not misclassify blobs/ as orphaned: {:?}",
        ai_inv.orphan_blobs
    );
}

#[tokio::test]
async fn cln12_cln13_cln15_cln16_cln20_cln24_dev_toolchain_and_vm_regressions() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let cancel = CancellationToken::new();

    // CLN-12: Git worktree leading-`-` branch blocked, `--` used, CoW symlink escape skipped
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    run_git(&repo, &["init", "-b", "main"]);
    write_bytes(&repo.join("README.md"), b"init");
    run_git(&repo, &["add", "README.md"]);
    run_git(&repo, &["commit", "-m", "init"]);

    let bad_plan = create_agent_worktree_plan(&AgentWorktreeCreateRequest {
        repo_root: repo.clone(),
        branch: "--orphan".to_string(),
        target_path: None,
        base_ref: None,
        create_branch: true,
        cow_seed_dependencies: false,
    });
    assert!(bad_plan.blocked_reason.is_some());

    let wt_ok = tmp.path().join("wt-good");
    let plan = create_agent_worktree_plan(&AgentWorktreeCreateRequest {
        repo_root: repo.clone(),
        branch: "feat/safe".to_string(),
        target_path: Some(wt_ok.clone()),
        base_ref: Some("main".to_string()),
        create_branch: true,
        cow_seed_dependencies: false,
    });
    let outcome = execute_create_agent_worktree(&plan).expect("create worktree");
    assert!(outcome.succeeded);
    write_bytes(&wt_ok.join("ahead.txt"), b"unmerged");
    run_git(&wt_ok, &["add", "ahead.txt"]);
    run_git(&wt_ok, &["commit", "-m", "unmerged commit"]);

    let prune_plan = prune_stale_agent_worktrees_plan(&repo, &[], &cancel);
    let wt_decision = prune_plan
        .candidates
        .iter()
        .find(|d| !d.worktree.is_primary_worktree())
        .expect("worktree decision");
    assert!(
        !wt_decision.prune_eligible,
        "worktree with unmerged commit must be protected against prune"
    );

    // CLN-13: rustup directory override string parsing + active .cargo-lock safety
    let toolchains = parse_rustup_toolchain_list(
        "stable-x86_64-unknown-linux-gnu (default)\nnightly-x86_64-unknown-linux-gnu (active, directory override for '/tmp/proj')\n",
        None,
    );
    assert_eq!(toolchains.len(), 2);
    assert!(toolchains[1].is_active);
    assert_eq!(toolchains[1].name, "nightly-x86_64-unknown-linux-gnu");

    let cargo_proj = tmp.path().join("rust-proj");
    write_bytes(
        &cargo_proj.join("Cargo.toml"),
        b"[package]\nname=\"p\"\nversion=\"0.1.0\"",
    );
    write_bytes(
        &cargo_proj.join("target/debug/deps/libstale-deadbeef.rlib"),
        b"rlib",
    );
    let lock_f = File::create(cargo_proj.join("target/.cargo-lock")).expect("create lock");
    lock_f.lock().expect("lock exclusive");
    let installed = vec![InstalledRustToolchain {
        name: "stable-x86_64-unknown-linux-gnu".to_string(),
        sysroot: None,
        is_default: true,
        is_active: true,
        rustc_version: None,
        commit_hash: None,
        known_fingerprints: vec![123],
    }];
    assert!(
        scan_cargo_sweep_uninstalled_toolchains(&cargo_proj, &installed, &cancel)
            .expect("locked scan")
            .is_none()
    );
    drop(lock_f);

    // CLN-15: VM compaction honest zero reclaimable estimate + raw Lima format + OrbStack command order
    write_bytes(&home.join(".orbstack/data/disk.img"), b"orb-raw");
    write_bytes(&home.join(".lima/it's/lima.yaml"), b"cpus: 2");
    write_bytes(&home.join(".lima/it's/diffdisk"), b"lima-raw");
    let vm_inv = scan_vm_disk_inventory(&paths);
    assert!(
        vm_inv
            .disks
            .iter()
            .all(|d| d.reclaimable_estimate_bytes == 0)
    );
    let orb = vm_inv
        .disks
        .iter()
        .find(|d| d.path == home.join(".orbstack/data/disk.img"))
        .expect("orbstack disk");
    let prune_idx = orb
        .compaction_plan
        .commands
        .iter()
        .position(|c| c.contains("docker system prune"))
        .expect("orb docker system prune");
    let stop_idx = orb
        .compaction_plan
        .commands
        .iter()
        .position(|c| c.contains("orb stop"))
        .expect("orb stop");
    assert!(
        prune_idx < stop_idx,
        "OrbStack must prune container layers while running BEFORE orb stop"
    );

    // CLN-16: Buildx parser skips node rows & remote drivers; Docker df doesn't triple-count shared
    let bx_out = "\
desktop-linux *       docker             running
remote-builder        remote             running   tcp://10.0.0.2:2376
local-box             docker-container   inactive
  \\_ local-box0       unix:///var/run/docker.sock   inactive
";
    assert_eq!(parse_inactive_buildx_builders(bx_out), vec!["local-box"]);
    let d_items = build_docker_items(&DockerDfBreakdown {
        images_bytes: 1000,
        containers_bytes: 200,
        volumes_bytes: 300,
        build_cache_bytes: 400,
        other_bytes: 50,
    });
    assert!(d_items.iter().any(|i| i.size_bytes == 1000));
    assert!(
        !d_items
            .iter()
            .any(|i| i.cleaner_id.ends_with(".all_summary"))
    );

    // CLN-20: Simulator named "Unavailable Test" when availability=(available) is STILL available,
    //         and empty Previews/Simulator Devices doesn't shadow Previews dir
    let tricky_plist = r#"<plist><dict>
        <key>UDID</key><string>U1</string>
        <key>name</key><string>Unavailable Device Model</string>
        <key>availability</key><string>(available)</string>
        <key>availabilityError</key><string></string>
        <key>state</key><integer>1</integer>
        <key>isDeleted</key><false/>
    </dict></plist>"#;
    let parsed_sim = parse_simulator_device_plist(tricky_plist).expect("parse sim");
    assert_eq!(
        parsed_sim,
        SimulatorDeviceInfo {
            name: "Unavailable Device Model".to_string(),
            udid: "U1".to_string(),
            is_shutdown: true,
            is_deleted: false,
        }
    );

    let previews_root = home.join("Library/Developer/Xcode/UserData/Previews");
    fs::create_dir_all(previews_root.join("Simulator Devices")).expect("mkdir empty sim devices");
    write_bytes(&previews_root.join("Cache/preview.bin"), b"preview-bytes");
    let xcode_inv = scan_xcode_inventory(&paths, &cancel);
    let xcode_items = xcode_inventory_to_clean_items(&xcode_inv);
    assert!(xcode_items.iter().any(|i| i.path == previews_root));

    // CLN-24: OtherLangsDevCleaner per-target guards (nix-daemon doesn't block Composer)
    //         and HomeProjectScanner fail-closed >256 entries recency check
    write_bytes(&home.join(".cache/composer/files/pkg.zip"), b"comp");
    let nix_busy =
        MockProcessBackend::new(vec![make_proc(9001, "nix-daemon", vec!["nix-daemon"])], 1);
    let linux_prof = fake_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let other_ctx = ScanContext {
        profile: &linux_prof,
        paths: &paths,
        inspector: &nix_busy,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let other_items = OtherLangsDevCleaner
        .scan(&other_ctx, &cancel)
        .await
        .expect("other langs scan");
    let comp = other_items
        .iter()
        .find(|i| i.path == home.join(".cache/composer"))
        .expect("composer item");
    assert!(
        comp.active_pids.is_empty(),
        "nix-daemon must not block unrelated Composer cache item"
    );

    // Project with >256 entries whose Cargo.toml mtime is old: fails closed (not selected_by_default)
    let big_proj = home.join("projects/many-files");
    write_bytes(
        &big_proj.join("Cargo.toml"),
        b"[package]\nname=\"m\"\nversion=\"0.1.0\"",
    );
    set_age_days(&big_proj.join("Cargo.toml"), 60);
    for idx in 0..270 {
        let src = big_proj.join(format!("src/f{idx}.rs"));
        write_bytes(&src, b"pub fn x() {}");
        set_age_days(&src, 60);
    }
    write_bytes(&big_proj.join("target/debug/libm.rlib"), b"target-bytes");
    set_age_days(&big_proj.join("target/debug/libm.rlib"), 60);
    let idle = MockProcessBackend::default();
    let proj_ctx = ScanContext {
        profile: &linux_prof,
        paths: &paths,
        inspector: &idle,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: None,
    };
    let proj_items = HomeProjectScanner::with_root(home.join("projects"))
        .scan(&proj_ctx, &cancel)
        .await
        .expect("project scan");
    if let Some(target_item) = proj_items
        .iter()
        .find(|i| i.path == big_proj.join("target"))
    {
        assert!(
            !target_item.selected_by_default,
            "project exceeding recency entry cap must fail closed rather than auto-select"
        );
    }
}
