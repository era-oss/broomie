#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashSet;
use std::fs::{self, File, FileTimes};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use broomie_cleaners::dev::mise::{
    collect_heuristic_prunable_mise_installs, parse_mise_ls_prunable_json,
    parse_mise_prune_dry_run_output,
};
use broomie_cleaners::dev::{GoDevCleaner, MiseDevCleaner, NodeDevCleaner, OtherLangsDevCleaner};
use broomie_cleaners::fs_util::is_protected_cleaner_target;
use broomie_cleaners::system::linux::{
    build_linux_coredump_candidate, collect_linux_candidates_with_paccache, measure_coredump_files,
};
use broomie_cleaners::system::macos::should_skip_macos_library_cache;
use broomie_cleaners::system::{
    CommonSystemCleaner, LinuxSystemCleaner, should_skip_xdg_user_cache,
};
use broomie_cleaners::{
    ANTIGRAVITY_CLI_SCRATCH_STALE_HOURS, AgentStorageCleaner, CleanMethod, CleanerModule,
    CleanerRegistry, HomeProjectScanner, RiskLevel, RuleCleaner, RuleDefinition, ScanContext,
    ScanFilter, agent_storage_to_clean_items, agent_storage_to_clean_items_with_inspector,
    scan_agent_storage_with_inspector,
};
use broomie_platform::{
    ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PackageManager, PlatformProfile,
    PrivilegeLevel, ProcessInfo, ProcessStatus, StandardPaths,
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
        hostname: "workstation-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: vec![PackageManager::Pacman],
        toolchains: Vec::new(),
        elevation_tools,
    }
}

fn make_proc(
    pid: u32,
    name: &str,
    cmd: Vec<&str>,
    exe: Option<&Path>,
    cwd: Option<&Path>,
) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: cmd.into_iter().map(str::to_string).collect(),
        exe: exe.map(Path::to_path_buf),
        cwd: cwd.map(Path::to_path_buf),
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

fn set_mtime(path: &Path, target: SystemTime) {
    #[cfg(unix)]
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
        assert!(status.success(), "touch -t failed for {}", path.display());
        return;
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
        file.set_times(FileTimes::new().set_modified(target))
            .expect("set_times");
    }

    #[cfg(not(windows))]
    {
        let file = File::options().write(true).open(path).expect("open file");
        file.set_times(FileTimes::new().set_modified(target))
            .expect("set_times");
    }
}

fn set_tree_age(root: &Path, age: Duration) {
    let target = SystemTime::now() - age;
    let mut stack = vec![root.to_path_buf()];
    let mut paths = Vec::new();
    while let Some(dir) = stack.pop() {
        paths.push(dir.clone());
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    paths.push(p);
                }
            }
        }
    }
    for p in paths.into_iter().rev() {
        set_mtime(&p, target);
    }
}

#[tokio::test]
async fn project_build_caches_zig_moon_nx_turbo_and_source_guardrails() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. Zig cache inside non-build.zig repo (e.g. `passiontech-concourse-ci/.zig-cache/o/`)
    let zig_cc_repo = root.join("work/passiontech-concourse-ci");
    write_bytes(&zig_cc_repo.join("go.mod"), b"module ci\n");
    write_bytes(&zig_cc_repo.join("main.go"), b"package main\n");
    write_bytes(&zig_cc_repo.join(".zig-cache/o/abc123/obj.o"), b"zig-obj");
    write_bytes(&zig_cc_repo.join(".git/HEAD"), b"ref: refs/heads/main\n");

    // 2. Standard Zig project with build.zig
    let zig_std = root.join("work/zig-std");
    write_bytes(
        &zig_std.join("build.zig"),
        b"const std = @import(\"std\");\n",
    );
    write_bytes(&zig_std.join(".zig-cache/custom.bin"), b"zig-cache");
    write_bytes(&zig_std.join("zig-out/bin/app"), b"zig-out");

    // 3. Moonrepo cache without package.json
    let moon_repo = root.join("work/moon-polyglot");
    write_bytes(&moon_repo.join(".moon/workspace.yml"), b"projects: []\n");
    write_bytes(&moon_repo.join(".moon/cache/outputs/a.tar.gz"), b"moon");

    // 4. Nx monorepo with BOTH `.nx/cache` and `.nx/workspace-data`
    let nx_repo = root.join("work/nx-monorepo");
    write_bytes(&nx_repo.join("nx.json"), b"{}\n");
    write_bytes(&nx_repo.join("package.json"), b"{\"name\":\"nx-repo\"}\n");
    write_bytes(&nx_repo.join(".nx/cache/123.hash"), b"nx-cache");
    write_bytes(
        &nx_repo.join(".nx/workspace-data/project-graph.json"),
        b"nx-ws",
    );

    // 5. Turborepo with turbo.json (no package.json in root); config.json/cookies must be preserved
    let turbo_repo = root.join("work/turbo-polyglot");
    write_bytes(&turbo_repo.join("turbo.json"), b"{}\n");
    write_bytes(
        &turbo_repo.join(".turbo/config.json"),
        b"{\"teamId\":\"t\"}\n",
    );
    write_bytes(&turbo_repo.join(".turbo/cookies"), b"cookie");
    write_bytes(&turbo_repo.join(".turbo/cache/hash.tar.zst"), b"turbo");

    let turbo_config_only = root.join("work/turbo-config-only");
    write_bytes(&turbo_config_only.join("package.json"), b"{}\n");
    write_bytes(
        &turbo_config_only.join(".turbo/config.json"),
        b"{\"teamId\":\"t\"}\n",
    );
    write_bytes(&turbo_config_only.join(".turbo/cookies"), b"cookie");

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::new(
        vec![make_proc(
            4201,
            "nx",
            vec!["nx", "build"],
            None,
            Some(&nx_repo),
        )],
        1,
    );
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
        .expect("project scan");

    let zig_cc_item = items
        .iter()
        .find(|i| i.path == zig_cc_repo.join(".zig-cache"))
        .expect("expected .zig-cache without build.zig");
    assert_eq!(zig_cc_item.risk, RiskLevel::Safe);

    let zig_std_cache = items
        .iter()
        .find(|i| i.path == zig_std.join(".zig-cache"))
        .expect("expected zig-std .zig-cache");
    assert_eq!(zig_std_cache.risk, RiskLevel::Safe);
    let zig_std_out = items
        .iter()
        .find(|i| i.path == zig_std.join("zig-out"))
        .expect("expected zig-std zig-out");
    assert_eq!(zig_std_out.risk, RiskLevel::Moderate);

    let moon_item = items
        .iter()
        .find(|i| i.path == moon_repo.join(".moon/cache"))
        .expect("expected .moon/cache");
    assert_eq!(moon_item.risk, RiskLevel::Safe);
    assert!(!items.iter().any(|i| i.path == moon_repo.join(".moon")));

    let nx_cache = items
        .iter()
        .find(|i| i.path == nx_repo.join(".nx/cache"))
        .expect("expected .nx/cache");
    assert_eq!(nx_cache.risk, RiskLevel::Safe);
    assert_eq!(nx_cache.active_pids, vec![4201]);
    assert!(!nx_cache.selected_by_default);

    let nx_ws = items
        .iter()
        .find(|i| i.path == nx_repo.join(".nx/workspace-data"))
        .expect("expected .nx/workspace-data");
    assert_eq!(nx_ws.risk, RiskLevel::Safe);
    assert_eq!(nx_ws.active_pids, vec![4201]);
    assert!(!items.iter().any(|i| i.path == nx_repo.join(".nx")));

    let turbo_cache = items
        .iter()
        .find(|i| i.path == turbo_repo.join(".turbo/cache"))
        .expect("expected .turbo/cache");
    assert_eq!(turbo_cache.risk, RiskLevel::Safe);
    assert!(!items.iter().any(|i| i.path == turbo_repo.join(".turbo")));
    assert!(
        !items
            .iter()
            .any(|i| i.path.starts_with(turbo_config_only.join(".turbo")))
    );

    // Guardrail: real .git and user source files are NEVER targeted
    assert!(
        !items
            .iter()
            .any(|i| i.path == zig_cc_repo.join(".git") || i.path == zig_cc_repo.join("main.go"))
    );
}

#[tokio::test]
async fn mise_cache_dry_run_parser_and_safe_heuristic_preserve_active_and_pinned() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());
    let installs_dir = root.join(".local/share/mise/installs");

    // 1. Parse `mise prune --dry-run` output (both ~/ and absolute paths, ignoring ~/.cache/mise)
    let dry_run_sample = format!(
        "mise node@20.0.0 is prunable: node is required at 20.19.5 by ~/src/app/mise.toml\n\
         mise node@20.0.0 [dryrun]  remove ~/.local/share/mise/installs/node/20.0.0, ~/.cache/mise/node/20.0.0\n\
         mise aqua:concourse/concourse-fly@8.3.3 [dryrun]  remove {}/aqua-concourse-concourse-fly/8.3.3\n",
        installs_dir.display()
    );
    let parsed_dry =
        parse_mise_prune_dry_run_output(&dry_run_sample, root, std::slice::from_ref(&installs_dir));
    assert_eq!(parsed_dry.len(), 2);
    assert_eq!(parsed_dry[0].tool_spec, "node@20.0.0");
    assert_eq!(parsed_dry[0].install_path, installs_dir.join("node/20.0.0"));
    assert_eq!(
        parsed_dry[1].tool_spec,
        "aqua:concourse/concourse-fly@8.3.3"
    );
    assert_eq!(
        parsed_dry[1].install_path,
        installs_dir.join("aqua-concourse-concourse-fly/8.3.3")
    );

    // 2. Parse `mise ls --prunable --json` output (skips active or uninstalled entries)
    let json_sample = serde_json::json!({
        "node": [
            {
                "version": "20.0.0",
                "install_path": installs_dir.join("node/20.0.0"),
                "installed": true,
                "active": false
            },
            {
                "version": "22.1.0",
                "install_path": installs_dir.join("node/22.1.0"),
                "installed": true,
                "active": true
            }
        ]
    })
    .to_string();
    let parsed_json =
        parse_mise_ls_prunable_json(&json_sample, std::slice::from_ref(&installs_dir));
    assert_eq!(parsed_json.len(), 1);
    assert_eq!(parsed_json[0].tool_spec, "node@20.0.0");

    // 3. Heuristic fixture under tempdir
    write_bytes(&root.join(".cache/mise/remote.json"), b"{}");
    write_bytes(&root.join(".local/share/mise/downloads/bun/bun.zip"), b"dl");

    // Single version tool -> MUST NEVER be flagged
    write_bytes(&installs_dir.join("age/1.3.2/bin/age"), b"age");

    // Multi-version tool (`bun`):
    // - 1.4.5 = newest/latest (preserved)
    // - 1.4.4 = `global` symlink target (preserved)
    // - 1.4.3 = pinned in tracked config (preserved)
    // - 1.4.1 = old, unreferenced, not running -> flagged Moderate
    for ver in ["1.4.1", "1.4.3", "1.4.4", "1.4.5"] {
        write_bytes(
            &installs_dir.join(format!("bun/{ver}/bin/bun")),
            format!("bun-{ver}").as_bytes(),
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("./1.4.5", installs_dir.join("bun/latest")).expect("symlink");
        std::os::unix::fs::symlink("./1.4.4", installs_dir.join("bun/global")).expect("symlink");
    }

    // Multi-version tool (`node`): 18.0.0 is actively running -> preserved; 16.0.0 -> flagged Moderate
    write_bytes(&installs_dir.join("node/16.0.0/bin/node"), b"node16");
    write_bytes(&installs_dir.join("node/18.0.0/bin/node"), b"node18");
    write_bytes(&installs_dir.join("node/22.0.0/bin/node"), b"node22");

    // Global & tracked config pinning `bun = "1.4.3"`
    write_bytes(
        &root.join(".config/mise/config.toml"),
        b"[tools]\nage = \"1.3.2\"\n",
    );
    let tracked_proj_toml = root.join("proj/mise.toml");
    write_bytes(&tracked_proj_toml, b"[tools]\nbun = \"1.4.3\"\n");
    #[cfg(unix)]
    {
        fs::create_dir_all(root.join(".local/state/mise/tracked-configs")).expect("mkdir tracked");
        std::os::unix::fs::symlink(
            &tracked_proj_toml,
            root.join(".local/state/mise/tracked-configs/abc123"),
        )
        .expect("symlink tracked");
    }

    let procs = vec![make_proc(
        7701,
        "node",
        vec![installs_dir.join("node/18.0.0/bin/node").to_str().unwrap()],
        Some(&installs_dir.join("node/18.0.0/bin/node")),
        None,
    )];

    let heuristic = collect_heuristic_prunable_mise_installs(
        &paths,
        std::slice::from_ref(&installs_dir),
        &procs,
    );
    let heur_paths: Vec<&Path> = heuristic.iter().map(|h| h.install_path.as_path()).collect();
    assert!(heur_paths.contains(&installs_dir.join("bun/1.4.1").as_path()));
    assert!(heur_paths.contains(&installs_dir.join("node/16.0.0").as_path()));
    assert!(!heur_paths.contains(&installs_dir.join("age/1.3.2").as_path()));
    assert!(!heur_paths.contains(&installs_dir.join("bun/1.4.5").as_path()));
    if cfg!(unix) {
        assert!(!heur_paths.contains(&installs_dir.join("bun/1.4.4").as_path()));
        assert!(!heur_paths.contains(&installs_dir.join("bun/1.4.3").as_path()));
    }
    assert!(!heur_paths.contains(&installs_dir.join("node/18.0.0").as_path()));
    assert!(!heur_paths.contains(&installs_dir.join("node/22.0.0").as_path()));

    // End-to-end MiseDevCleaner::scan on isolated tempdir
    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::new(procs, 1);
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
    let items = MiseDevCleaner
        .scan(&ctx, &CancellationToken::new())
        .await
        .expect("mise scan");
    assert!(
        items
            .iter()
            .any(|i| i.path == root.join(".cache/mise") && i.risk == RiskLevel::Safe)
    );
    assert!(
        items.iter().any(
            |i| i.path == root.join(".local/share/mise/downloads") && i.risk == RiskLevel::Safe
        )
    );
    let bun_old = items
        .iter()
        .find(|i| i.path == installs_dir.join("bun/1.4.1"))
        .expect("old bun version item");
    assert_eq!(bun_old.risk, RiskLevel::Moderate);
    assert!(!bun_old.selected_by_default);
    assert!(bun_old.size_bytes > 0);
}

#[tokio::test]
async fn workstation_dev_caches_and_zero_user_cache_overlap() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    write_bytes(&root.join(".cache/.bun/install/cache/pkg.tgz"), b"dot-bun");
    write_bytes(&root.join(".bun/install/cache/pkg2.tgz"), b"home-bun");
    write_bytes(&root.join(".cache/trivy/db/trivy.db"), b"trivy-db");
    write_bytes(
        &root.join(".cache/puppeteer/chrome/linux-130/chrome"),
        b"puppeteer",
    );
    write_bytes(
        &root.join(".cache/ms-playwright/chromium-1140/chrome"),
        b"playwright",
    );
    write_bytes(&root.join(".cache/golangci-lint/v2/cache.db"), b"lint");
    write_bytes(&root.join(".cache/copilot/cache.bin"), b"copilot");
    write_bytes(&root.join(".cache/zig/p/pkg.tar.gz"), b"zig");
    write_bytes(&root.join(".cache/mise/metadata.json"), b"mise");
    write_bytes(&root.join(".cache/tracker3/meta.db"), b"tracker");
    write_bytes(&root.join(".cache/unowned-viewer/tiles.bin"), b"custom");

    // Verify skip lists on both Linux XDG and macOS Library/Caches
    for name in [
        ".bun",
        "bun",
        "trivy",
        "puppeteer",
        "ms-playwright",
        "golangci-lint",
        "copilot",
        "mise",
        "zig",
        "nx",
        "turbo",
        "tracker3",
    ] {
        assert!(
            should_skip_xdg_user_cache(name),
            "XDG_SKIPPED_CACHE_NAMES must skip {name}"
        );
    }
    for name in [
        "puppeteer",
        "trivy",
        "nx",
        "bun",
        "pnpm",
        "golangci-lint",
        "copilot",
        "mise",
    ] {
        assert!(
            should_skip_macos_library_cache(name),
            "MACOS_SKIPPED_CACHE_NAMES must skip {name}"
        );
    }

    // Empty toolchains profile must STILL find .bun, trivy, puppeteer, ms-playwright, golangci-lint, zig
    let profile = fake_profile(OsKind::Linux(LinuxDistro::Omarchy));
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

    let node_items = NodeDevCleaner.scan(&ctx, &cancel).await.expect("node scan");
    assert!(
        node_items
            .iter()
            .any(|i| i.path == root.join(".cache/.bun/install/cache") && i.risk == RiskLevel::Safe)
    );
    assert!(
        node_items
            .iter()
            .any(|i| i.path == root.join(".bun/install/cache") && i.risk == RiskLevel::Safe)
    );
    assert!(
        node_items
            .iter()
            .any(|i| i.path == root.join(".cache/puppeteer") && i.risk == RiskLevel::Moderate)
    );
    assert!(
        node_items
            .iter()
            .any(|i| i.path == root.join(".cache/ms-playwright") && i.risk == RiskLevel::Moderate)
    );

    let go_items = GoDevCleaner.scan(&ctx, &cancel).await.expect("go scan");
    assert!(
        go_items
            .iter()
            .any(|i| i.path == root.join(".cache/golangci-lint") && i.risk == RiskLevel::Safe)
    );

    let other_items = OtherLangsDevCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("other_langs scan");
    assert!(
        other_items
            .iter()
            .any(|i| i.path == root.join(".cache/trivy") && i.risk == RiskLevel::Safe)
    );
    assert!(
        other_items
            .iter()
            .any(|i| i.path == root.join(".cache/zig") && i.risk == RiskLevel::Safe)
    );

    // Full registry scan: verify ZERO duplicate FileDelete paths across all cleaners and UserCache!
    let registry = CleanerRegistry::with_builtins(&paths).expect("registry");
    let all_items = registry
        .scan_all(&ctx, &ScanFilter::default(), &cancel)
        .await
        .expect("scan_all");

    let mut seen_file_delete: HashSet<&Path> = HashSet::new();
    for item in &all_items {
        if matches!(item.method, CleanMethod::FileDelete) {
            assert!(
                seen_file_delete.insert(item.path.as_path()),
                "duplicate FileDelete path emitted: {} ({})",
                item.path.display(),
                item.cleaner_id
            );
        }
    }

    let common_items = CommonSystemCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("common scan");
    assert!(
        common_items
            .iter()
            .any(|i| i.path == root.join(".cache/unowned-viewer"))
    );
    for owned in [
        ".cache/.bun",
        ".cache/.bun/install/cache",
        ".cache/trivy",
        ".cache/puppeteer",
        ".cache/ms-playwright",
        ".cache/golangci-lint",
        ".cache/copilot",
        ".cache/mise",
        ".cache/zig",
        ".cache/tracker3",
    ] {
        assert!(
            !common_items.iter().any(|i| i.path == root.join(owned)),
            "CommonSystemCleaner must not duplicate {owned}"
        );
    }

    // Verify ownership in full scan
    assert!(
        all_items
            .iter()
            .any(|i| i.path == root.join(".cache/copilot") && i.cleaner_id == "agent.copilot")
    );
    assert!(
        all_items
            .iter()
            .any(|i| i.path == root.join(".cache/puppeteer") && i.cleaner_id == "dev.nodejs")
    );
    assert!(
        all_items
            .iter()
            .any(|i| i.path == root.join(".cache/trivy") && i.cleaner_id == "dev.other_langs")
    );
    #[cfg(target_os = "linux")]
    assert!(
        all_items
            .iter()
            .any(|i| i.path == root.join(".cache/tracker3") && i.cleaner_id == "system.linux")
    );
    #[cfg(not(target_os = "linux"))]
    {
        let linux_items = LinuxSystemCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("linux scan");
        assert!(
            linux_items
                .iter()
                .any(|i| i.path == root.join(".cache/tracker3") && i.cleaner_id == "system.linux")
        );
    }
}

#[tokio::test]
async fn ai_agent_scratch_and_devin_versions_enforce_strict_guardrails() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. Antigravity CLI brain/*/scratch (>24h stale vs <24h fresh vs nested <24h + protected files)
    let stale_conv = root.join(".gemini/antigravity-cli/brain/conv-stale");
    write_bytes(&stale_conv.join("scratch/tmp.py"), b"stale-scratch");
    write_bytes(&stale_conv.join("task.md"), b"# Keep task artifact");
    write_bytes(
        &stale_conv.join(".system_generated/logs/run.log"),
        b"keep-system",
    );
    set_tree_age(&stale_conv.join("scratch"), Duration::from_secs(30 * 3_600));

    let fresh_conv = root.join(".gemini/antigravity-cli/brain/conv-fresh");
    write_bytes(&fresh_conv.join("scratch/active.py"), b"active-scratch");
    set_tree_age(&fresh_conv.join("scratch"), Duration::from_secs(2 * 3_600));

    let nested_fresh_conv = root.join(".gemini/antigravity-cli/brain/conv-nested-fresh");
    write_bytes(
        &nested_fresh_conv.join("scratch/sub/recent.py"),
        b"recent-nested",
    );
    set_tree_age(
        &nested_fresh_conv.join("scratch"),
        Duration::from_secs(48 * 3_600),
    );
    set_mtime(
        &nested_fresh_conv.join("scratch/sub/recent.py"),
        SystemTime::now() - Duration::from_secs(600),
    );
    set_mtime(
        &nested_fresh_conv.join("scratch"),
        SystemTime::now() - Duration::from_secs(48 * 3_600),
    );

    write_bytes(
        &root.join(".gemini/antigravity-cli/conversations/conv1.pb"),
        b"keep-conv-db",
    );
    write_bytes(
        &root.join(".gemini/antigravity-cli/conversations/conv1.db"),
        b"SQLite format 3\0keep-conv-sqlite",
    );
    write_bytes(
        &stale_conv.join("implementation_plan.md"),
        b"# Keep implementation plan",
    );
    write_bytes(
        &root.join(".gemini/antigravity-cli/conversation_summaries.db"),
        b"SQLite format 3\0keep-summary-db",
    );

    // 2. Devin CLI `_versions` old versions vs `current`, active running version, `_update.lock`, `sessions.db`
    let devin_cli = root.join(".local/share/devin/cli");
    let devin_versions = devin_cli.join("_versions");
    write_bytes(&devin_versions.join("3000.14.30821/bin/devin"), b"old1");
    write_bytes(&devin_versions.join("3000.15.14/bin/devin"), b"old2");
    write_bytes(&devin_versions.join("3000.16.11/bin/devin"), b"running-old");
    write_bytes(&devin_versions.join("3000.16.16/bin/devin"), b"current-bin");
    write_bytes(&devin_versions.join("_update.lock"), b"lock");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("3000.16.16", devin_versions.join("current"))
            .expect("symlink current");
    }
    write_bytes(
        &devin_cli.join("sessions.db"),
        b"SQLite format 3\0critical-sessions",
    );

    // Ensure general cleaners still consider brain/*.md, conversations, devin/cli/sessions.db protected
    assert!(is_protected_cleaner_target(&stale_conv.join("task.md")));
    assert!(is_protected_cleaner_target(
        &root.join(".gemini/antigravity-cli/conversations/conv1.pb")
    ));
    assert!(is_protected_cleaner_target(&devin_cli.join("sessions.db")));
    const { assert!(ANTIGRAVITY_CLI_SCRATCH_STALE_HOURS == 24) };

    let cancel = CancellationToken::new();

    // Case A: Idle -> stale scratch & old Devin versions selected_by_default = true
    let idle = MockProcessBackend::default();
    let idle_report = scan_agent_storage_with_inspector(&paths, &idle, &cancel);
    let idle_items = agent_storage_to_clean_items_with_inspector(&idle_report, &idle);

    let scratch_item = idle_items
        .iter()
        .find(|i| i.path == stale_conv.join("scratch"))
        .expect("stale scratch item");
    assert_eq!(scratch_item.risk, RiskLevel::Safe);
    assert!(scratch_item.selected_by_default);
    assert_eq!(scratch_item.method, CleanMethod::FileDelete);
    assert_eq!(
        scratch_item.allowed_root.as_deref(),
        Some(stale_conv.as_path())
    );

    assert!(
        !idle_items
            .iter()
            .any(|i| i.path == fresh_conv.join("scratch")),
        "fresh (<24h) scratch must NEVER be scanned"
    );
    assert!(
        !idle_items
            .iter()
            .any(|i| i.path == nested_fresh_conv.join("scratch")),
        "scratch with nested recent (<24h) file must NEVER be scanned"
    );

    for forbidden in [
        stale_conv.join("task.md"),
        stale_conv.join("implementation_plan.md"),
        stale_conv.join(".system_generated"),
        root.join(".gemini/antigravity-cli/conversations"),
        root.join(".gemini/antigravity-cli/conversations/conv1.db"),
        root.join(".gemini/antigravity-cli/conversation_summaries.db"),
        devin_versions.join("3000.16.16"),
        devin_versions.join("_update.lock"),
        devin_versions.join("current"),
    ] {
        assert!(
            !idle_items
                .iter()
                .any(|i| i.path == forbidden || i.path.starts_with(&forbidden)),
            "protected path {} must NEVER be emitted",
            forbidden.display()
        );
    }

    // sessions.db must NEVER be emitted as FileDelete (only SqliteVacuum)
    if let Some(sess) = idle_items
        .iter()
        .find(|i| i.path == devin_cli.join("sessions.db"))
    {
        assert_eq!(sess.method, CleanMethod::SqliteVacuum);
    }

    for old_ver in ["3000.14.30821", "3000.15.14"] {
        let ver_item = idle_items
            .iter()
            .find(|i| i.path == devin_versions.join(old_ver))
            .unwrap_or_else(|| panic!("expected old Devin version {old_ver}"));
        assert_eq!(ver_item.risk, RiskLevel::Safe);
        assert!(ver_item.selected_by_default);
        assert_eq!(ver_item.method, CleanMethod::FileDelete);
        assert_eq!(
            ver_item.allowed_root.as_deref(),
            Some(devin_versions.as_path())
        );
    }

    // Case B: Running `agy` and `devin` (running binary from 3000.16.11)
    let busy = MockProcessBackend::new(
        vec![
            make_proc(9101, "agy", vec!["agy"], None, None),
            make_proc(
                9102,
                "devin",
                vec![
                    devin_versions
                        .join("3000.16.11/bin/devin")
                        .to_str()
                        .unwrap(),
                ],
                Some(&devin_versions.join("3000.16.11/bin/devin")),
                None,
            ),
        ],
        1,
    );
    let busy_items = agent_storage_to_clean_items_with_inspector(
        &scan_agent_storage_with_inspector(&paths, &busy, &cancel),
        &busy,
    );
    let busy_scratch = busy_items
        .iter()
        .find(|i| i.path == stale_conv.join("scratch"))
        .expect("busy scratch");
    assert_eq!(busy_scratch.active_pids, vec![9101]);
    assert!(!busy_scratch.selected_by_default);

    assert!(
        !busy_items
            .iter()
            .any(|i| i.path == devin_versions.join("3000.16.11")),
        "Devin version currently running via exe path must NEVER be targeted"
    );
    let busy_old_devin = busy_items
        .iter()
        .find(|i| i.path == devin_versions.join("3000.14.30821"))
        .expect("old devin under guard");
    assert_eq!(busy_old_devin.active_pids, vec![9102]);
    assert!(!busy_old_devin.selected_by_default);

    // Also verify through CleanerRegistry::scan_all (all categories)
    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &idle,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let mod_items = AgentStorageCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("agent storage cleaner scan");
    assert!(
        mod_items
            .iter()
            .any(|i| i.path == stale_conv.join("scratch"))
    );
    assert!(
        !mod_items
            .iter()
            .any(|i| i.path == stale_conv.join("implementation_plan.md")
                || i.path == root.join(".gemini/antigravity-cli/conversations/conv1.db"))
    );

    let reg_items = CleanerRegistry::with_builtins(&paths)
        .expect("registry")
        .scan_all(&ctx, &ScanFilter::default(), &cancel)
        .await
        .expect("registry scan");
    assert!(
        reg_items
            .iter()
            .any(|i| i.path == stale_conv.join("scratch") && i.cleaner_id == "ai.agent_storage")
    );
    assert!(
        reg_items
            .iter()
            .any(|i| i.path == devin_versions.join("3000.14.30821")
                && i.cleaner_id == "ai.agent_storage")
    );
    assert!(
        !reg_items
            .iter()
            .any(|i| i.path == stale_conv.join("task.md")
                || i.path == devin_cli.join("sessions.db") && i.method == CleanMethod::FileDelete)
    );
}

#[tokio::test]
async fn linux_system_coredump_tracker3_and_pacman_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. systemd-coredump fixture: only `core.*` regular files measured, dir itself preserved
    let coredump_dir = root.join("coredump");
    write_bytes(&coredump_dir.join("core.app.1000.zst"), b"core-dump-1");
    write_bytes(&coredump_dir.join("core.worker.2000.zst"), b"core-dump-22");
    write_bytes(&coredump_dir.join("README"), b"ignore-non-core-file");
    write_bytes(&coredump_dir.join("subdir/core.nested"), b"ignore-subdir");

    let cancel = CancellationToken::new();
    let (core_bytes, core_count) =
        measure_coredump_files(&coredump_dir, &cancel).expect("measure coredump");
    assert_eq!(core_count, 2);
    assert_eq!(
        core_bytes,
        (b"core-dump-1".len() + b"core-dump-22".len()) as u64
    );

    let user_profile = fake_profile(OsKind::Linux(LinuxDistro::Omarchy));
    let cand_user =
        build_linux_coredump_candidate(&user_profile, &coredump_dir).expect("coredump cand");
    assert_eq!(cand_user.risk, RiskLevel::Moderate);
    assert!(cand_user.requires_elevation.is_some());
    assert_eq!(
        cand_user.method,
        CleanMethod::CliCommand {
            program: "find".to_string(),
            args: vec![
                coredump_dir.to_string_lossy().into_owned(),
                "-mindepth".to_string(),
                "1".to_string(),
                "-maxdepth".to_string(),
                "1".to_string(),
                "-type".to_string(),
                "f".to_string(),
                "-name".to_string(),
                "core.*".to_string(),
                "-delete".to_string(),
            ],
        }
    );

    // 2. ~/.cache/tracker3 owned by LinuxSystemCleaner as Moderate & unselected, never duplicated by UserCache
    write_bytes(&root.join(".cache/tracker3/files/meta.db"), b"tracker3-db");
    let inspector = MockProcessBackend::default();
    let ctx = ScanContext {
        profile: &user_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let linux_items = LinuxSystemCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("linux scan");
    let tracker_item = linux_items
        .iter()
        .find(|i| i.path == root.join(".cache/tracker3"))
        .expect("tracker3 item in LinuxSystemCleaner");
    assert_eq!(tracker_item.cleaner_id, "system.linux");
    assert_eq!(tracker_item.risk, RiskLevel::Moderate);
    assert!(!tracker_item.selected_by_default);
    assert!(tracker_item.requires_elevation.is_none());
    assert_eq!(
        tracker_item.allowed_root.as_deref(),
        Some(root.join(".cache").as_path())
    );

    let common_items = CommonSystemCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("common scan");
    assert!(
        !common_items
            .iter()
            .any(|i| i.path == root.join(".cache/tracker3")),
        "CommonSystemCleaner must not duplicate ~/.cache/tracker3"
    );

    // 3. Pacman candidate helper remains safe and non-destructive
    let linux_cands = collect_linux_candidates_with_paccache(&user_profile, &paths, true);
    if PathBuf::from("/var/cache/pacman/pkg").exists() {
        let pac_safe = linux_cands
            .iter()
            .find(|c| c.id_suffix == "paccache")
            .expect("paccache");
        assert_eq!(pac_safe.risk, RiskLevel::Safe);
        assert!(pac_safe.requires_elevation.is_some());
    }
    if PathBuf::from("/var/lib/systemd/coredump").exists() {
        let coredump = linux_cands
            .iter()
            .find(|c| c.id_suffix == "coredump")
            .expect("host coredump candidate");
        assert_eq!(coredump.risk, RiskLevel::Moderate);
        assert!(coredump.requires_elevation.is_some());
    }
}

#[tokio::test]
async fn dev_projects_and_git_hygiene_skip_container_overlayfs_vm_and_preserve_user_repos() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. Exact BuildKit / runc-overlayfs repro under ~/Kiri
    let kiri_app = root.join(
        "Kiri/buildx_buildkit_kiri-build0/var/lib/buildkit/runc-overlayfs/snapshots/snapshots/89/fs/app",
    );
    write_bytes(&kiri_app.join("package.json"), b"{\"name\":\"app\"}\n");
    write_bytes(
        &kiri_app.join("node_modules/@ant-design/colors/dist/index.js"),
        b"export {};",
    );
    write_bytes(&kiri_app.join(".next/BUILD_ID"), b"12345");
    write_bytes(&kiri_app.join(".git/HEAD"), b"ref: refs/heads/main\n");

    // 2. Docker overlay2, containerd snapshotter, and $HOME/OrbStack VM mount trees
    let docker_app = root.join("containers-root/var/lib/docker/overlay2/layer1/merged/app");
    write_bytes(&docker_app.join("package.json"), b"{}");
    write_bytes(&docker_app.join("node_modules/pkg/index.js"), b"x");
    write_bytes(&docker_app.join(".git/HEAD"), b"ref: refs/heads/main\n");

    let containerd_app = root.join(
        "runtime/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/4/fs/app",
    );
    write_bytes(&containerd_app.join("package.json"), b"{}");
    write_bytes(&containerd_app.join("node_modules/pkg/index.js"), b"x");
    write_bytes(&containerd_app.join(".git/HEAD"), b"ref: refs/heads/main\n");

    let orbstack_app = root.join("OrbStack/ubuntu/home/user/app");
    write_bytes(&orbstack_app.join("package.json"), b"{}");
    write_bytes(&orbstack_app.join("node_modules/pkg/index.js"), b"x");
    write_bytes(&orbstack_app.join(".git/HEAD"), b"ref: refs/heads/main\n");

    // 3. Legitimate user repositories that happen to share keywords (`buildkit`, `Kiri`, `OrbStack`)
    let user_buildkit = root.join("Projects/buildkit");
    write_bytes(&user_buildkit.join("package.json"), b"{}");
    write_bytes(&user_buildkit.join("node_modules/dep/index.js"), b"ok");
    write_bytes(&user_buildkit.join(".git/HEAD"), b"ref: refs/heads/main\n");

    let user_kiri_app = root.join("Kiri/my-app");
    write_bytes(&user_kiri_app.join("package.json"), b"{}");
    write_bytes(&user_kiri_app.join("node_modules/dep/index.js"), b"ok");
    write_bytes(&user_kiri_app.join(".git/HEAD"), b"ref: refs/heads/main\n");

    let user_orbstack_repo = root.join("Projects/OrbStack");
    write_bytes(&user_orbstack_repo.join("package.json"), b"{}");
    write_bytes(&user_orbstack_repo.join("node_modules/dep/index.js"), b"ok");
    write_bytes(
        &user_orbstack_repo.join(".git/HEAD"),
        b"ref: refs/heads/main\n",
    );

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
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
    let cancel = CancellationToken::new();

    let items = HomeProjectScanner::with_root(root)
        .scan(&ctx, &cancel)
        .await
        .expect("project scan");
    let found_paths: Vec<&Path> = items.iter().map(|i| i.path.as_path()).collect();

    assert!(
        !found_paths
            .iter()
            .any(|p| p.starts_with(root.join("Kiri/buildx_buildkit_kiri-build0")))
    );
    assert!(
        !found_paths
            .iter()
            .any(|p| p.starts_with(root.join("containers-root")))
    );
    assert!(
        !found_paths
            .iter()
            .any(|p| p.starts_with(root.join("runtime")))
    );
    assert!(
        !found_paths
            .iter()
            .any(|p| p.starts_with(root.join("OrbStack")))
    );

    assert!(found_paths.contains(&user_buildkit.join("node_modules").as_path()));
    assert!(found_paths.contains(&user_kiri_app.join("node_modules").as_path()));
    assert!(found_paths.contains(&user_orbstack_repo.join("node_modules").as_path()));

    // Verify `scan_git_hygiene_with_home` skips container/VM storage & preserves user repos
    let git_report =
        broomie_cleaners::scan_git_hygiene_with_home(&[root.to_path_buf()], Some(root), &cancel);
    let git_roots: Vec<&Path> = git_report
        .repos
        .iter()
        .map(|r| r.repo_root.as_path())
        .collect();
    assert!(!git_roots.contains(&kiri_app.as_path()));
    assert!(!git_roots.contains(&docker_app.as_path()));
    assert!(!git_roots.contains(&containerd_app.as_path()));
    assert!(!git_roots.contains(&orbstack_app.as_path()));
    assert!(git_roots.contains(&user_buildkit.as_path()));
    assert!(git_roots.contains(&user_kiri_app.as_path()));
    assert!(git_roots.contains(&user_orbstack_repo.as_path()));

    // Scanning a custom non-`$HOME` root (`root/Projects`) must still preserve `root/Projects/OrbStack`.
    let custom_git_report =
        broomie_cleaners::scan_git_hygiene_with_home(&[root.join("Projects")], Some(root), &cancel);
    assert!(
        custom_git_report
            .repos
            .iter()
            .any(|r| r.repo_root == user_orbstack_repo),
        "custom subdir scan must not confuse Projects/OrbStack with $HOME/OrbStack"
    );

    // Verify `HomeProjectScanner::with_root` uses the scan root's own `st_dev` (not `$HOME`'s)
    let separate_root_tmp = TempDir::new().expect("separate tempdir");
    let separate_proj = separate_root_tmp.path().join("external-proj");
    write_bytes(
        &separate_proj.join("Cargo.toml"),
        b"[package]\nname=\"ext\"\n",
    );
    write_bytes(&separate_proj.join("target/debug/ext"), b"bin");
    let separate_home = StandardPaths::for_home(
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.to_path_buf()),
    );
    let separate_ctx = ScanContext {
        profile: &profile,
        paths: &separate_home,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: None,
    };
    let separate_items = HomeProjectScanner::with_root(separate_root_tmp.path())
        .scan(&separate_ctx, &cancel)
        .await
        .expect("separate root scan");
    assert!(
        separate_items
            .iter()
            .any(|i| i.path == separate_proj.join("target")),
        "explicit scan root on another volume must use its own st_dev"
    );

    // Verify `is_protected_cleaner_target` rejects overlayfs/buildkit runtime paths
    assert!(is_protected_cleaner_target(&kiri_app.join("node_modules")));
    assert!(is_protected_cleaner_target(
        &docker_app.join("node_modules")
    ));
    assert!(is_protected_cleaner_target(
        &containerd_app.join("node_modules")
    ));
    assert!(!is_protected_cleaner_target(
        &user_buildkit.join("node_modules")
    ));
}

#[tokio::test]
async fn guard_process_names_and_agent_entry_metadata_populated_across_cleaners() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();

    // 1. Go cache -> dev.go populates guard_process_names & guard_app_label
    let go_cache = home.join(".cache/go-build");
    write_bytes(&go_cache.join("00/01.dat"), b"go-cache-data");

    // 2. Mise cache -> dev.mise populates guard_process_names & guard_app_label
    let mise_cache = home.join(".cache/mise");
    write_bytes(&mise_cache.join("downloads/tarball"), b"mise-cache");

    // 3. Cursor Orphan Workspace + Devin CLI Old Version -> AgentStorageEntry + CleanItem metadata
    let ws_orphan = home.join(".config/Cursor/User/workspaceStorage/deadbeef");
    let missing_ws = home.join("missing-workspace-path");
    let missing_ws_norm = missing_ws.to_string_lossy().replace('\\', "/");
    let missing_ws_uri = if missing_ws_norm.starts_with('/') {
        format!("file://{missing_ws_norm}")
    } else {
        format!("file:///{missing_ws_norm}")
    };
    write_bytes(
        &ws_orphan.join("workspace.json"),
        serde_json::json!({ "folder": missing_ws_uri })
            .to_string()
            .as_bytes(),
    );
    write_bytes(&ws_orphan.join("state.vscdb"), b"dummy-orphan-db");

    let devin_versions = home.join(".local/share/devin/cli/_versions");
    write_bytes(&devin_versions.join("1.0.0/bin/devin"), b"old-devin");
    write_bytes(&devin_versions.join("2.0.0/bin/devin"), b"new-devin");

    let paths = StandardPaths::for_home(home.to_path_buf());
    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let cancel = CancellationToken::new();

    let busy = MockProcessBackend::new(
        vec![
            make_proc(4101, "gopls", vec!["gopls"], None, None),
            make_proc(4102, "mise", vec!["mise"], None, None),
            make_proc(4103, "cursor", vec!["cursor"], None, None),
            make_proc(
                4104,
                "devin",
                vec![devin_versions.join("2.0.0/bin/devin").to_str().unwrap()],
                Some(&devin_versions.join("2.0.0/bin/devin")),
                None,
            ),
        ],
        1,
    );
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &busy,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };

    let go_items = GoDevCleaner.scan(&ctx, &cancel).await.expect("go scan");
    let go_item = go_items
        .iter()
        .find(|i| i.path == go_cache)
        .expect("go cache item");
    assert!(go_item.guard_process_names.iter().any(|n| n == "go"));
    assert!(go_item.guard_process_names.iter().any(|n| n == "gopls"));
    assert!(go_item.guard_app_label.is_some());
    assert_eq!(go_item.active_pids, vec![4101]);

    let mise_items = MiseDevCleaner.scan(&ctx, &cancel).await.expect("mise scan");
    let mise_item = mise_items
        .iter()
        .find(|i| i.path == mise_cache)
        .expect("mise cache item");
    assert_eq!(mise_item.guard_process_names, vec!["mise".to_string()]);
    assert!(mise_item.guard_app_label.is_some());
    assert_eq!(mise_item.active_pids, vec![4102]);

    let report = scan_agent_storage_with_inspector(&paths, &busy, &cancel);
    let orphan_entry = report
        .entries
        .iter()
        .find(|e| e.path == ws_orphan)
        .expect("Cursor orphan workspace entry");
    assert_eq!(orphan_entry.agent_name, "Cursor Orphan Workspace");
    assert_eq!(orphan_entry.active_pids, vec![4103]);
    assert!(
        orphan_entry
            .guard_process_names
            .iter()
            .any(|n| n == "cursor")
    );

    let devin_entry = report
        .entries
        .iter()
        .find(|e| e.path == devin_versions.join("1.0.0"))
        .expect("old devin entry");
    assert_eq!(devin_entry.active_pids, vec![4104]);
    assert!(devin_entry.guard_process_names.iter().any(|n| n == "devin"));

    // Verify `agent_storage_to_clean_items(&report)` preserves `active_pids`, `guard_process_names`,
    // and `guard_app_label` even without passing a live inspector.
    let no_inspector_items = agent_storage_to_clean_items(&report);
    let orphan_item = no_inspector_items
        .iter()
        .find(|i| i.path == ws_orphan)
        .expect("orphan clean item");
    assert_eq!(orphan_item.active_pids, vec![4103]);
    assert!(
        orphan_item
            .guard_process_names
            .iter()
            .any(|n| n == "cursor")
    );
    assert_eq!(
        orphan_item.guard_app_label.as_deref(),
        Some("Cursor Orphan Workspace")
    );

    let devin_item = no_inspector_items
        .iter()
        .find(|i| i.path == devin_versions.join("1.0.0"))
        .expect("devin clean item");
    assert_eq!(devin_item.active_pids, vec![4104]);
    assert!(devin_item.guard_process_names.iter().any(|n| n == "devin"));
    assert_eq!(
        devin_item.guard_app_label.as_deref(),
        Some("Devin CLI Old Version")
    );

    // RuleCleaner TOML rule populates guard_process_names & guard_app_label from rule metadata
    let acme_cache = home.join(".cache/acme-app");
    write_bytes(&acme_cache.join("blob.bin"), b"acme-blob");
    let rule = RuleDefinition::from_toml_str(
        r#"
id = "rule:app.acme"
name = "Acme App"
description = "Acme cache"
category = "App"
risk = "Safe"
process_names = ["acme-app", "AcmeApp"]

[[targets]]
label = "Acme Cache"
paths = ["~/.cache/acme-app"]
"#,
    )
    .expect("valid rule");
    let rule_items = RuleCleaner::new(rule)
        .scan(&ctx, &cancel)
        .await
        .expect("rule scan");
    assert_eq!(rule_items.len(), 1);
    assert_eq!(
        rule_items[0].guard_process_names,
        vec!["acme-app".to_string(), "AcmeApp".to_string()]
    );
    assert_eq!(rule_items[0].guard_app_label.as_deref(), Some("Acme App"));

    let reg = CleanerRegistry::with_builtins(&paths).expect("builtin rules registry");
    assert!(
        reg.modules().len() > 5,
        "expected built-in cleaner registry modules"
    );
}

#[tokio::test]
async fn antigravity_cli_conversations_delegate_to_native_cli_pruner() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());
    let store = root.join(".gemini/antigravity-cli");
    let conversations = store.join("conversations");

    // One stale conversation, one recent, one summaries DB, plus an open (presence-locked) session.
    let stale = conversations.join("stale-conv.db");
    write_bytes(&stale, b"SQLite format 3\0stale");
    set_mtime(&stale, SystemTime::now() - Duration::from_secs(30 * 86_400));
    write_bytes(
        &conversations.join("recent-conv.db"),
        b"SQLite format 3\0recent",
    );
    write_bytes(
        &conversations.join("conversation_summaries.db"),
        b"SQLite format 3\0summaries",
    );
    write_bytes(
        &store.join("brain/stale-conv/.system_generated/logs/transcript.jsonl"),
        b"keep-brain-artifacts",
    );

    let cancel = CancellationToken::new();
    let idle = MockProcessBackend::default();
    let report = scan_agent_storage_with_inspector(&paths, &idle, &cancel);
    let items = agent_storage_to_clean_items_with_inspector(&report, &idle);

    let conv_item = items
        .iter()
        .find(|i| i.path == conversations)
        .expect("Antigravity CLI conversations item");
    assert_eq!(
        conv_item.method,
        CleanMethod::CliCommand {
            program: "agy".to_string(),
            args: broomie_cleaners::antigravity_conversations_clean_args(),
        }
    );
    assert_eq!(conv_item.cleaner_id, "ai.agent_storage");
    assert_eq!(conv_item.risk, RiskLevel::Moderate);
    // The native CLI prunes the store itself, so Broomie never selects it for direct unlinking.
    assert!(!conv_item.selected_by_default);
    assert_eq!(conv_item.allowed_root.as_deref(), Some(store.as_path()));
    assert!(
        conv_item
            .notes
            .as_deref()
            .is_some_and(|n| n.contains("agy conversations clean"))
    );
    let stale_meta = std::fs::metadata(&stale).expect("stale meta");
    let expected_stale_bytes = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let alloc = stale_meta.blocks().saturating_mul(512);
            if alloc > 0 { alloc } else { stale_meta.len() }
        }
        #[cfg(not(unix))]
        {
            stale_meta.len()
        }
    };
    assert_eq!(conv_item.size_bytes, expected_stale_bytes);

    // Never emitted as FileDelete, and the per-conversation DBs stay protected from direct deletion.
    for forbidden in [
        conversations.join("stale-conv.db"),
        conversations.join("conversation_summaries.db"),
        store.join("brain/stale-conv/.system_generated/logs/transcript.jsonl"),
    ] {
        assert!(
            !items.iter().any(|i| i.path == forbidden),
            "conversation store file {} must never be a direct clean target",
            forbidden.display()
        );
    }

    // A running `agy` still sees the item (the CLI skips its own open sessions), unselected.
    let busy = MockProcessBackend::new(vec![make_proc(9201, "agy", vec!["agy"], None, None)], 1);
    let busy_items = agent_storage_to_clean_items_with_inspector(
        &scan_agent_storage_with_inspector(&paths, &busy, &cancel),
        &busy,
    );
    let busy_conv = busy_items
        .iter()
        .find(|i| i.path == conversations)
        .expect("busy conversations item");
    assert!(!busy_conv.selected_by_default);
    assert!(busy_conv.active_pids.is_empty());
    assert_eq!(busy_conv.method, conv_item.method);
}
