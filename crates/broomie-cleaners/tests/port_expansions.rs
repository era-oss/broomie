use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use broomie_cleaners::dev::{
    GoDevCleaner, JvmMobileDevCleaner, MiseDevCleaner, NodeDevCleaner, OtherLangsDevCleaner,
    PythonDevCleaner,
};
use broomie_cleaners::fs_util::is_protected_cleaner_target;
use broomie_cleaners::rule_engine::RuleCleaner;
use broomie_cleaners::system::linux::collect_linux_candidates_with_paccache;
use broomie_cleaners::system::macos::collect_macos_candidates;
use broomie_cleaners::system::{CommonSystemCleaner, InstallerCleaner};
use broomie_cleaners::{
    CleanMethod, CleanerCategory, CleanerModule, CleanerRegistry, HomeProjectScanner,
    ProjectActivityStatus, RiskLevel, ScanContext, ScanFilter, load_rules,
};
use broomie_platform::{
    DevToolchain, ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PackageManager,
    PlatformProfile, PrivilegeLevel, ProcessInfo, ProcessStatus, StandardPaths,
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
        hostname: "test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: vec![PackageManager::Pacman, PackageManager::Brew],
        toolchains: vec![
            DevToolchain::Go,
            DevToolchain::Node,
            DevToolchain::Npm,
            DevToolchain::Yarn,
            DevToolchain::Uv,
            DevToolchain::Python,
            DevToolchain::Conda,
        ],
        elevation_tools,
    }
}

fn make_proc(pid: u32, name: &str, cmd: Vec<&str>, cwd: Option<&Path>) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: cmd.into_iter().map(str::to_string).collect(),
        exe: None,
        cwd: cwd.map(Path::to_path_buf),
        status: ProcessStatus::Running,
        cpu_percent: 0.5,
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

fn make_minimal_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for &(name, data) in entries {
        let local_offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let data_len = data.len() as u32;

        // Local file header (30 bytes)
        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header (46 bytes)
        central_dir.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u32.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u32.to_le_bytes());
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central_dir.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central_dir);

    // End of central directory record (22 bytes)
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[tokio::test]
async fn per_agent_process_isolation_and_devin_sessions_protection() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Create caches AND protected state files across agents
    write_bytes(&root.join(".claude/debug/run.log"), b"debug");
    write_bytes(&root.join(".claude/projects/proj/data.jsonl"), b"keep-proj");
    write_bytes(&root.join(".claude/plans/plan.md"), b"keep-plan");
    write_bytes(&root.join(".claude/tasks/t1.json"), b"keep-task");
    write_bytes(&root.join(".claude/plugins/p1.json"), b"keep-plugin");
    write_bytes(&root.join(".claude/skills/s1/SKILL.md"), b"keep-skill");

    write_bytes(&root.join(".codex/log/codex.log"), b"log");
    write_bytes(&root.join(".codex/sessions/s1.jsonl"), b"keep-session");
    write_bytes(&root.join(".codex/sqlite/state.db"), b"keep-db");
    write_bytes(&root.join(".codex/memories/mem.md"), b"keep-mem");

    write_bytes(&root.join(".cache/opencode/pkg.tgz"), b"opencode");
    write_bytes(&root.join(".cache/copilot/cache.bin"), b"copilot");
    write_bytes(&root.join(".cache/orca/appimage/orca.AppImage"), b"orca");
    write_bytes(&root.join(".local/share/devin/cache/c.bin"), b"devin-cache");
    write_bytes(
        &root.join(".local/share/devin/logs/devin.log"),
        b"devin-log",
    );
    write_bytes(
        &root.join(".local/share/devin/cli/sessions.db"),
        b"CRITICAL-DB",
    );
    write_bytes(&root.join(".gemini/antigravity-cli/state.db"), b"keep-agy");

    // Simulate ONLY `claude` running (PID 5001)
    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::new(
        vec![make_proc(5001, "claude", vec!["claude"], Some(root))],
        1,
    );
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

    let registry = CleanerRegistry::with_builtins(&paths).expect("registry");
    let items = registry
        .scan_all(
            &ctx,
            &ScanFilter {
                categories: Some(vec![CleanerCategory::AiAgent]),
                only_ids: None,
                include_elevation_locked: false,
            },
            &CancellationToken::new(),
        )
        .await
        .expect("ai agent scan");

    let claude_item = items
        .iter()
        .find(|i| i.path == root.join(".claude/debug"))
        .expect("claude debug item");
    assert_eq!(claude_item.active_pids, vec![5001]);
    assert!(!claude_item.selected_by_default);

    // Running `claude` MUST NOT block opencode, codex, copilot, orca, or devin;
    // furthermore, AgentStorageCleaner precedes RuleCleaner and enforces 7d age gates on
    // `.codex/log` and `.cache/opencode` (fresh items remain unselected).
    for (rel, expect_selected) in [
        (".codex/log", false),
        (".cache/opencode", false),
        (".cache/copilot", true),
        (".cache/orca/appimage", true),
        (".local/share/devin/cache", true),
        (".local/share/devin/logs", true),
    ] {
        let item = items
            .iter()
            .find(|i| i.path == root.join(rel))
            .unwrap_or_else(|| panic!("expected item for {rel}"));
        assert!(
            item.active_pids.is_empty(),
            "{rel} should not be blocked by running claude"
        );
        assert_eq!(
            item.selected_by_default, expect_selected,
            "{rel} selected_by_default mismatch"
        );
    }

    // Protected AI files/dirs must NEVER appear in items
    for forbidden in [
        ".claude/projects",
        ".claude/plans",
        ".claude/tasks",
        ".claude/plugins",
        ".claude/skills",
        ".codex/sessions",
        ".codex/sqlite",
        ".codex/memories",
        ".local/share/devin/cli",
        ".local/share/devin/cli/sessions.db",
        ".gemini/antigravity-cli",
    ] {
        assert!(
            !items
                .iter()
                .any(|i| i.path.starts_with(root.join(forbidden))),
            "forbidden AI path {forbidden} must never be targeted"
        );
    }

    // Running `github-copilot-cli` blocks ONLY `agent.copilot`, and `devin` blocks ONLY `agent.devin`
    let inspector_copilot_devin = MockProcessBackend::new(
        vec![
            make_proc(6001, "github-copilot-cli", vec!["github-copilot-cli"], None),
            make_proc(6002, "devin", vec!["devin"], None),
        ],
        1,
    );
    let ctx2 = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector_copilot_devin,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let items2 = registry
        .scan_all(
            &ctx2,
            &ScanFilter {
                categories: Some(vec![CleanerCategory::AiAgent]),
                only_ids: None,
                include_elevation_locked: false,
            },
            &CancellationToken::new(),
        )
        .await
        .expect("copilot/devin scan");

    let copilot = items2
        .iter()
        .find(|i| i.path == root.join(".cache/copilot"))
        .expect("copilot item");
    assert_eq!(copilot.active_pids, vec![6001]);
    assert!(!copilot.selected_by_default);

    let devin = items2
        .iter()
        .find(|i| i.path == root.join(".local/share/devin/cache"))
        .expect("devin item");
    assert_eq!(devin.active_pids, vec![6002]);
    assert!(!devin.selected_by_default);

    let orca = items2
        .iter()
        .find(|i| i.path == root.join(".cache/orca/appimage"))
        .expect("orca item");
    assert!(orca.active_pids.is_empty());
    assert!(orca.selected_by_default);
}

#[tokio::test]
async fn browser_mv3_safety_singleton_lock_and_edr_yarn_berry_protections() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. Browser rules must NEVER target ScriptCache, Database, or Extension Settings,
    //    and Service Worker/CacheStorage must be RiskLevel::Moderate.
    let rules = load_rules(&paths).expect("load_rules");
    for rule in rules
        .iter()
        .filter(|r| r.category == CleanerCategory::Browser)
    {
        for target in &rule.targets {
            let eff_risk = target.risk.unwrap_or(rule.risk);
            for tmpl in &target.paths {
                assert!(
                    !tmpl.contains("ScriptCache")
                        && !tmpl.contains("Service Worker/Database")
                        && !tmpl.contains("Extension Settings"),
                    "rule {} must not target MV3 template {tmpl}",
                    rule.id
                );
                if tmpl.contains("Service Worker/CacheStorage") {
                    assert_eq!(
                        eff_risk,
                        RiskLevel::Moderate,
                        "Service Worker/CacheStorage in {} must be Moderate",
                        rule.id
                    );
                }
            }
        }
    }

    // 2. Chromium SingletonLock protects sibling cache dirs even if process_names didn't match
    write_bytes(
        &root.join(".cache/google-chrome/Default/Cache/data_0"),
        b"chrome-cache",
    );
    write_bytes(
        &root.join(".config/google-chrome/Default/GPUCache/data_1"),
        b"gpu-cache",
    );
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        "testhost-7771",
        root.join(".config/google-chrome/SingletonLock"),
    )
    .expect("symlink SingletonLock");
    #[cfg(not(unix))]
    write_bytes(&root.join(".config/google-chrome/SingletonLock"), b"lock");

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::new(
        vec![make_proc(
            7771,
            "custom-wrapper-bin",
            vec!["chrome-bin"],
            None,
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
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let chrome_rule = rules
        .into_iter()
        .find(|r| r.id == "browser.chrome")
        .expect("browser.chrome");
    let chrome_items = RuleCleaner::new(chrome_rule)
        .scan(&ctx, &CancellationToken::new())
        .await
        .expect("chrome scan");
    assert_eq!(chrome_items.len(), 2);
    for item in &chrome_items {
        assert!(
            !item.selected_by_default,
            "SingletonLock must prevent auto-selecting {}",
            item.path.display()
        );
        #[cfg(unix)]
        assert_eq!(item.active_pids, vec![7771]);
    }

    // 3. macOS EDR/MDM, CoreML, and OrbStack protections
    for protected_name in [
        "CrowdStrike",
        "SentinelOne",
        "Jamf",
        "ESET",
        "GlobalProtect",
        "Cisco",
        "com.crowdstrike.falcon",
        "com.sentinelone.agent",
        "com.apple.e5rt.e5bundlecache",
        "dev.orbstack.OrbStack",
    ] {
        write_bytes(
            &root
                .join("Library/Caches")
                .join(protected_name)
                .join("blob"),
            b"protected",
        );
    }
    write_bytes(&root.join("Library/Caches/com.safe.app/blob"), b"safe");

    let mac_profile = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    let mac_cands = collect_macos_candidates(&mac_profile, &paths);
    let mac_ids: Vec<&str> = mac_cands.iter().map(|c| c.id_suffix.as_str()).collect();
    assert!(mac_ids.contains(&"cache:com.safe.app"));
    for protected_name in [
        "CrowdStrike",
        "SentinelOne",
        "Jamf",
        "ESET",
        "GlobalProtect",
        "Cisco",
        "com.crowdstrike.falcon",
        "com.sentinelone.agent",
        "com.apple.e5rt.e5bundlecache",
        "dev.orbstack.OrbStack",
    ] {
        assert!(
            !mac_ids.contains(&format!("cache:{protected_name}").as_str()),
            "macOS cache {protected_name} must be excluded"
        );
    }

    // 4. Yarn Berry & protected paths must NEVER be targeted
    write_bytes(&root.join(".yarn/berry/cache/pkg.zip"), b"berry");
    write_bytes(&root.join(".cache/yarn/v6/pkg.tgz"), b"yarn-v1");
    write_bytes(&root.join(".cache/node/corepack/v1/x"), b"corepack");
    write_bytes(&root.join(".nx/cache/nx.bin"), b"nx");

    let node_items = NodeDevCleaner
        .scan(&ctx, &CancellationToken::new())
        .await
        .expect("node scan");
    assert!(
        !node_items
            .iter()
            .any(|i| i.path.to_string_lossy().contains("berry")),
        "Yarn Berry cache must NEVER be targeted"
    );
    assert!(
        node_items
            .iter()
            .any(|i| i.path == root.join(".cache/yarn"))
    );
    assert!(
        node_items
            .iter()
            .any(|i| i.path == root.join(".cache/node/corepack"))
    );
    assert!(node_items.iter().any(|i| i.path == root.join(".nx/cache")));

    for p in [
        root.join(".yarn/berry/cache"),
        root.join(".jupyter/runtime"),
        root.join("Library/Caches/Homebrew/api"),
        root.join("Library/Caches/Homebrew/bootsnap"),
        root.join(".claude/projects"),
        root.join(".claude/plans"),
        root.join(".claude/tasks"),
        root.join(".claude/plugins"),
        root.join(".claude/skills"),
        root.join(".codex/sessions"),
        root.join(".codex/sqlite"),
        root.join(".codex/memories"),
        root.join(".local/share/devin/cli/sessions.db"),
        root.join(".gemini/antigravity-cli"),
    ] {
        assert!(
            is_protected_cleaner_target(&p),
            "expected is_protected_cleaner_target({}) == true",
            p.display()
        );
    }
}

#[tokio::test]
async fn home_project_scanner_new_ecosystems_cachedir_tag_and_worktrees() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Moonrepo
    write_bytes(
        &root.join("code/moon-app/.moon/workspace.yml"),
        b"projects: []",
    );
    write_bytes(&root.join("code/moon-app/.moon/cache/hash.bin"), b"moon");

    // Zig
    write_bytes(
        &root.join("code/zig-app/build.zig"),
        b"const std = @import(\"std\");",
    );
    write_bytes(&root.join("code/zig-app/.zig-cache/o/obj"), b"zigcache");
    write_bytes(&root.join("code/zig-app/zig-out/bin/app"), b"zigout");

    // Terragrunt
    write_bytes(&root.join("code/infra/terragrunt.hcl"), b"terraform {}");
    write_bytes(
        &root.join("code/infra/.terragrunt-cache/abc/main.tf"),
        b"tgcache",
    );

    // Dart / Flutter
    write_bytes(&root.join("code/flutter-app/pubspec.yaml"), b"name: app");
    write_bytes(
        &root.join("code/flutter-app/.dart_tool/package_config.json"),
        b"{}",
    );

    // Angular, SvelteKit, Astro
    write_bytes(&root.join("code/ng-app/package.json"), b"{}");
    write_bytes(&root.join("code/ng-app/.angular/cache/vite.bin"), b"ng");
    write_bytes(&root.join("code/svelte-app/package.json"), b"{}");
    write_bytes(
        &root.join("code/svelte-app/.svelte-kit/generated/root.js"),
        b"svelte",
    );
    write_bytes(&root.join("code/astro-app/package.json"), b"{}");
    write_bytes(&root.join("code/astro-app/.astro/types.d.ts"), b"astro");

    // Verified scratch/gocache vs fake gocache
    write_bytes(
        &root.join("scratch/gocache/README"),
        b"This directory holds cached build artifacts from the Go build system.\n",
    );
    write_bytes(&root.join("scratch/gocache/0a/obj"), b"gobuild");
    write_bytes(
        &root.join("evidence/gocache/README"),
        b"Not a Go cache - user evidence notes\n",
    );
    write_bytes(&root.join("evidence/gocache/report.txt"), b"important");

    // Valid CACHEDIR.TAG vs invalid CACHEDIR.TAG
    write_bytes(
        &root.join("code/custom-cache/CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n# comment\n",
    );
    write_bytes(&root.join("code/custom-cache/blob.bin"), b"cached");
    write_bytes(
        &root.join("code/fake-cache/CACHEDIR.TAG"),
        b"Signature: 00000000000000000000000000000000\n",
    );
    write_bytes(&root.join("code/fake-cache/important.bin"), b"keep");

    // AI coding worktree roots (~/.claude/worktrees, ~/.codex/worktrees)
    let claude_wt = root.join(".claude/worktrees/feat-x");
    write_bytes(&claude_wt.join("Cargo.toml"), b"[package]");
    write_bytes(&claude_wt.join("target/debug/bin"), b"elf");

    let codex_wt = root.join(".codex/worktrees/task-1/repo");
    write_bytes(&codex_wt.join("package.json"), b"{}");
    write_bytes(&codex_wt.join("node_modules/pkg/index.js"), b"js");

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::new(
        vec![make_proc(
            9010,
            "cargo",
            vec!["cargo", "build"],
            Some(&claude_wt),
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
    let found: Vec<&Path> = items.iter().map(|i| i.path.as_path()).collect();

    for expected in [
        "code/moon-app/.moon/cache",
        "code/zig-app/.zig-cache",
        "code/zig-app/zig-out",
        "code/infra/.terragrunt-cache",
        "code/flutter-app/.dart_tool",
        "code/ng-app/.angular/cache",
        "code/svelte-app/.svelte-kit",
        "code/astro-app/.astro",
        "scratch/gocache",
        "code/custom-cache",
        ".claude/worktrees/feat-x/target",
        ".codex/worktrees/task-1/repo/node_modules",
    ] {
        assert!(
            found.contains(&root.join(expected).as_path()),
            "expected HomeProjectScanner to detect {expected}, got: {found:?}"
        );
    }

    assert!(
        !found.contains(&root.join("evidence/gocache").as_path()),
        "fake gocache without Go README signature must be rejected"
    );
    assert!(
        !found.contains(&root.join("code/fake-cache").as_path()),
        "fake CACHEDIR.TAG without valid signature must be rejected"
    );

    // Active PID guard applies inside ~/.claude/worktrees
    let wt_item = items
        .iter()
        .find(|i| i.path == claude_wt.join("target"))
        .expect("claude worktree target");
    assert_eq!(wt_item.active_pids, vec![9010]);
    assert!(!wt_item.selected_by_default);
    assert!(matches!(
        &wt_item.activity,
        Some(ProjectActivityStatus::Active { pids }) if pids == &vec![9010]
    ));
}

#[tokio::test]
async fn installer_cleaner_detects_installers_and_installer_zips_only() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Direct installers at depth 1 and depth 2
    write_bytes(&root.join("Downloads/Broomie.dmg"), b"dmg-bytes");
    write_bytes(&root.join("Downloads/packages/tool.deb"), b"deb-bytes");
    write_bytes(&root.join("Desktop/Broomie.AppImage"), b"appimage-bytes");
    // Depth 3 must be ignored
    write_bytes(&root.join("Downloads/a/b/too-deep.dmg"), b"ignored-depth");

    // Installer ZIPs (app bundle & msi) vs normal source ZIP
    let app_zip = make_minimal_stored_zip(&[
        ("Broomie.app/Contents/Info.plist", b"<plist/>"),
        ("Broomie.app/Contents/MacOS/broomie", b"bin"),
    ]);
    write_bytes(&root.join("Downloads/Broomie-mac.zip"), &app_zip);

    let msi_zip = make_minimal_stored_zip(&[("setup/installer.msi", b"msi")]);
    write_bytes(&root.join("Desktop/setup-win.zip"), &msi_zip);

    let source_zip = make_minimal_stored_zip(&[
        ("my-project/Cargo.toml", b"[package]"),
        ("my-project/src/main.rs", b"fn main() {}"),
    ]);
    write_bytes(&root.join("Downloads/my-project-src.zip"), &source_zip);

    // Backdate one installer to test >= 7d age note
    let old_dmg = root.join("Downloads/Broomie.dmg");
    let old_time = SystemTime::now() - Duration::from_secs(10 * 86_400);
    let f = fs::File::options()
        .write(true)
        .open(&old_dmg)
        .expect("open");
    f.set_times(fs::FileTimes::new().set_modified(old_time))
        .expect("set_times");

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

    let items = InstallerCleaner
        .scan(&ctx, &CancellationToken::new())
        .await
        .expect("installer scan");
    let found: Vec<&Path> = items.iter().map(|i| i.path.as_path()).collect();

    assert!(found.contains(&root.join("Downloads/Broomie.dmg").as_path()));
    assert!(found.contains(&root.join("Downloads/packages/tool.deb").as_path()));
    assert!(found.contains(&root.join("Desktop/Broomie.AppImage").as_path()));
    assert!(found.contains(&root.join("Downloads/Broomie-mac.zip").as_path()));
    assert!(found.contains(&root.join("Desktop/setup-win.zip").as_path()));
    assert!(!found.contains(&root.join("Downloads/my-project-src.zip").as_path()));
    assert!(!found.contains(&root.join("Downloads/a/b/too-deep.dmg").as_path()));

    for item in &items {
        assert_eq!(item.cleaner_id, "system.installers");
        assert_eq!(item.risk, RiskLevel::Moderate);
        assert!(!item.selected_by_default);
        assert_eq!(item.method, CleanMethod::FileDelete);
        assert!(item.allowed_root.is_some());
    }
    let dmg_item = items
        .iter()
        .find(|i| i.path == root.join("Downloads/Broomie.dmg"))
        .expect("dmg item");
    assert!(
        dmg_item
            .notes
            .as_deref()
            .is_some_and(|n| n.contains(">= 7d"))
    );
}

#[tokio::test]
async fn upgraded_dev_and_system_cleaners_emit_expected_methods() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Go: scattered gocache-* (valid vs invalid) and ~/go/pkg/mod
    write_bytes(
        &root.join(".cache/gocache-custom/README"),
        b"This directory holds cached build artifacts from the Go build system.\n",
    );
    write_bytes(&root.join(".cache/gocache-custom/ab/cd"), b"goobj");
    write_bytes(&root.join(".cache/gocache-fake/README"), b"not go");
    write_bytes(&root.join(".cache/gocache-fake/ab/cd"), b"fake");
    write_bytes(&root.join("go/pkg/mod/cache/download/x.zip"), b"mod");

    // Python: uv cache + micromamba pkgs
    write_bytes(&root.join(".cache/uv/archive-v0/a"), b"uv");
    write_bytes(&root.join("micromamba/pkgs/pkg.tar.bz2"), b"mamba");

    // mise: downloads + cache
    write_bytes(
        &root.join(".local/share/mise/downloads/node/node.tgz"),
        b"mise",
    );
    write_bytes(&root.join(".cache/mise/remote.json"), b"{}");

    // Other langs: gh + nix
    write_bytes(&root.join(".cache/gh/http.db"), b"gh");
    write_bytes(&root.join(".cache/nix/tarball.nar"), b"nix");

    // Xcode iOS DeviceSupport
    write_bytes(
        &root.join("Library/Developer/Xcode/iOS DeviceSupport/18.0/Symbols/lib"),
        b"ios",
    );

    // New app rules
    write_bytes(&root.join(".cache/zed/db.sqlite"), b"zed");
    write_bytes(
        &root.join(".local/share/Steam/config/htmlcache/c"),
        b"steam",
    );
    write_bytes(&root.join(".vagrant.d/tmp/t.tmp"), b"vagrant");
    write_bytes(&root.join("Dropbox/.dropbox.cache/c.bin"), b"dropbox");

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
    let cancel = CancellationToken::new();

    // Go cleaner assertions
    let go_items = GoDevCleaner.scan(&ctx, &cancel).await.expect("go scan");
    assert!(
        go_items
            .iter()
            .any(|i| i.path == root.join(".cache/gocache-custom"))
    );
    assert!(
        !go_items
            .iter()
            .any(|i| i.path == root.join(".cache/gocache-fake"))
    );
    let gomod = go_items
        .iter()
        .find(|i| i.path == root.join("go/pkg/mod"))
        .expect("gomod item");
    assert_eq!(
        gomod.method,
        CleanMethod::CliCommand {
            program: "go".to_string(),
            args: vec!["clean".to_string(), "-modcache".to_string()],
        }
    );
    assert_eq!(gomod.allowed_root, Some(root.join("go/pkg")));

    // Python uv cache uses `uv cache clean`
    let py_items = PythonDevCleaner.scan(&ctx, &cancel).await.expect("py scan");
    let uv_item = py_items
        .iter()
        .find(|i| i.path == root.join(".cache/uv"))
        .expect("uv item");
    assert_eq!(
        uv_item.method,
        CleanMethod::CliCommand {
            program: "uv".to_string(),
            args: vec![
                "cache".to_string(),
                "clean".to_string(),
                "--cache-dir".to_string(),
                root.join(".cache/uv").to_string_lossy().into_owned(),
            ],
        }
    );
    assert!(
        py_items
            .iter()
            .any(|i| i.path == root.join("micromamba/pkgs"))
    );

    // Running `uv` guards uv item without blocking micromamba
    let uv_inspector = MockProcessBackend::new(vec![make_proc(4100, "uv", vec!["uv"], None)], 1);
    let uv_ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &uv_inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let py_guarded = PythonDevCleaner
        .scan(&uv_ctx, &cancel)
        .await
        .expect("py uv guard");
    let uv_guarded = py_guarded
        .iter()
        .find(|i| i.path == root.join(".cache/uv"))
        .expect("uv guarded");
    assert_eq!(uv_guarded.active_pids, vec![4100]);
    assert!(!uv_guarded.selected_by_default);

    // mise cleaner assertions
    let mise_items = MiseDevCleaner.scan(&ctx, &cancel).await.expect("mise scan");
    assert!(
        mise_items
            .iter()
            .any(|i| i.path == root.join(".local/share/mise/downloads"))
    );
    assert!(
        mise_items
            .iter()
            .any(|i| i.path == root.join(".cache/mise"))
    );

    // Other langs: gh + nix
    let other_items = OtherLangsDevCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("other scan");
    assert!(other_items.iter().any(|i| i.path == root.join(".cache/gh")));
    assert!(
        other_items
            .iter()
            .any(|i| i.path == root.join(".cache/nix"))
    );

    // JVM/Mobile no longer deletes the parent iOS DeviceSupport directory indiscriminately
    // (managed safely per-version by dev.sdk_retention with keep-latest-N).
    let jvm_items = JvmMobileDevCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("jvm scan");
    assert!(
        !jvm_items
            .iter()
            .any(|i| i.path == root.join("Library/Developer/Xcode/iOS DeviceSupport"))
    );

    // New app rules loaded via Registry
    let registry = CleanerRegistry::with_builtins(&paths).expect("registry");
    let app_items = registry
        .scan_all(
            &ctx,
            &ScanFilter {
                categories: Some(vec![CleanerCategory::App]),
                only_ids: None,
                include_elevation_locked: false,
            },
            &cancel,
        )
        .await
        .expect("app scan");
    assert!(app_items.iter().any(|i| i.path == root.join(".cache/zed")));
    assert!(
        app_items
            .iter()
            .any(|i| i.path == root.join(".local/share/Steam/config/htmlcache"))
    );
    assert!(
        app_items
            .iter()
            .any(|i| i.path == root.join(".vagrant.d/tmp"))
    );
    assert!(
        app_items
            .iter()
            .any(|i| i.path == root.join("Dropbox/.dropbox.cache"))
    );

    // Linux paccache candidate helper check (if /var/cache/pacman/pkg exists on host)
    let linux_cands = collect_linux_candidates_with_paccache(&profile, &paths, true);
    if PathBuf::from("/var/cache/pacman/pkg").exists() {
        let paccache = linux_cands
            .iter()
            .find(|c| c.id_suffix == "paccache")
            .expect("paccache candidate");
        assert_eq!(paccache.risk, RiskLevel::Safe);
        assert_eq!(
            paccache.method,
            CleanMethod::CliCommand {
                program: "paccache".to_string(),
                args: vec!["-r".to_string(), "-k".to_string(), "2".to_string()],
            }
        );
        assert!(linux_cands.iter().any(|c| c.id_suffix == "pacman"));
    }
    if PathBuf::from("/var/log/journal").exists() {
        assert!(linux_cands.iter().any(|c| c.id_suffix == "journalctl"));
        assert!(linux_cands.iter().any(|c| c.id_suffix == "journalctl_size"));
    }

    // macOS Empty Trash candidate check
    let mac_tmp = TempDir::new().expect("mac tempdir");
    let mac_paths = StandardPaths {
        trash_dirs: vec![mac_tmp.path().join(".Trash")],
        ..StandardPaths::for_home(mac_tmp.path().to_path_buf())
    };
    write_bytes(&mac_tmp.path().join(".Trash/deleted.txt"), b"trash-bytes");
    let mac_profile = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    let mac_ctx = ScanContext {
        profile: &mac_profile,
        paths: &mac_paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let mac_common = CommonSystemCleaner
        .scan(&mac_ctx, &cancel)
        .await
        .expect("mac common");
    let mac_trash = mac_common
        .iter()
        .find(|i| i.label == "Empty User Trash")
        .expect("mac empty trash");
    assert_eq!(mac_trash.risk, RiskLevel::Moderate);
    assert!(!mac_trash.selected_by_default);
    assert_eq!(
        mac_trash.method,
        CleanMethod::CliCommand {
            program: "find".to_string(),
            args: vec![
                "-P".to_string(),
                mac_tmp.path().join(".Trash").to_string_lossy().into_owned(),
                "-mindepth".to_string(),
                "1".to_string(),
                "!".to_string(),
                "-path".to_string(),
                format!(
                    "{}/.localized",
                    mac_tmp.path().join(".Trash").to_string_lossy()
                ),
                "-delete".to_string(),
            ],
        }
    );
}

#[tokio::test]
async fn agent_storage_precedes_rule_cleaner_and_preserves_age_gates() {
    use std::time::{Duration, SystemTime};

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Fresh (0-day-old) items for Claude debug, Codex log, OpenCode cache, Aider cache
    let claude_dbg = root.join(".claude/debug/recent.log");
    let codex_log = root.join(".codex/log/recent.log");
    let opencode_cache = root.join(".cache/opencode/recent.bin");
    let aider_cache = root.join(".cache/aider/recent.db");

    for p in [&claude_dbg, &codex_log, &opencode_cache, &aider_cache] {
        write_bytes(p, b"fresh-data");
    }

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

    let registry = CleanerRegistry::with_builtins(&paths).expect("registry");
    let fresh_items = registry
        .scan_all(
            &ctx,
            &ScanFilter {
                categories: Some(vec![CleanerCategory::AiAgent]),
                only_ids: None,
                include_elevation_locked: false,
            },
            &CancellationToken::new(),
        )
        .await
        .expect("scan fresh");

    for rel in [
        ".claude/debug",
        ".codex/log",
        ".cache/opencode",
        ".cache/aider",
    ] {
        let item = fresh_items
            .iter()
            .find(|i| i.path == root.join(rel))
            .unwrap_or_else(|| panic!("expected item for {rel}"));
        assert_eq!(
            item.cleaner_id, "ai.agent_storage",
            "{rel} must be owned by ai.agent_storage, not shadowed by RuleCleaner"
        );
        assert!(
            !item.selected_by_default,
            "fresh {rel} must NOT be selected_by_default (7d/14d age gate)"
        );
    }

    // Age all entries (both files and parent dirs) past 15 days and verify they become selected_by_default
    let old_ts = SystemTime::now() - Duration::from_secs(15 * 86_400);
    let set_mtime_any = |target: &Path| {
        #[cfg(unix)]
        if target.is_dir() {
            let stamp = chrono::DateTime::<chrono::Utc>::from(old_ts)
                .format("%Y%m%d%H%M.%S")
                .to_string();
            let status = std::process::Command::new("touch")
                .env("TZ", "UTC")
                .args(["-t", &stamp])
                .arg(target)
                .status()
                .expect("invoke touch");
            assert!(status.success());
            return;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let file = fs::File::options()
                .access_mode(0x0100)
                .custom_flags(0x0200_0000)
                .open(target)
                .expect("open target");
            file.set_times(fs::FileTimes::new().set_modified(old_ts))
                .expect("set_times");
        }
        #[cfg(not(windows))]
        {
            let file = fs::File::options().write(true).open(target).expect("open");
            file.set_times(fs::FileTimes::new().set_modified(old_ts))
                .expect("set_times");
        }
    };
    for p in [&claude_dbg, &codex_log, &opencode_cache, &aider_cache] {
        set_mtime_any(p);
        if let Some(parent) = p.parent() {
            set_mtime_any(parent);
        }
    }

    let aged_items = registry
        .scan_all(
            &ctx,
            &ScanFilter {
                categories: Some(vec![CleanerCategory::AiAgent]),
                only_ids: None,
                include_elevation_locked: false,
            },
            &CancellationToken::new(),
        )
        .await
        .expect("scan aged");

    for rel in [
        ".claude/debug",
        ".codex/log",
        ".cache/opencode",
        ".cache/aider",
    ] {
        let item = aged_items
            .iter()
            .find(|i| i.path == root.join(rel))
            .unwrap_or_else(|| panic!("expected aged item for {rel}"));
        assert_eq!(item.cleaner_id, "ai.agent_storage");
        assert!(
            item.selected_by_default,
            "aged (>14d) {rel} should be selected_by_default when idle"
        );
    }
}

#[test]
fn cargo_sweep_skips_target_when_cargo_lock_is_actively_locked() {
    use std::time::{Duration, SystemTime};

    let tmp = TempDir::new().expect("tempdir");
    let proj = tmp.path().join("locked-crate");
    write_bytes(&proj.join("Cargo.toml"), b"[package]\nname=\"locked\"\n");
    let stale_dep = proj.join("target/debug/deps/libold-111.rlib");
    write_bytes(&stale_dep, b"stale-rlib");
    let old_ts = SystemTime::now() - Duration::from_secs(45 * 86_400);
    fs::File::options()
        .write(true)
        .open(&stale_dep)
        .expect("open")
        .set_times(fs::FileTimes::new().set_modified(old_ts))
        .expect("set_times");

    // Unlocked target/.cargo-lock still allows sweeping stale deps
    let lock_path = proj.join("target/.cargo-lock");
    write_bytes(&lock_path, b"");
    assert!(
        broomie_cleaners::scan_cargo_sweep_candidates(&proj, 30).is_some(),
        "unlocked .cargo-lock should not block stale sweep"
    );

    // Actively flock-locked target/.cargo-lock must prevent sweeping mid-build
    let lock_file = fs::File::options()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open lock");
    lock_file.lock().expect("acquire exclusive cargo lock");
    assert!(
        broomie_cleaners::scan_cargo_sweep_candidates(&proj, 30).is_none(),
        "actively locked target/.cargo-lock must skip cargo sweep"
    );
    drop(lock_file);
}
