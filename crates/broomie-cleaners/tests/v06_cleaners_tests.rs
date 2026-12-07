#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use broomie_cleaners::dev::PythonDevCleaner;
use broomie_cleaners::fs_util::is_protected_cleaner_target;
use broomie_cleaners::{
    AGENT_WORKTREE_ROOTS, AgentStorageCleaner, AiModelRoots, AiModelRuntime, CleanMethod,
    CleanerCategory, CleanerModule, CleanerRegistry, CommunityRulePackManifest,
    ContainerRuntimeKind, HomeProjectScanner, RiskLevel, ScanContext, ScanFilter,
    agent_storage_to_clean_items_with_inspector, build_container_inventory_from_outputs,
    classify_agent_sandbox_tag, git_worktrees_to_clean_items, import_cleanerml_xml,
    install_validated_rule_toml, is_valid_sqlite_file, lint_rule_definition, load_rules,
    scan_agent_storage, scan_agent_storage_with_inspector, scan_ai_models_with_roots,
    scan_git_hygiene, validate_community_rule_toml,
};
use broomie_platform::{
    DevToolchain, ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile,
    PrivilegeLevel, ProcessInfo, ProcessStatus, StandardPaths, sha256_hex,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn fake_profile(os: OsKind) -> PlatformProfile {
    PlatformProfile {
        os,
        arch: "x86_64".to_string(),
        hostname: "v06-cleaners-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
    }
}

fn make_proc(pid: u32, name: &str) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: vec![name.to_string()],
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
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open file for mtime");
    file.set_modified(target).expect("set modified time");
}

fn set_old_dir_tree(dir: &Path, days: u64) {
    let target = SystemTime::now() - Duration::from_secs(days * 86_400);
    let mut stack = vec![dir.to_path_buf()];
    let mut all = Vec::new();
    while let Some(cur) = stack.pop() {
        all.push(cur.clone());
        if let Ok(entries) = fs::read_dir(&cur) {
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
    all.reverse();
    for item in all {
        if item.is_file() {
            set_age_days(&item, days);
        } else {
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
                const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
                let f = OpenOptions::new()
                    .access_mode(FILE_WRITE_ATTRIBUTES)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                    .open(&item)
                    .expect("open dir for mtime on Windows");
                f.set_modified(target)
                    .expect("set dir modified time on Windows");
            }
            #[cfg(not(windows))]
            if let Ok(f) = fs::File::open(&item)
                && let Err(err) = f.set_modified(target)
            {
                eprintln!("skipping dir mtime update on {}: {err}", item.display());
            }
        }
    }
}

fn run_git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn f22b_cleanerml_import_and_static_safety_linter() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<cleaner id="example_app" os="linux macos">
  <label>Example App</label>
  <description>Example app caches</description>
  <running type="exe">example-app</running>
  <option id="logs">
    <label>Logs</label>
    <action command="delete" search="file" path="~/.cache/example/app.log"/>
  </option>
  <option id="glob_tmp">
    <label>Temp Globs</label>
    <action command="delete" search="walk.files" path="~/.cache/example/tmp/"/>
  </option>
  <option id="evil_root">
    <label>Root Wipe</label>
    <action command="delete" search="walk.all" path="/"/>
  </option>
  <option id="evil_home">
    <label>Home Wipe</label>
    <action command="delete" search="file" path="$HOME"/>
  </option>
  <option id="evil_ssh">
    <label>SSH Wipe</label>
    <action command="delete" search="file" path="~/.ssh/id_rsa"/>
  </option>
  <option id="evil_exec">
    <label>Exec Shell</label>
    <action command="exec" path="sh -c 'rm -rf /'"/>
  </option>
</cleaner>"#;

    let report = import_cleanerml_xml("community-pack.xml", xml);
    assert_eq!(report.source_label, "community-pack.xml");
    assert_eq!(report.imported_rules.len(), 1);
    assert!(
        report.rejected_entries.len() >= 4,
        "expected /, $HOME, .ssh, and exec rejections: {:?}",
        report.rejected_entries
    );
    assert!(
        report
            .rejected_entries
            .iter()
            .any(|r| r.contains("command='exec'"))
    );
    assert!(report.rejected_entries.iter().any(|r| r.contains(".ssh")));

    let imported = &report.imported_rules[0];
    assert_eq!(imported.id, "community.example_app");
    assert_eq!(imported.os, vec!["linux", "macos"]);
    assert_eq!(imported.process_names, vec!["example-app"]);
    assert_eq!(imported.targets.len(), 2);
    // High-blast-radius walk.files option was downgraded to Caution
    assert_eq!(imported.targets[0].risk, Some(RiskLevel::Safe));
    assert_eq!(imported.targets[1].risk, Some(RiskLevel::Caution));
    assert_eq!(imported.risk, RiskLevel::Caution);
    assert!(!report.warnings.is_empty());

    // Direct static linter rejections via validate_community_rule_toml
    for bad_path in [
        "/",
        "C:\\",
        "$HOME",
        "~",
        "~/.ssh/id_ed25519",
        "~/.gnupg/secring.gpg",
        "~/.aws/credentials",
        "~/.kube/config",
        "~/.claude.json",
        "~/.codex/auth.json",
        "~/.cache/foo/../../.ssh/id_rsa",
        "/*",
        "~/*",
    ] {
        let toml_str = format!(
            r#"
id = "community.bad"
name = "Bad Rule"
description = "Unsafe"
category = "App"
risk = "Safe"

[[targets]]
label = "Bad Target"
paths = ['{bad_path}']
"#
        );
        let res = validate_community_rule_toml(&toml_str);
        assert!(
            res.is_err(),
            "expected static linter to reject path '{bad_path}'"
        );
    }

    // Shell command embedded in notes / description is rejected
    let exec_toml = r#"
id = "community.shell"
name = "Shell Rule"
description = "Runs sh -c 'rm -rf ~'"
category = "App"
risk = "Safe"

[[targets]]
label = "Target"
paths = ["~/.cache/safe_dir"]
"#;
    assert!(validate_community_rule_toml(exec_toml).is_err());

    // Valid TOML with high-blast-radius glob downgrades to Caution and installs atomically
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let valid_glob_toml = r#"
id = "community.demo"
name = "Demo Cache"
description = "Demo cache rule"
category = "App"
risk = "Safe"

[[targets]]
label = "Demo Recursive Cache"
paths = ["~/.cache/demo_app/**"]
"#;
    let (validated, warnings) =
        validate_community_rule_toml(valid_glob_toml).expect("valid glob rule");
    assert_eq!(validated.risk, RiskLevel::Caution);
    assert_eq!(validated.targets[0].risk, Some(RiskLevel::Caution));
    assert!(!warnings.is_empty());
    assert!(lint_rule_definition(&validated).is_ok());

    // dry_run does not write
    let (dry_path, _, _) =
        install_validated_rule_toml(&paths, "demo-pack.toml", valid_glob_toml, true)
            .expect("dry run install");
    assert!(!dry_path.exists());

    // Invalid filenames rejected
    assert!(install_validated_rule_toml(&paths, "../escape.toml", valid_glob_toml, false).is_err());
    assert!(install_validated_rule_toml(&paths, "BadName.toml", valid_glob_toml, false).is_err());
    assert!(
        install_validated_rule_toml(&paths, "signatures.toml", valid_glob_toml, false).is_err()
    );

    // Real atomic install persists and reloads via load_rules
    let (installed_path, _, _) =
        install_validated_rule_toml(&paths, "demo-pack.toml", valid_glob_toml, false)
            .expect("install rule");
    assert!(installed_path.is_file());
    let loaded = load_rules(&paths).expect("load_rules");
    let reloaded = loaded
        .iter()
        .find(|r| r.id == "community.demo")
        .expect("installed community rule reloaded");
    assert_eq!(reloaded.risk, RiskLevel::Caution);

    let manifest = CommunityRulePackManifest {
        id: "community-demo".to_string(),
        name: "Community Demo Pack".to_string(),
        version: "1.0.0".to_string(),
        author: "Broomie".to_string(),
        license: "MIT".to_string(),
        rules_count: 1,
        sha256: sha256_hex(valid_glob_toml.as_bytes()),
    };
    assert_eq!(manifest.rules_count, 1);
}

#[test]
fn coding_agent_auth_memory_config_targets_are_unconditionally_protected() {
    let protected_paths = [
        "/home/u/.claude.json",
        "/home/u/.credentials.json",
        "/home/u/.claude/projects/repo-hash/memory/MEMORY.md",
        "/home/u/.claude/plans/plan.md",
        "/home/u/.claude/tasks/t1.json",
        "/home/u/.claude/skills/my-skill/SKILL.md",
        "/home/u/.claude/commands/review.md",
        "/home/u/.claude/agents/helper.md",
        "/home/u/.claude/hooks/pre.sh",
        "/home/u/.codex/auth.json",
        "/home/u/.codex/config.toml",
        "/home/u/.codex/sessions/s1.jsonl",
        "/home/u/.codex/sqlite/db.sqlite",
        "/home/u/.codex/memories/mem.md",
        "/home/u/.codex/skills/my-skill/SKILL.md",
        "/home/u/.gemini/oauth_creds.json",
        "/home/u/.gemini/google_accounts.json",
        "/home/u/.gemini/config/mcp_config.json",
        "/home/u/.gemini/antigravity/brain/conv-1/task.md",
        "/home/u/.gemini/antigravity-cli/brain/conv-2/notes.md",
        "/home/u/.local/share/opencode/auth.json",
        "/home/u/.local/share/amp/secrets.json",
        "/home/u/.config/goose/secrets.yaml",
        "/home/u/.factory/auth.json",
        "/home/u/.pi/agent/auth.json",
        "/home/u/.augment/session.json",
        "/home/u/.qwen/oauth_creds.json",
        "/home/u/.openclaw/credentials/token.json",
        "/home/u/.openclaw/workspace/notes.md",
        "/home/u/.mcp-auth/oauth.json",
        "/home/u/.copilot/mcp-secrets/key.json",
        "/home/u/.copilot/mcp-oauth-config/client.json",
        "/home/u/.continue/config.yaml",
        "/home/u/repo/CLAUDE.md",
        "/home/u/repo/AGENTS.md",
        "/home/u/repo/GEMINI.md",
        "/home/u/.local/share/zed/threads/threads-db.0.mdb",
    ];

    for raw in protected_paths {
        assert!(
            is_protected_cleaner_target(Path::new(raw)),
            "expected is_protected_cleaner_target('{raw}') == true"
        );
    }

    assert!(!is_protected_cleaner_target(Path::new(
        "/home/u/.claude/telemetry/events.json"
    )));
    assert!(!is_protected_cleaner_target(Path::new(
        "/home/u/.gemini/antigravity/browser_recordings/rec1"
    )));
}

fn path_to_file_uri(path: &Path) -> String {
    let slash = path.to_string_lossy().replace('\\', "/");
    if slash.starts_with('/') {
        format!("file://{slash}")
    } else {
        format!("file:///{slash}")
    }
}

fn same_canonical_path(a: &Path, b: &Path) -> bool {
    let ca = fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let cb = fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    ca == cb
}

#[tokio::test]
async fn agent_storage_sqlite_magic_lmdb_gc_checkpoints_playwright_and_registry() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. SQLite magic header check: valid SQLite accepted, Zed LMDB rejected
    let create_freelist_db = |path: &Path| {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir sqlite parent");
        }
        let conn = rusqlite::Connection::open(path).expect("open sqlite");
        conn.execute_batch(
            "PRAGMA auto_vacuum = NONE; CREATE TABLE t (b TEXT); INSERT INTO t SELECT hex(randomblob(2048)) FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 30) SELECT x FROM c); DELETE FROM t;",
        )
        .expect("seed freelist");
    };
    let valid_sqlite = root.join(".local/share/opencode/opencode.db");
    create_freelist_db(&valid_sqlite);
    assert!(is_valid_sqlite_file(&valid_sqlite));

    let zed_lmdb = root.join(".local/share/zed/threads/threads-db.0.mdb");
    write_bytes(&zed_lmdb, b"\x00\x00\x00\x00LMDB-NOT-SQLITE");
    assert!(!is_valid_sqlite_file(&zed_lmdb));

    // Kiro & Amazon Q db.sqlite (VACUUM ONLY), Codex logs_*.sqlite >250 MiB TRACE advisory
    let kiro_db = root.join(".kiro/db.sqlite");
    create_freelist_db(&kiro_db);
    let codex_logs_db = root.join(".codex/logs_1.sqlite");
    write_bytes(&codex_logs_db, b"SQLite format 3\0");
    OpenOptions::new()
        .write(true)
        .open(&codex_logs_db)
        .expect("open codex logs")
        .set_len(260 * 1024 * 1024)
        .expect("sparse len");

    // 2. Orphan vs live VS Code / Cursor workspaceStorage
    let live_ws_dir = root.join("live-project");
    fs::create_dir_all(&live_ws_dir).expect("mkdir live project");
    let live_ws_storage = root.join(".config/Cursor/User/workspaceStorage/hash-live");
    write_bytes(
        &live_ws_storage.join("workspace.json"),
        serde_json::json!({ "folder": path_to_file_uri(&live_ws_dir) })
            .to_string()
            .as_bytes(),
    );
    write_bytes(
        &live_ws_storage.join("state.vscdb"),
        b"SQLite format 3\0live",
    );

    let orphan_ws_storage = root.join(".config/Cursor/User/workspaceStorage/hash-orphan");
    let deleted_proj = root.join("deleted-project");
    write_bytes(
        &orphan_ws_storage.join("workspace.json"),
        serde_json::json!({ "folder": path_to_file_uri(&deleted_proj) })
            .to_string()
            .as_bytes(),
    );
    write_bytes(
        &orphan_ws_storage.join("state.vscdb"),
        b"SQLite format 3\0dead",
    );

    // 3. Antigravity browser_recordings (>14d vs recent)
    let old_rec = root.join(".gemini/antigravity/browser_recordings/rec-old");
    write_bytes(&old_rec.join("frames.bin"), b"recording-bytes");
    set_old_dir_tree(&old_rec, 20);
    let fresh_rec = root.join(".gemini/antigravity/browser_recordings/rec-fresh");
    write_bytes(&fresh_rec.join("frames.bin"), b"fresh-recording");

    // 4. Claude Code native versions GC (keep active symlink target + newest 1 backup)
    let v_old = root.join(".local/share/claude/versions/1.0.1");
    let v_backup = root.join(".local/share/claude/versions/1.0.2");
    let v_active = root.join(".local/share/claude/versions/1.0.3");
    write_bytes(&v_old, b"old-bin");
    write_bytes(&v_backup, b"backup-bin");
    write_bytes(&v_active, b"active-bin");
    set_age_days(&v_old, 30);
    set_age_days(&v_backup, 5);
    set_age_days(&v_active, 1);
    #[cfg(unix)]
    {
        fs::create_dir_all(root.join(".local/bin")).expect("mkdir bin");
        std::os::unix::fs::symlink(&v_active, root.join(".local/bin/claude"))
            .expect("symlink active claude");
    }

    // 5. Unreferenced ~/.claude/plugins/cache/*
    let active_plugin_cache = root.join(".claude/plugins/cache/official/active-plugin/1.0.0");
    write_bytes(&active_plugin_cache.join("plugin.js"), b"active");
    let orphan_plugin_cache = root.join(".claude/plugins/cache/official/stale-plugin/0.1.0");
    write_bytes(&orphan_plugin_cache.join("plugin.js"), b"stale");
    let installed_json = serde_json::json!({
        "plugins": {
            "active-plugin@official": [{ "installPath": active_plugin_cache }]
        }
    });
    write_bytes(
        &root.join(".claude/plugins/installed_plugins.json"),
        installed_json.to_string().as_bytes(),
    );

    // 6. OpenCode giant >500 MiB snapshot alert + Kiro shadow
    let giant_snap = root.join(".local/share/opencode/snapshot/snap-home/blob.bin");
    write_bytes(&giant_snap, b"snap");
    OpenOptions::new()
        .write(true)
        .open(&giant_snap)
        .expect("open giant snap")
        .set_len(520 * 1024 * 1024)
        .expect("sparse snap len");
    let kiro_shadow = root.join(".kiro/shadow/task1/pack.idx");
    write_bytes(&kiro_shadow, b"kiro-shadow");

    // 7. Playwright revision pruner (keep highest revision per prefix, prune older as Safe)
    write_bytes(
        &root.join(".cache/ms-playwright/chromium-1090/chrome"),
        b"old-chromium",
    );
    write_bytes(
        &root.join(".cache/ms-playwright/chromium-1140/chrome"),
        b"new-chromium",
    );
    write_bytes(
        &root.join(".cache/ms-playwright/firefox-1400/ff"),
        b"old-ff",
    );
    write_bytes(
        &root.join(".cache/ms-playwright/firefox-1465/ff"),
        b"new-ff",
    );
    write_bytes(&root.join(".cache/ms-playwright/webkit-2000/wk"), b"old-wk");
    write_bytes(&root.join(".cache/ms-playwright/webkit-2104/wk"), b"new-wk");
    write_bytes(
        &root.join(".cache/ms-playwright/chromium_headless_shell-1120/hs"),
        b"old-hs",
    );
    write_bytes(
        &root.join(".cache/ms-playwright/chromium_headless_shell-1140/hs"),
        b"new-hs",
    );

    let cancel = CancellationToken::new();
    let idle = MockProcessBackend::new(Vec::new(), 1);
    let report = scan_agent_storage_with_inspector(&paths, &idle, &cancel);

    // Advisories: Codex TRACE bloat + OpenCode giant snapshot
    assert!(
        report.advisories.iter().any(|a| a.contains("250 MiB")),
        "expected Codex logs_ TRACE advisory: {:?}",
        report.advisories
    );
    assert!(
        report.advisories.iter().any(|a| a.contains("500 MiB")),
        "expected OpenCode giant snapshot advisory: {:?}",
        report.advisories
    );

    // Verify Zed LMDB never appears
    assert!(!report.entries.iter().any(|e| e.path == zed_lmdb));

    let items = agent_storage_to_clean_items_with_inspector(&report, &idle);

    // OpenCode & Kiro DBs are SqliteVacuum ONLY
    let oc_item = items
        .iter()
        .find(|i| i.path == valid_sqlite)
        .expect("opencode.db item");
    assert_eq!(oc_item.method, CleanMethod::SqliteVacuum);
    let kiro_item = items
        .iter()
        .find(|i| i.path == kiro_db)
        .expect("kiro db.sqlite item");
    assert_eq!(kiro_item.method, CleanMethod::SqliteVacuum);

    // Orphan workspaceStorage surfaced as Moderate; live workspaceStorage NOT deleted
    let orphan_ws_item = items
        .iter()
        .find(|i| i.path == orphan_ws_storage)
        .expect("orphan workspaceStorage");
    assert_eq!(orphan_ws_item.risk, RiskLevel::Moderate);
    assert!(!orphan_ws_item.selected_by_default);
    assert!(!items.iter().any(|i| i.path == live_ws_storage));

    // Antigravity old recording is Moderate; fresh recording is excluded
    let rec_item = items
        .iter()
        .find(|i| i.path == old_rec)
        .expect("old recording");
    assert_eq!(rec_item.risk, RiskLevel::Moderate);
    assert!(!items.iter().any(|i| i.path == fresh_rec));

    // Claude native versions GC: v_old marked Safe & selected; v_backup & v_active kept
    if cfg!(unix) {
        let old_ver_item = items
            .iter()
            .find(|i| i.path == v_old)
            .expect("superseded claude version");
        assert_eq!(old_ver_item.risk, RiskLevel::Safe);
        assert!(old_ver_item.selected_by_default);
        assert!(!items.iter().any(|i| i.path == v_backup));
        assert!(!items.iter().any(|i| i.path == v_active));
    }

    // Claude unreferenced plugin cache flagged Safe; active plugin cache kept
    let stale_plugin_root = root.join(".claude/plugins/cache/official/stale-plugin");
    let stale_plugin_item = items
        .iter()
        .find(|i| i.path == stale_plugin_root)
        .expect("stale plugin cache");
    assert_eq!(stale_plugin_item.risk, RiskLevel::Safe);
    assert!(
        !items
            .iter()
            .any(|i| i.path == active_plugin_cache || active_plugin_cache.starts_with(&i.path))
    );

    // Playwright keeps highest revision per prefix and marks older Safe
    for old_rel in [
        ".cache/ms-playwright/chromium-1090",
        ".cache/ms-playwright/firefox-1400",
        ".cache/ms-playwright/webkit-2000",
        ".cache/ms-playwright/chromium_headless_shell-1120",
    ] {
        let pw_item = items
            .iter()
            .find(|i| i.path == root.join(old_rel))
            .unwrap_or_else(|| panic!("expected superseded Playwright item {old_rel}"));
        assert_eq!(pw_item.risk, RiskLevel::Safe);
        assert!(pw_item.selected_by_default);
    }
    for new_rel in [
        ".cache/ms-playwright/chromium-1140",
        ".cache/ms-playwright/firefox-1465",
        ".cache/ms-playwright/webkit-2104",
        ".cache/ms-playwright/chromium_headless_shell-1140",
    ] {
        assert!(
            !items.iter().any(|i| i.path == root.join(new_rel)),
            "newest Playwright revision {new_rel} must be preserved"
        );
    }

    // Kiro shadow checkpoint surfaced
    assert!(
        items
            .iter()
            .any(|i| i.path == root.join(".kiro/shadow/task1"))
    );

    // Registry registration check + all new TOML rules load cleanly
    let registry = CleanerRegistry::with_builtins(&paths).expect("with_builtins");
    assert!(registry.modules().iter().any(
        |m| m.meta().id == "ai.agent_storage" && m.meta().category == CleanerCategory::AiAgent
    ));
    for expected_rule_id in [
        "agent.antigravity",
        "agent.windsurf",
        "agent.kiro",
        "agent.goose",
        "agent.amp",
        "agent.droid",
        "agent.crush",
        "agent.junie",
        "agent.trae_void",
        "agent.warp",
        "agent.orchestrators",
        "agent.continue_extensions",
        "agent.pi_vibe_qwen_augment",
        "agent.openhands_openclaw",
    ] {
        assert!(
            registry
                .modules()
                .iter()
                .any(|m| m.meta().id == expected_rule_id),
            "missing registered agent rule {expected_rule_id}"
        );
    }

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
    let filtered = registry
        .scan_all(
            &ctx,
            &ScanFilter {
                categories: Some(vec![CleanerCategory::AiAgent]),
                only_ids: Some(vec!["ai.agent_storage".to_string()]),
                include_elevation_locked: false,
            },
            &cancel,
        )
        .await
        .expect("scan ai.agent_storage");
    assert!(!filtered.is_empty());
    assert!(filtered.iter().all(|i| i.cleaner_id == "ai.agent_storage"));

    // Ensure non-inspector scan + live process guard work too
    let _ = AgentStorageCleaner.meta();
    let _ = scan_agent_storage(&paths, &cancel);
    let live_kiro = MockProcessBackend::new(vec![make_proc(888, "kiro")], 1);
    let guarded_items = agent_storage_to_clean_items_with_inspector(&report, &live_kiro);
    let guarded_kiro = guarded_items
        .iter()
        .find(|i| i.path == kiro_db)
        .expect("guarded kiro item");
    assert_eq!(guarded_kiro.active_pids, vec![888]);
    assert!(!guarded_kiro.selected_by_default);
}

#[tokio::test]
async fn dev_cleaners_uv_prune_worktree_roots_git_stale_models_and_docker_sandbox() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. Python uv cache prune (Safe) + uv cache clean (Moderate)
    write_bytes(&root.join(".cache/uv/archive/wheel.whl"), b"uv-wheel");
    let mut profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    profile.toolchains = vec![DevToolchain::Uv];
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
    let py_items = PythonDevCleaner.scan(&ctx, &cancel).await.expect("py scan");
    let uv_cache_dir = root.join(".cache/uv").to_string_lossy().into_owned();
    let uv_clean = py_items
        .iter()
        .find(|i| {
            matches!(
                &i.method,
                CleanMethod::CliCommand { program, args }
                if program == "uv"
                    && args == &["cache", "clean", "--cache-dir", uv_cache_dir.as_str()]
            )
        })
        .expect("uv cache clean");
    assert_eq!(uv_clean.risk, RiskLevel::Moderate);
    let uv_prune = py_items
        .iter()
        .find(|i| {
            matches!(
                &i.method,
                CleanMethod::CliCommand { program, args }
                if program == "uv"
                    && args == &["cache", "prune", "--cache-dir", uv_cache_dir.as_str()]
            )
        })
        .expect("uv cache prune");
    assert_eq!(uv_prune.risk, RiskLevel::Safe);
    assert!(uv_prune.selected_by_default);

    // 2. 10+ worktree roots in HomeProjectScanner
    assert!(AGENT_WORKTREE_ROOTS.len() >= 10);
    for (idx, wt_rel) in AGENT_WORKTREE_ROOTS.iter().enumerate() {
        let proj = root.join(wt_rel).join(format!("proj-{idx}"));
        write_bytes(&proj.join("package.json"), br#"{"name":"wt"}"#);
        let nm_file = proj.join("node_modules/pkg/index.js");
        write_bytes(&nm_file, b"module.exports = {};");
        set_old_dir_tree(&proj, 30);
    }
    let home_items = HomeProjectScanner::with_root(root.to_path_buf())
        .scan(&ctx, &cancel)
        .await
        .expect("home project scan");
    for (idx, wt_rel) in AGENT_WORKTREE_ROOTS.iter().enumerate() {
        let expected_nm = root
            .join(wt_rel)
            .join(format!("proj-{idx}"))
            .join("node_modules");
        assert!(
            home_items.iter().any(|i| i.path == expected_nm),
            "expected worktree root {wt_rel} artifact to be discovered"
        );
    }

    // 3. GitWorktreeInfo stale clean/merged intact agent worktree detection
    let repo = root.join("git-main");
    fs::create_dir_all(&repo).expect("mkdir repo");
    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["config", "user.email", "test@example.com"]);
    run_git(&repo, &["config", "user.name", "Test"]);
    write_bytes(&repo.join("README.md"), b"init\n");
    run_git(&repo, &["add", "README.md"]);
    run_git(&repo, &["commit", "-m", "initial"]);

    let wt_clean_merged = root.join(".claude/worktrees/task-merged");
    let wt_dirty = root.join(".claude/worktrees/task-dirty");
    let wt_unmerged = root.join(".claude/worktrees/task-unmerged");
    fs::create_dir_all(wt_clean_merged.parent().unwrap()).expect("mkdir wt parent");

    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/merged",
            wt_clean_merged.to_str().unwrap(),
        ],
    );
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/dirty",
            wt_dirty.to_str().unwrap(),
        ],
    );
    write_bytes(&wt_dirty.join("uncommitted.txt"), b"wip\n");

    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/unmerged",
            wt_unmerged.to_str().unwrap(),
        ],
    );
    write_bytes(&wt_unmerged.join("ahead.txt"), b"ahead\n");
    run_git(&wt_unmerged, &["add", "ahead.txt"]);
    run_git(&wt_unmerged, &["commit", "-m", "unmerged work"]);

    let git_report = scan_git_hygiene(std::slice::from_ref(&repo), &cancel);
    let merged_info = git_report
        .worktrees
        .iter()
        .find(|w| same_canonical_path(&w.worktree_path, &wt_clean_merged))
        .expect("merged wt");
    assert!(merged_info.is_stale_agent_worktree);

    let dirty_info = git_report
        .worktrees
        .iter()
        .find(|w| same_canonical_path(&w.worktree_path, &wt_dirty))
        .expect("dirty wt");
    assert!(!dirty_info.is_stale_agent_worktree);

    let unmerged_info = git_report
        .worktrees
        .iter()
        .find(|w| same_canonical_path(&w.worktree_path, &wt_unmerged))
        .expect("unmerged wt");
    assert!(!unmerged_info.is_stale_agent_worktree);

    let wt_items = git_worktrees_to_clean_items(&git_report);
    assert!(
        wt_items
            .iter()
            .any(|i| same_canonical_path(&i.path, &wt_clean_merged) && !i.selected_by_default)
    );
    assert!(
        !wt_items
            .iter()
            .any(|i| same_canonical_path(&i.path, &wt_dirty))
    );
    assert!(
        !wt_items
            .iter()
            .any(|i| same_canonical_path(&i.path, &wt_unmerged))
    );

    // 4. AiModelRuntime::{FastEmbed, Chroma, Tabnine, Gpt4All} cross-harness dedup
    let shared_onnx = b"ONNX-SHARED-EMBEDDING-WEIGHTS-0123456789ABCDEF";
    write_bytes(&root.join("fe/bge-small/model.onnx"), shared_onnx);
    write_bytes(&root.join("chroma/all-mini/model.onnx"), shared_onnx);
    write_bytes(&root.join("tabnine/local.gguf"), b"tabnine-gguf");
    write_bytes(&root.join("gpt4all/mini.gguf"), b"gpt4all-gguf");

    let model_inv = scan_ai_models_with_roots(
        &AiModelRoots {
            fastembed_dirs: vec![root.join("fe")],
            chroma_dirs: vec![root.join("chroma")],
            tabnine_dirs: vec![root.join("tabnine")],
            gpt4all_dirs: vec![root.join("gpt4all")],
            ..Default::default()
        },
        &cancel,
    );
    let runtimes: Vec<AiModelRuntime> = model_inv.models.iter().map(|m| m.runtime).collect();
    assert!(runtimes.contains(&AiModelRuntime::FastEmbed));
    assert!(runtimes.contains(&AiModelRuntime::Chroma));
    assert!(runtimes.contains(&AiModelRuntime::Tabnine));
    assert!(runtimes.contains(&AiModelRuntime::Gpt4All));
    assert_eq!(model_inv.duplicate_clusters.len(), 1);
    assert_eq!(
        model_inv.duplicate_clusters[0].reclaimable_bytes,
        shared_onnx.len() as u64
    );

    // 5. Docker agent sandbox tagging in ContainerInventory
    assert_eq!(
        classify_agent_sandbox_tag("ghcr.io/all-hands-ai/openhands-runtime:0.9"),
        Some("openhands-runtime")
    );
    assert_eq!(
        classify_agent_sandbox_tag("sweb.eval.x86_64.django:latest"),
        Some("sweb.eval")
    );
    assert_eq!(
        classify_agent_sandbox_tag("nanoclaw-worker"),
        Some("nanoclaw")
    );
    assert_eq!(classify_agent_sandbox_tag("agent-sandbox"), Some("sandbox"));

    let inv = build_container_inventory_from_outputs(
        ContainerRuntimeKind::Docker,
        r#"{"Type":"Images","Reclaimable":"1GiB"}"#,
        None,
        Some(
            r#"{"Repository":"ghcr.io/all-hands-ai/openhands-runtime","Tag":"0.9","ID":"sha256:aaa","Size":"1GiB"}
{"Repository":"sweb.eval.x86_64","Tag":"latest","ID":"sha256:bbb","Size":"500MiB"}"#,
        ),
        Some(r#"{"Name":"nanoclaw_vol","Driver":"local","Size":"10MiB","Links":"0"}"#),
    );
    assert!(inv.notes.iter().any(|n| n.contains("openhands-runtime")));
    assert!(inv.notes.iter().any(|n| n.contains("sweb.eval")));
    assert!(inv.notes.iter().any(|n| n.contains("nanoclaw")));
    let _unused: PathBuf = root.to_path_buf();
}
