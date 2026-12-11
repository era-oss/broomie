#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

use broomie_cleaners::dev::{
    GoDevCleaner, NodeDevCleaner, OtherLangsDevCleaner, PythonDevCleaner, RustDevCleaner,
};
use broomie_cleaners::system::macos::should_skip_macos_library_cache;
use broomie_cleaners::system::{CommonSystemCleaner, should_skip_xdg_user_cache};
use broomie_cleaners::{
    AgentStorageKind, AiModelRoots, AiModelRuntime, AndroidGradleKind, CleanMethod, CleanerModule,
    ContainerRuntimeKind, HomeProjectScanner, RiskLevel, ScanContext, VmDiskRuntime,
    XcodeArtifactKind, agent_storage_to_clean_items, agent_storage_to_clean_items_with_inspector,
    android_gradle_to_clean_items, build_container_inventory_from_outputs, extract_quant_hint,
    git_worktrees_to_clean_items, measure_path_dedup_inodes, scan_agent_storage,
    scan_agent_storage_with_inspector, scan_ai_models, scan_ai_models_with_roots,
    scan_android_gradle_inventory, scan_git_hygiene, scan_toolchains_inventory_with_extra_nix,
    scan_vm_disk_inventory, scan_xcode_inventory, xcode_inventory_to_clean_items,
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
        hostname: "v04-dev-test".to_string(),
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

fn set_old_dir_tree(dir: &Path) {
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

    #[cfg(unix)]
    {
        for item in all {
            let status = Command::new("touch")
                .args(["-t", "202001010000"])
                .arg(&item)
                .status()
                .expect("touch");
            assert!(status.success());
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let target = SystemTime::now() - Duration::from_secs(365 * 86_400);
        for item in all {
            let file = OpenOptions::new()
                .access_mode(FILE_WRITE_ATTRIBUTES)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&item)
                .expect("open path for mtime");
            file.set_modified(target).expect("set modified time");
        }
    }
}

#[test]
fn f05_ollama_manifests_orphan_blobs_hf_dedup_and_cross_runtime_duplicates() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Build shared model weight bytes (>128 KiB so prefilter head+tail path is exercised too).
    let mut shared_weight = vec![0x47u8; 160 * 1024];
    shared_weight[160 * 1024 - 1] = 0xAA;
    let shared_sha = sha256_hex(&shared_weight);

    let mut non_dup_same_size = vec![0x47u8; 160 * 1024];
    non_dup_same_size[160 * 1024 - 1] = 0xBB; // Differs only at last byte!

    let config_bytes = br#"{"model_quantization":"Q4_K_M"}"#;
    let config_sha = sha256_hex(config_bytes);

    // 1. Ollama: manifest + referenced blobs + 1 orphan blob
    let ollama_root = root.join(".ollama/models");
    write_bytes(
        &ollama_root
            .join("blobs")
            .join(format!("sha256-{config_sha}")),
        config_bytes,
    );
    write_bytes(
        &ollama_root
            .join("blobs")
            .join(format!("sha256-{shared_sha}")),
        &shared_weight,
    );
    let orphan_bytes = b"dangling-ollama-blob-bytes";
    let orphan_sha = sha256_hex(orphan_bytes);
    write_bytes(
        &ollama_root
            .join("blobs")
            .join(format!("sha256-{orphan_sha}")),
        orphan_bytes,
    );
    let manifest_json = serde_json::json!({
        "schemaVersion": 2,
        "config": {
            "mediaType": "application/vnd.docker.container.image.v1+json",
            "digest": format!("sha256:{config_sha}"),
            "size": config_bytes.len()
        },
        "layers": [
            {
                "mediaType": "application/vnd.ollama.image.model",
                "digest": format!("sha256:{shared_sha}"),
                "size": shared_weight.len()
            }
        ]
    });
    write_bytes(
        &ollama_root.join("manifests/registry.ollama.ai/library/qwen2.5/7b-q4_K_M"),
        manifest_json.to_string().as_bytes(),
    );

    // 2. LM Studio: same shared weight file + same-size different-tail file
    write_bytes(
        &root.join(".cache/lm-studio/models/Qwen/Qwen2.5-7B-Q4_K_M.gguf"),
        &shared_weight,
    );
    write_bytes(
        &root.join(".lmstudio/models/Other/Other-Q8_0.gguf"),
        &non_dup_same_size,
    );

    // 3. MLX & ComfyUI
    write_bytes(
        &root.join(".cache/mlx/llama-fp16/weights.safetensors"),
        b"mlx-weights",
    );
    write_bytes(
        &root.join("ComfyUI/models/checkpoints/sdxl-fp16.safetensors"),
        b"sdxl-ckpt",
    );
    write_bytes(
        &root.join("ComfyUI/models/loras/detail.safetensors"),
        b"lora-ckpt",
    );

    // 4. HuggingFace Hub: two snapshots pointing to one shared blob + 1 orphan blob
    let hf_model = root.join(".cache/huggingface/hub/models--Qwen--Qwen2.5-7B-GGUF");
    let hf_orphan_path = hf_model.join("blobs/deadbeef00001111");
    write_bytes(&hf_orphan_path, b"hf-orphan-payload");
    fs::create_dir_all(hf_model.join("snapshots/rev1")).expect("mkdir rev1");
    fs::create_dir_all(hf_model.join("snapshots/rev2")).expect("mkdir rev2");
    #[cfg(unix)]
    {
        let hf_blob_path = hf_model.join("blobs").join(&shared_sha);
        write_bytes(&hf_blob_path, &shared_weight);
        std::os::unix::fs::symlink(
            format!("../../blobs/{shared_sha}"),
            hf_model.join("snapshots/rev1/qwen2.5-7b-q4_k_m.gguf"),
        )
        .expect("symlink rev1");
        std::os::unix::fs::symlink(
            format!("../../blobs/{shared_sha}"),
            hf_model.join("snapshots/rev2/qwen2.5-7b-q4_k_m.gguf"),
        )
        .expect("symlink rev2");
    }
    #[cfg(not(unix))]
    {
        // On Windows without symlink privileges, HF Hub stores snapshots directly without a
        // separate blobs/ copy; keep only the orphan blob inside blobs/.
        write_bytes(
            &hf_model.join("snapshots/rev1/qwen2.5-7b-q4_k_m.gguf"),
            &shared_weight,
        );
    }

    let cancel = CancellationToken::new();
    let inv = scan_ai_models(&paths, &cancel);

    // Verify quant extraction
    assert_eq!(
        extract_quant_hint("llama-3.2-q4_K_M.gguf").as_deref(),
        Some("q4_k_m")
    );
    assert_eq!(
        extract_quant_hint("model-Q8_0.gguf").as_deref(),
        Some("q8_0")
    );
    assert_eq!(
        extract_quant_hint("sdxl-fp16.safetensors").as_deref(),
        Some("fp16")
    );

    // Verify all 5 runtimes discovered
    let runtimes: Vec<AiModelRuntime> = inv.models.iter().map(|m| m.runtime).collect();
    assert!(runtimes.contains(&AiModelRuntime::Ollama));
    assert!(runtimes.contains(&AiModelRuntime::HuggingFace));
    assert!(runtimes.contains(&AiModelRuntime::LmStudio));
    assert!(runtimes.contains(&AiModelRuntime::Mlx));
    assert!(runtimes.contains(&AiModelRuntime::ComfyUi));

    // Verify HuggingFace deduplicated size (NOT doubled across rev1 & rev2!)
    let hf_entry = inv
        .models
        .iter()
        .find(|m| m.runtime == AiModelRuntime::HuggingFace)
        .expect("hf entry");
    assert_eq!(hf_entry.size_bytes, shared_weight.len() as u64);
    assert_eq!(hf_entry.quant.as_deref(), Some("q4_k_m"));

    // Verify orphan blobs in Ollama & HuggingFace
    #[cfg(unix)]
    {
        assert_eq!(inv.orphan_blobs.len(), 2);
        assert!(inv.orphan_blobs.iter().all(|b| b.is_orphan));
        assert_eq!(
            inv.orphan_bytes,
            (orphan_bytes.len() + b"hf-orphan-payload".len()) as u64
        );
    }
    #[cfg(not(unix))]
    {
        // CLN-17: when HF Hub snapshots use regular files (non-symlink fallback), blobs/ is not
        // misclassified as orphaned; only the Ollama orphan blob is flagged here.
        assert_eq!(inv.orphan_blobs.len(), 1);
        assert!(inv.orphan_blobs.iter().all(|b| b.is_orphan));
        assert_eq!(inv.orphan_bytes, orphan_bytes.len() as u64);
    }

    // Verify cross-runtime duplicate cluster (Ollama + LM Studio + HuggingFace = 3 copies)
    assert_eq!(inv.duplicate_clusters.len(), 1);
    let cluster = &inv.duplicate_clusters[0];
    assert_eq!(cluster.sha256_or_key, shared_sha);
    assert_eq!(cluster.size_bytes, shared_weight.len() as u64);
    assert_eq!(cluster.entries.len(), 3);
    assert_eq!(cluster.reclaimable_bytes, 2 * shared_weight.len() as u64);
    assert_eq!(inv.duplicate_reclaimable_bytes, cluster.reclaimable_bytes);

    // Verify scan_ai_models_with_roots also works on custom roots
    let custom = scan_ai_models_with_roots(
        &AiModelRoots {
            ollama_models_dirs: vec![ollama_root],
            ..Default::default()
        },
        &cancel,
    );
    assert_eq!(custom.models.len(), 1);
    assert_eq!(custom.orphan_blobs.len(), 1);
}

#[test]
fn f06_agent_storage_cursor_vacuum_claude_transcripts_and_cline_roo_checkpoints() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. Cursor state.vscdb >100 MiB (sparse file) and small VS Code state.vscdb (<100 MiB)
    let cursor_db = root.join(".config/Cursor/User/globalStorage/state.vscdb");
    write_bytes(&cursor_db, b"SQLite format 3\0");
    OpenOptions::new()
        .write(true)
        .open(&cursor_db)
        .expect("open cursor db")
        .set_len(120 * 1024 * 1024)
        .expect("set sparse len");

    let vscode_db = root.join(".config/Code/User/globalStorage/state.vscdb");
    write_bytes(&vscode_db, b"small-db");

    // 2. Claude Code: stale (>30d) and fresh (<=30d) transcripts, file-history, debug, settings.json
    let stale_jsonl = root.join(".claude/projects/my-proj/old-session.jsonl");
    write_bytes(&stale_jsonl, br#"{"type":"user"}"#);
    set_age_days(&stale_jsonl, 45);

    let active_jsonl = root.join(".claude/projects/my-proj/active-session.jsonl");
    write_bytes(&active_jsonl, br#"{"type":"user"}"#);

    let claude_fh = root.join(".claude/file-history/abc/v1.bak");
    write_bytes(&claude_fh, b"history-bytes");
    set_age_days(&claude_fh, 40);

    let claude_dbg = root.join(".claude/debug/debug.log");
    write_bytes(&claude_dbg, b"debug-log-bytes");
    set_age_days(&claude_dbg, 14);

    write_bytes(&root.join(".claude/settings.json"), br#"{"theme":"dark"}"#);

    // 3. Cline & Roo Code shadow-Git checkpoints
    let cline_cp = root.join(
        ".config/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/task1/checkpoints/pack.idx",
    );
    write_bytes(&cline_cp, b"cline-checkpoint-pack");
    set_age_days(&cline_cp, 35);

    let roo_cp = root.join(
        ".config/Cursor/User/globalStorage/rooveterinaryinc.roo-cline/tasks/task2/checkpoints/pack.idx",
    );
    write_bytes(&roo_cp, b"roo-checkpoint-pack");

    // 4. Codex & Aider (ensure .aider.chat.history.md is NOT targeted)
    let codex_log = root.join(".codex/log/codex.log");
    write_bytes(&codex_log, b"codex-log");
    set_age_days(&codex_log, 10);
    let aider_cache = root.join(".aider.tags.cache.v4/tags.db");
    write_bytes(&aider_cache, b"aider-tags");
    set_age_days(&aider_cache, 20);
    write_bytes(&root.join(".aider.chat.history.md"), b"# important chat");

    let cancel = CancellationToken::new();
    let report = scan_agent_storage(&paths, &cancel);

    // Large Cursor DB flagged with can_vacuum = true; small VS Code DB has can_vacuum = false
    let cursor_entry = report
        .entries
        .iter()
        .find(|e| e.path == cursor_db)
        .expect("cursor entry");
    assert_eq!(cursor_entry.kind, AgentStorageKind::CursorStateDb);
    assert!(cursor_entry.can_vacuum);
    assert!(!cursor_entry.is_selected_by_default);

    let vscode_entry = report
        .entries
        .iter()
        .find(|e| e.path == vscode_db)
        .expect("vscode entry");
    assert!(!vscode_entry.can_vacuum);

    // Active Claude transcript MUST NOT appear; stale transcript MUST appear
    assert!(report.entries.iter().any(|e| e.path == stale_jsonl));
    assert!(!report.entries.iter().any(|e| e.path == active_jsonl));
    assert!(
        report
            .entries
            .iter()
            .any(|e| e.kind == AgentStorageKind::ClaudeFileHistory)
    );
    assert!(
        report
            .entries
            .iter()
            .any(|e| e.kind == AgentStorageKind::ClineCheckpoints)
    );
    assert!(
        report
            .entries
            .iter()
            .any(|e| e.kind == AgentStorageKind::RooCheckpoints)
    );
    assert!(
        report
            .entries
            .iter()
            .any(|e| e.kind == AgentStorageKind::CodexLogs)
    );
    assert!(
        report
            .entries
            .iter()
            .any(|e| e.kind == AgentStorageKind::AiderCache)
    );
    assert!(
        !report
            .entries
            .iter()
            .any(|e| e.path.ends_with(".aider.chat.history.md"))
    );

    // cleanupPeriodDays advisory emitted
    assert!(
        report
            .advisories
            .iter()
            .any(|a| a.contains("cleanupPeriodDays"))
    );

    // Process guard check: live Cursor blocks vacuum auto-selection, idle allows vacuum
    let live_cursor = MockProcessBackend::new(vec![make_proc(999, "Cursor")], 1);
    let guarded_report = scan_agent_storage_with_inspector(&paths, &live_cursor, &cancel);
    let guarded_cursor = guarded_report
        .entries
        .iter()
        .find(|e| e.path == cursor_db)
        .expect("guarded cursor");
    assert!(!guarded_cursor.is_selected_by_default);
    assert!(
        guarded_cursor
            .safe_action_hint
            .contains("Active process guard")
    );

    let guarded_items = agent_storage_to_clean_items_with_inspector(&guarded_report, &live_cursor);
    let vacuum_item = guarded_items
        .iter()
        .find(|i| i.path == cursor_db)
        .expect("vacuum item");
    assert_eq!(vacuum_item.method, CleanMethod::SqliteVacuum);
    assert_eq!(vacuum_item.active_pids, vec![999]);
    assert!(!vacuum_item.selected_by_default);
    // Small VS Code DB (<100 MiB) must NOT be emitted as a clean item
    assert!(!guarded_items.iter().any(|i| i.path == vscode_db));

    let idle_inspector = MockProcessBackend::new(Vec::new(), 1);
    let idle_report = scan_agent_storage_with_inspector(&paths, &idle_inspector, &cancel);
    let idle_items = agent_storage_to_clean_items(&idle_report);
    let idle_vacuum = idle_items
        .iter()
        .find(|i| i.path == cursor_db)
        .expect("idle vacuum item");
    assert_eq!(idle_vacuum.method, CleanMethod::SqliteVacuum);
    // Stub 120 MiB DB has 0 free pages (`freelist_count == 0`), so VACUUM is not auto-selected.
    assert!(!idle_vacuum.selected_by_default);
}

#[tokio::test]
async fn f07_git_hygiene_orphaned_worktrees_bloat_and_dirty_project_guard() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // 1. Repo with orphaned worktree, locked orphaned worktree, live worktree, loose objects & LFS
    let repo_a = root.join("repo-a");
    fs::create_dir_all(repo_a.join(".git/objects/ab")).expect("mkdir objects");
    fs::create_dir_all(repo_a.join(".git/lfs/objects")).expect("mkdir lfs");
    write_bytes(&repo_a.join(".git/HEAD"), b"ref: refs/heads/main\n");
    write_bytes(
        &repo_a.join(".git/logs/refs/stash"),
        b"0000 1111 WIP on main\n1111 2222 WIP 2\n",
    );

    // 260 synthetic loose objects -> triggers bloat recommendation
    for i in 0..260u32 {
        write_bytes(
            &repo_a.join(format!(".git/objects/ab/obj_{i:04}")),
            b"loose-obj",
        );
    }
    write_bytes(&repo_a.join(".git/lfs/objects/lfs1"), b"lfs-payload");

    // Orphaned prunable worktree
    let orphan_wt_admin = repo_a.join(".git/worktrees/agent-dead");
    let missing_wt_checkout = root.join("deleted-agent-wt");
    write_bytes(
        &orphan_wt_admin.join("gitdir"),
        format!("{}/.git\n", missing_wt_checkout.display()).as_bytes(),
    );
    write_bytes(
        &orphan_wt_admin.join("HEAD"),
        b"ref: refs/heads/feat/orphan\n",
    );

    // Locked orphaned worktree (is_orphaned = true, is_prunable = false)
    let locked_wt_admin = repo_a.join(".git/worktrees/agent-locked");
    write_bytes(
        &locked_wt_admin.join("gitdir"),
        format!("{}/.git\n", root.join("missing-locked-wt").display()).as_bytes(),
    );
    write_bytes(&locked_wt_admin.join("locked"), b"locked by user\n");

    // Live worktree
    let live_wt_checkout = root.join("live-wt");
    fs::create_dir_all(&live_wt_checkout).expect("mkdir live wt");
    let live_wt_admin = repo_a.join(".git/worktrees/agent-live");
    write_bytes(
        &live_wt_admin.join("gitdir"),
        format!("{}/.git\n", live_wt_checkout.display()).as_bytes(),
    );

    let cancel = CancellationToken::new();
    let report = scan_git_hygiene(&[root.to_path_buf()], &cancel);

    let repo_info = report
        .repos
        .iter()
        .find(|r| r.repo_root == repo_a)
        .expect("repo_a info");
    assert_eq!(repo_info.branch.as_deref(), Some("main"));
    assert_eq!(repo_info.stash_count, 2);
    assert!(repo_info.loose_objects_estimate >= 260);
    #[cfg(unix)]
    let expected_lfs_bytes = {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(repo_a.join(".git/lfs/objects/lfs1"))
            .expect("lfs meta")
            .blocks()
            .saturating_mul(512)
    };
    #[cfg(not(unix))]
    let expected_lfs_bytes = b"lfs-payload".len() as u64;
    assert_eq!(repo_info.lfs_bytes, expected_lfs_bytes);
    assert!(repo_info.objects_bytes > 0);
    assert!(!repo_info.recommendations.is_empty());
    assert!(report.total_bloated_git_bytes > 0);

    let orphan_wt = report
        .worktrees
        .iter()
        .find(|w| w.worktree_name == "agent-dead")
        .expect("orphan wt");
    assert!(orphan_wt.is_orphaned);
    assert!(orphan_wt.is_prunable);
    assert_eq!(orphan_wt.branch.as_deref(), Some("feat/orphan"));

    let locked_wt = report
        .worktrees
        .iter()
        .find(|w| w.worktree_name == "agent-locked")
        .expect("locked wt");
    assert!(locked_wt.is_orphaned);
    assert!(!locked_wt.is_prunable);

    let live_wt = report
        .worktrees
        .iter()
        .find(|w| w.worktree_name == "agent-live")
        .expect("live wt");
    assert!(!live_wt.is_orphaned);

    let wt_items = git_worktrees_to_clean_items(&report);
    assert_eq!(wt_items.len(), 1);
    assert_eq!(wt_items[0].path, orphan_wt_admin);

    // 2. Test HomeProjectScanner Git-dirty guard using real `git init` projects
    let scan_root = root.join("projects");
    let dirty_proj = scan_root.join("dirty-rust");
    let clean_proj = scan_root.join("clean-rust");
    for proj in [&dirty_proj, &clean_proj] {
        fs::create_dir_all(proj).expect("mkdir proj");
        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(proj)
            .status()
            .expect("git init");
        assert!(status.success());
        write_bytes(
            &proj.join("Cargo.toml"),
            b"[package]\nname=\"p\"\nversion=\"0.1.0\"\n",
        );
        write_bytes(&proj.join(".gitignore"), b"target/\n");
        let add_ok = Command::new("git")
            .args(["add", "Cargo.toml", ".gitignore"])
            .current_dir(proj)
            .status()
            .expect("git add")
            .success();
        assert!(add_ok);
        let commit_ok = Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-q",
                "-m",
                "init",
            ])
            .current_dir(proj)
            .status()
            .expect("git commit")
            .success();
        assert!(commit_ok);
        write_bytes(&proj.join("target/debug/app.bin"), b"build-artifact");
        set_old_dir_tree(proj);
    }

    // Make dirty_proj dirty with an untracked file (while keeping mtimes old for target)
    write_bytes(&dirty_proj.join("uncommitted.rs"), b"// wip");

    let paths = StandardPaths::for_home(root.to_path_buf());
    let profile = fake_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let inspector = MockProcessBackend::new(Vec::new(), 1);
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

    let proj_items = HomeProjectScanner::with_root(&scan_root)
        .scan(&ctx, &cancel)
        .await
        .expect("project scan");

    let dirty_target = proj_items
        .iter()
        .find(|i| i.path == dirty_proj.join("target"))
        .expect("dirty target");
    assert!(!dirty_target.selected_by_default);
    assert!(
        dirty_target
            .notes
            .as_deref()
            .is_some_and(|n| n.contains("Git dirty")),
        "expected Git dirty note, got {:?}",
        dirty_target.notes
    );

    let clean_target = proj_items
        .iter()
        .find(|i| i.path == clean_proj.join("target"))
        .expect("clean target");
    assert!(clean_target.selected_by_default);
}

#[test]
fn f08_hardlink_cas_toolchains_xcode_android_docker_and_vm_inventories() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());
    let cancel = CancellationToken::new();

    // 1. Hardlink-aware CAS (measure_path_dedup_inodes + scan_toolchains_inventory)
    let pnpm_store = root.join(".local/share/pnpm/store");
    let blob_a = pnpm_store.join("v3/files/00/abcdef");
    let payload = vec![0x5Au8; 4096];
    write_bytes(&blob_a, &payload);
    #[cfg(unix)]
    {
        fs::create_dir_all(pnpm_store.join("links")).expect("mkdir links");
        fs::hard_link(&blob_a, pnpm_store.join("links/pkg1_index.js")).expect("hardlink 1");
        fs::hard_link(&blob_a, pnpm_store.join("links/pkg2_index.js")).expect("hardlink 2");

        let (dedup_bytes, unique_files) =
            measure_path_dedup_inodes(&pnpm_store, &cancel).expect("dedup measure");
        assert_eq!(dedup_bytes, 4096);
        assert_eq!(unique_files, 1);
    }

    write_bytes(
        &root.join(".cargo/registry/cache/crate.crate"),
        b"crate-bytes",
    );
    write_bytes(&root.join(".rustup/toolchains/stable/bin/rustc"), b"rustc");
    write_bytes(&root.join(".cache/uv/wheels/pkg.whl"), b"uv-wheel");
    write_bytes(
        &root.join(".local/share/mise/downloads/node.tar.gz"),
        b"mise",
    );
    let fake_nix = root.join("nix-store");
    write_bytes(&fake_nix.join("abc-pkg/lib/libfoo.so"), b"nix-lib");

    let tc_inv = scan_toolchains_inventory_with_extra_nix(&paths, Some(&fake_nix), &cancel);
    assert!(tc_inv.entries.len() >= 5);
    #[cfg(unix)]
    {
        let pnpm_entry = tc_inv
            .entries
            .iter()
            .find(|e| e.path == pnpm_store)
            .expect("pnpm entry");
        assert_eq!(pnpm_entry.apparent_bytes, 4096 * 3);
        assert_eq!(pnpm_entry.dedup_bytes, 4096);
        assert_eq!(pnpm_entry.hardlink_saved_bytes, 4096 * 2);
        assert!(tc_inv.total_hardlink_saved_bytes >= 4096 * 2);
    }

    // 2. Xcode inventory
    write_bytes(
        &root.join("Library/Developer/CoreSimulator/Images/iOS_17_5.dmg"),
        b"sim-dmg",
    );
    write_bytes(
        &root.join("Library/Developer/CoreSimulator/Devices/DEAD-BEEF/device.plist"),
        br#"<plist><dict><key>UDID</key><string>DEAD-BEEF</string><key>name</key><string>iPhone 14</string><key>state</key><integer>1</integer><key>isDeleted</key><true/></dict></plist>"#,
    );
    write_bytes(
        &root.join("Library/Developer/CoreSimulator/Devices/DEAD-BEEF/data/tmp/t.bin"),
        b"sim-tmp",
    );
    write_bytes(
        &root.join("Library/Developer/Xcode/UserData/Previews/Simulator Devices/p.dat"),
        b"preview",
    );
    write_bytes(
        &root.join("Library/Developer/Xcode/iOS DeviceSupport/17.5/Symbols"),
        b"symbols",
    );
    write_bytes(
        &root.join("Library/Developer/Xcode/Archives/2026-01-01/App.xcarchive/Info.plist"),
        b"archive",
    );

    let xcode_inv = scan_xcode_inventory(&paths, &cancel);
    assert_eq!(xcode_inv.runtime_dmg_count, 1);
    assert_eq!(xcode_inv.unavailable_simulator_count, 1);
    assert!(
        xcode_inv
            .entries
            .iter()
            .any(|e| e.kind == XcodeArtifactKind::CoreSimulatorRuntimeDmg)
    );
    assert!(
        xcode_inv
            .entries
            .iter()
            .any(|e| e.kind == XcodeArtifactKind::UnavailableSimulator)
    );
    assert!(
        xcode_inv
            .entries
            .iter()
            .any(|e| e.kind == XcodeArtifactKind::SwiftUiPreviews)
    );
    assert!(
        xcode_inv
            .entries
            .iter()
            .any(|e| e.kind == XcodeArtifactKind::DeviceSupport)
    );
    assert!(
        xcode_inv
            .entries
            .iter()
            .any(|e| e.kind == XcodeArtifactKind::Archives)
    );
    let xcode_items = xcode_inventory_to_clean_items(&xcode_inv);
    assert!(
        xcode_items
            .iter()
            .any(|i| i.risk == RiskLevel::Caution && !i.selected_by_default)
    );

    // 3. Android & Gradle inventory
    write_bytes(
        &root.join("Android/Sdk/ndk/25.2.9519653/source.properties"),
        b"ndk25",
    );
    write_bytes(
        &root.join("Android/Sdk/ndk/27.0.12077973/source.properties"),
        b"ndk27",
    );
    write_bytes(
        &root.join(".android/avd/Pixel_8_API_35.avd/userdata-qemu.img"),
        b"avd-img",
    );
    write_bytes(
        &root.join(".gradle/wrapper/dists/gradle-8.7-bin/hash/gradle.zip"),
        b"g87",
    );
    write_bytes(
        &root.join(".gradle/wrapper/dists/gradle-8.10.2-bin/hash/gradle.zip"),
        b"g810",
    );

    let android_inv = scan_android_gradle_inventory(&paths, &cancel);
    assert_eq!(
        android_inv.ndk_versions,
        vec!["25.2.9519653", "27.0.12077973"]
    );
    assert_eq!(android_inv.avd_names, vec!["Pixel_8_API_35"]);
    assert_eq!(android_inv.gradle_dist_count, 2);
    let old_ndk = android_inv
        .entries
        .iter()
        .find(|e| {
            e.kind == AndroidGradleKind::AndroidNdk && e.version.as_deref() == Some("25.2.9519653")
        })
        .expect("old ndk");
    assert!(old_ndk.is_superseded);
    let new_ndk = android_inv
        .entries
        .iter()
        .find(|e| {
            e.kind == AndroidGradleKind::AndroidNdk && e.version.as_deref() == Some("27.0.12077973")
        })
        .expect("new ndk");
    assert!(!new_ndk.is_superseded);
    let android_items = android_gradle_to_clean_items(&android_inv);
    assert!(
        android_items
            .iter()
            .any(|i| i.risk == RiskLevel::Safe && i.selected_by_default)
    );

    // 4. ContainerInventory parsing
    let df_json = r#"{"Type":"Images","Reclaimable":"2.5GB (50%)"}
{"Type":"Containers","Reclaimable":"500MB"}
{"Type":"Local Volumes","Reclaimable":"1GiB"}
{"Type":"Build Cache","Reclaimable":"750MiB"}"#;
    let buildx_ls = "NAME/NODE  DRIVER/ENDPOINT  STATUS  BUILDKIT  PLATFORMS\n\
                     default    docker\n\
                     mybuilder * docker-container running\n\
                     old-builder docker-container inactive\n";
    let images_json = r#"{"Repository":"alpine","Tag":"latest","ID":"sha256:111","Size":"7.5MB"}
{"Repository":"<none>","Tag":"<none>","ID":"sha256:222","Size":"100MiB"}"#;
    let volumes_json = r#"{"Name":"vol_unused","Driver":"local","Size":"256MiB","Links":"0"}
{"Name":"vol_used","Driver":"local","Size":"64MiB","Links":"1"}"#;

    let ctr_inv = build_container_inventory_from_outputs(
        ContainerRuntimeKind::Docker,
        df_json,
        Some(buildx_ls),
        Some(images_json),
        Some(volumes_json),
    );
    assert_eq!(ctr_inv.runtime, Some(ContainerRuntimeKind::Docker));
    assert_eq!(ctr_inv.images_reclaimable_bytes, 2_500_000_000);
    assert_eq!(ctr_inv.containers_reclaimable_bytes, 500_000_000);
    assert_eq!(ctr_inv.volumes_reclaimable_bytes, 1_073_741_824);
    assert_eq!(ctr_inv.buildx_reclaimable_bytes, 750 * 1_048_576);
    assert_eq!(ctr_inv.inactive_buildx_builders, vec!["old-builder"]);
    assert_eq!(ctr_inv.images.len(), 2);
    assert!(ctr_inv.images[1].dangling);
    assert_eq!(ctr_inv.volumes.len(), 2);
    assert!(ctr_inv.volumes[0].dangling);
    assert!(!ctr_inv.volumes[1].dangling);

    // 5. VM Disk Inventory (WSL2 + Docker.raw + OrbStack + Colima + Lima)
    let wsl_vhdx = if cfg!(windows) {
        paths
            .expand_template("%LOCALAPPDATA%/wsl/Ubuntu/ext4.vhdx")
            .unwrap()
    } else {
        root.join("AppData/Local/wsl/Ubuntu/ext4.vhdx")
    };
    write_bytes(&wsl_vhdx, b"vhdx-data");
    write_bytes(
        &root.join("Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"),
        b"docker-raw",
    );
    write_bytes(&root.join(".orbstack/data/disk.img"), b"orb-disk");
    write_bytes(&root.join(".colima/_lima/default/diffdisk"), b"colima-disk");
    write_bytes(&root.join(".lima/alpine/diffdisk"), b"lima-disk");

    let vm_inv = scan_vm_disk_inventory(&paths);
    let vm_runtimes: Vec<VmDiskRuntime> = vm_inv.disks.iter().map(|d| d.runtime).collect();
    assert!(vm_runtimes.contains(&VmDiskRuntime::DockerDesktop));
    assert!(vm_runtimes.contains(&VmDiskRuntime::OrbStack));
    assert!(vm_runtimes.contains(&VmDiskRuntime::Colima));
    assert!(vm_runtimes.contains(&VmDiskRuntime::Lima));
    let colima_disk = vm_inv
        .disks
        .iter()
        .find(|d| d.runtime == VmDiskRuntime::Colima)
        .expect("colima disk");
    assert!(
        colima_disk
            .compaction_plan
            .commands
            .iter()
            .any(|c| c.contains("colima"))
    );
    assert!(
        colima_disk
            .compaction_plan
            .commands
            .iter()
            .any(|c| c.contains("qemu-img"))
    );
    if cfg!(windows) {
        let wsl_disk = vm_inv
            .disks
            .iter()
            .find(|d| d.runtime == VmDiskRuntime::Wsl2)
            .expect("wsl disk");
        assert!(
            wsl_disk
                .compaction_plan
                .commands
                .iter()
                .any(|c| c.contains("Optimize-VHD"))
        );
    }
}

#[test]
fn v04_dev_scanners_respect_cancellation_and_reject_symlinks() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Symlink safety checks
    let outside_dir = root.join("outside-secret");
    write_bytes(&outside_dir.join("secret.gguf"), b"do-not-touch");
    #[cfg(unix)]
    {
        fs::create_dir_all(root.join(".cache/lm-studio/models")).expect("mkdir lms");
        std::os::unix::fs::symlink(&outside_dir, root.join(".cache/lm-studio/models/symlinked"))
            .expect("symlink");
        std::os::unix::fs::symlink(
            outside_dir.join("secret.gguf"),
            root.join(".cache/lm-studio/models/link.gguf"),
        )
        .expect("symlink file");

        let inv = scan_ai_models(&paths, &CancellationToken::new());
        assert!(inv.models.is_empty());

        let (dedup_bytes, files) = measure_path_dedup_inodes(
            &root.join(".cache/lm-studio/models/link.gguf"),
            &CancellationToken::new(),
        )
        .expect("symlink dedup");
        assert_eq!((dedup_bytes, files), (0, 0));
    }

    // Cancellation checks
    let cancelled = CancellationToken::new();
    cancelled.cancel();

    assert!(scan_ai_models(&paths, &cancelled).models.is_empty());
    assert!(scan_agent_storage(&paths, &cancelled).entries.is_empty());
    assert!(
        scan_git_hygiene(&[root.to_path_buf()], &cancelled)
            .repos
            .is_empty()
    );
    assert!(scan_xcode_inventory(&paths, &cancelled).entries.is_empty());
    assert!(
        scan_android_gradle_inventory(&paths, &cancelled)
            .entries
            .is_empty()
    );
    assert!(
        scan_toolchains_inventory_with_extra_nix(&paths, None, &cancelled)
            .entries
            .is_empty()
    );
    assert!(measure_path_dedup_inodes(root, &cancelled).is_err());
}

#[tokio::test]
async fn expanded_dev_caches_discover_all_requested_ecosystems_without_common_cache_duplicates() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Rust
    write_bytes(&root.join(".cargo/registry/cache/crate-a.crate"), b"rust1");
    write_bytes(&root.join(".cargo/registry/src/crate-a/lib.rs"), b"rust2");
    write_bytes(&root.join(".cargo/git/db/repo-a/pack"), b"rust3");
    write_bytes(&root.join(".cargo/git/checkouts/repo-a/lib.rs"), b"rust4");
    write_bytes(&root.join(".cache/sccache/obj"), b"rust5");

    // Go (build + mod cache)
    write_bytes(&root.join(".cache/go-build/00/obj"), b"go-build");
    write_bytes(
        &root.join("go/pkg/mod/cache/download/example.com/v1.0.0.zip"),
        b"go-mod",
    );

    // Node / JS (Bun, Turborepo, Deno)
    write_bytes(&root.join(".bun/install/cache/pkg.tgz"), b"bun-cache");
    write_bytes(&root.join(".cache/turbo/hash.tar.zst"), b"turbo-cache");
    write_bytes(&root.join(".cache/deno/deps/mod.js"), b"deno-cache");

    // Python (uv, pip, ruff, mypy, pre-commit, prek)
    write_bytes(&root.join(".cache/uv/archive/wheel.whl"), b"uv-cache");
    write_bytes(&root.join(".cache/pip/http/entry.bin"), b"pip-cache");
    write_bytes(&root.join(".cache/ruff/0.9.0/index"), b"ruff-cache");
    write_bytes(&root.join(".cache/mypy/3.12/mod.meta.json"), b"mypy-cache");
    write_bytes(
        &root.join(".cache/pre-commit/repo123/hook.py"),
        b"precommit-cache",
    );
    write_bytes(
        &root.join(".cache/prek/repos/a493c81a4fb2c117/.git/HEAD"),
        b"ref: refs/heads/main\n",
    );
    write_bytes(
        &root.join(".cache/prek/repos/a493c81a4fb2c117/hooks.py"),
        b"prek-cache",
    );

    // RubyGems, Dart Pub, Zig, Terraform + custom generic app cache for CommonSystemCleaner control
    write_bytes(&root.join(".gem/cache/rails-8.0.gem"), b"gem-cache");
    write_bytes(&root.join(".pub-cache/hosted/pub.dev/pkg.tar.gz"), b"dart");
    write_bytes(&root.join(".cache/zig/p/pkg.tar.gz"), b"zig-cache");
    write_bytes(
        &root.join(".terraform.d/plugin-cache/registry.terraform.io/p"),
        b"tf-cache",
    );
    write_bytes(&root.join(".cache/my-custom-app/blob.dat"), b"custom-app");

    let mut profile = fake_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    profile.toolchains = vec![DevToolchain::Uv, DevToolchain::Rust, DevToolchain::Go];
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

    let mut dev_items = Vec::new();
    dev_items.extend(RustDevCleaner.scan(&ctx, &cancel).await.expect("rust scan"));
    dev_items.extend(GoDevCleaner.scan(&ctx, &cancel).await.expect("go scan"));
    dev_items.extend(NodeDevCleaner.scan(&ctx, &cancel).await.expect("node scan"));
    dev_items.extend(
        PythonDevCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("python scan"),
    );
    dev_items.extend(
        OtherLangsDevCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("other_langs scan"),
    );

    let dev_labels: Vec<&str> = dev_items.iter().map(|i| i.label.as_str()).collect();
    for expected_label in [
        "Cargo Registry Cache (.crate archives)",
        "Cargo Registry Unpacked Sources",
        "Cargo Git DB",
        "Cargo Git Checkouts",
        "sccache Compiler Cache",
        "Go Build Cache (GOCACHE)",
        "Go Module Cache (GOMODCACHE)",
        "Bun Install Cache",
        "Turborepo Cache",
        "Deno Cache",
        "uv Package Cache",
        "pip Wheel & HTTP Cache",
        "Ruff Linter Cache",
        "mypy Type Cache",
        "pre-commit Hook Cache",
        "prek Hook Cache",
        "RubyGems Cache",
        "Dart / Flutter Pub Cache",
        "Zig Global Cache",
        "Terraform Plugin Cache",
    ] {
        assert!(
            dev_labels.contains(&expected_label),
            "missing expected dev cache label `{expected_label}` in {dev_labels:?}"
        );
    }

    // Verify CommonSystemCleaner skips all XDG dev caches and produces zero duplicate paths
    for skipped in [
        "uv",
        "pip",
        "go-build",
        "bun",
        "cargo",
        "ruff",
        "mypy",
        "pre-commit",
        "prek",
        "turbo",
        "deno",
        "zig",
        "gem",
        "dart",
        "terraform",
    ] {
        assert!(
            should_skip_xdg_user_cache(skipped),
            "expected XDG user cache skip for `{skipped}`"
        );
    }
    for mac_skipped in ["ruff", "mypy", "pre-commit", "prek", "turbo", "deno", "zig"] {
        assert!(
            should_skip_macos_library_cache(mac_skipped),
            "expected macOS Library/Caches skip for `{mac_skipped}`"
        );
    }

    let common_items = CommonSystemCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("common scan");
    let dev_paths: std::collections::HashSet<&Path> =
        dev_items.iter().map(|i| i.path.as_path()).collect();
    for item in &common_items {
        assert!(
            !dev_paths.contains(item.path.as_path()),
            "duplicate path between CommonSystemCleaner and dev cleaners: {}",
            item.path.display()
        );
    }
    assert!(
        common_items
            .iter()
            .any(|i| i.path == root.join(".cache/my-custom-app")),
        "expected unskipped custom cache in CommonSystemCleaner"
    );
    assert!(
        !common_items
            .iter()
            .any(|i| i.path == root.join(".cache/prek")),
        "CommonSystemCleaner must skip ~/.cache/prek owned by PythonDevCleaner"
    );
}
