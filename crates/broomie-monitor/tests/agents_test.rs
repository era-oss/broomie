use std::path::PathBuf;
use std::time::Duration;

use broomie_monitor::{
    AgentReaper, AgentRole, AgentSignatures, AgentState, ClassifierThresholds, ReapAction,
    scan_agent_tree,
};
use broomie_platform::{
    MockProcessBackend, ProcessInfo, ProcessInspector, ProcessStatus, RecordedSignal, SignalKind,
    StandardPaths,
};
use tempfile::TempDir;

fn make_proc(pid: u32, ppid: Option<u32>, pgid: Option<u32>, name: &str) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid,
        pgid,
        name: name.to_string(),
        cmd: vec![name.to_string()],
        exe: None,
        cwd: Some(PathBuf::from("/tmp")),
        status: ProcessStatus::Sleeping,
        cpu_percent: 1.0,
        memory_bytes: 32 * 1024 * 1024,
        written_bytes: 0,
        start_time_secs: 1_700_000_000,
        run_time_secs: 30,
        listening_ports: Vec::new(),
    }
}

#[test]
fn embedded_signatures_cover_all_harnesses_and_user_overrides() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let sigs = AgentSignatures::load(&paths).expect("load embedded signatures");

    for harness in [
        "claude", "codex", "opencode", "gemini", "agy", "cursor", "windsurf", "aider", "goose",
        "cline", "roo", "amp", "copilot", "orca",
    ] {
        let proc = make_proc(500, Some(100), Some(500), harness);
        let matched = sigs.match_process(&proc);
        assert!(
            matches!(matched, Some((_, AgentRole::Harness))),
            "expected harness match for `{harness}`, got {matched:?}"
        );
    }

    let mcp = make_proc(501, Some(1), Some(501), "mcp-server");
    assert_eq!(
        sigs.match_process(&mcp).map(|(_, r)| r),
        Some(AgentRole::McpServer)
    );

    let browser = make_proc(502, Some(1), Some(502), "chrome-headless");
    assert_eq!(
        sigs.match_process(&browser).map(|(_, r)| r),
        Some(AgentRole::HeadlessBrowser)
    );

    let lsp = make_proc(503, Some(1), Some(503), "rust-analyzer");
    assert_eq!(
        sigs.match_process(&lsp).map(|(_, r)| r),
        Some(AgentRole::Lsp)
    );

    // Override + extend via user rules dir
    let user_agents_dir = paths.broomie_user_rules_dir().join("agents");
    std::fs::create_dir_all(&user_agents_dir).expect("create user agents rules dir");
    std::fs::write(
        user_agents_dir.join("signatures.toml"),
        r#"
[[harnesses]]
id = "custom_agent"
name = "Custom Agent"
process_names = ["my-custom-agent"]
cmd_patterns = ["my-custom-agent"]
"#,
    )
    .expect("write user override");

    let merged = AgentSignatures::load(&paths).expect("reload with overrides");
    let custom_proc = make_proc(600, Some(100), Some(600), "my-custom-agent");
    assert_eq!(
        merged.match_process(&custom_proc),
        Some(("custom_agent".to_string(), AgentRole::Harness))
    );
}

#[test]
fn classifier_detects_all_four_states_and_git_worktree() {
    let tmp = TempDir::new().expect("tempdir");

    // Regular git repo
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(repo_dir.join(".git")).expect("create .git dir");
    std::fs::write(repo_dir.join(".git/HEAD"), "ref: refs/heads/main\n").expect("write HEAD");

    // Linked git worktree
    let wt_dir = tmp.path().join("repo-wt");
    let wt_gitdir = repo_dir.join(".git/worktrees/feat-x");
    std::fs::create_dir_all(&wt_dir).expect("create wt_dir");
    std::fs::create_dir_all(&wt_gitdir).expect("create wt_gitdir");
    std::fs::write(
        wt_gitdir.join("HEAD"),
        "ref: refs/heads/feat/zombie-reaper\n",
    )
    .expect("write wt HEAD");
    std::fs::write(wt_gitdir.join("commondir"), "../..\n").expect("write commondir");
    std::fs::write(
        wt_dir.join(".git"),
        format!("gitdir: {}\n", wt_gitdir.display()),
    )
    .expect("write .git file");

    let mut active_claude = make_proc(400, Some(200), Some(400), "claude");
    active_claude.cwd = Some(repo_dir);
    active_claude.listening_ports = vec![3000];

    let mut attached_mcp = make_proc(401, Some(400), Some(400), "mcp-server");
    attached_mcp.cwd = Some(wt_dir.clone());

    let mut true_zombie = make_proc(402, Some(400), Some(400), "chrome-headless");
    true_zombie.status = ProcessStatus::Zombie;

    let mut orphan_browser = make_proc(500, Some(1), Some(500), "chrome-headless");
    orphan_browser.cwd = Some(wt_dir);

    let mut runaway_codex = make_proc(600, Some(200), Some(600), "codex");
    runaway_codex.cpu_percent = 96.5;
    runaway_codex.run_time_secs = 120;

    let procs = vec![
        make_proc(1, None, Some(1), "systemd"),
        make_proc(100, Some(1), Some(100), "kitty"),
        make_proc(200, Some(100), Some(200), "zsh"),
        make_proc(300, Some(200), Some(300), "broomie"),
        active_claude,
        attached_mcp,
        true_zombie,
        orphan_browser,
        runaway_codex,
    ];

    let backend = MockProcessBackend::new(procs, 300);
    let sigs = AgentSignatures::default();
    let snapshot = scan_agent_tree(&backend, &sigs, &ClassifierThresholds::default())
        .expect("scan_agent_tree should succeed");

    assert_eq!(snapshot.total_agents, 5);
    assert_eq!(snapshot.active_count, 2); // claude + attached mcp-server
    assert_eq!(snapshot.zombie_count, 1);
    assert_eq!(snapshot.orphan_count, 1);
    assert_eq!(snapshot.runaway_count, 1);

    let claude_node = snapshot
        .roots
        .iter()
        .find(|n| n.pid == 400)
        .expect("claude root");
    assert_eq!(claude_node.state, AgentState::Active);
    assert_eq!(claude_node.git_branch.as_deref(), Some("main"));
    assert!(!claude_node.is_git_worktree);
    assert_eq!(claude_node.listening_ports, vec![3000]);
    assert_eq!(claude_node.children.len(), 2);

    let mcp_node = claude_node
        .children
        .iter()
        .find(|n| n.pid == 401)
        .expect("attached mcp child");
    assert_eq!(mcp_node.state, AgentState::Active);
    assert_eq!(mcp_node.harness_id, "claude");
    assert_eq!(mcp_node.git_branch.as_deref(), Some("feat/zombie-reaper"));
    assert!(mcp_node.is_git_worktree);

    let zombie_node = claude_node
        .children
        .iter()
        .find(|n| n.pid == 402)
        .expect("zombie child");
    assert_eq!(zombie_node.state, AgentState::TrueZombie);

    let orphan_node = snapshot
        .roots
        .iter()
        .find(|n| n.pid == 500)
        .expect("orphan root");
    assert_eq!(orphan_node.state, AgentState::OrphanedHelper);

    let runaway_node = snapshot
        .roots
        .iter()
        .find(|n| n.pid == 600)
        .expect("runaway root");
    assert_eq!(runaway_node.state, AgentState::Runaway);
}

#[test]
fn reaper_handles_zombie_parent_semantics_and_self_protection() {
    let mut zombie = make_proc(402, Some(400), Some(400), "chrome-headless");
    zombie.status = ProcessStatus::Zombie;

    let procs = vec![
        make_proc(1, None, Some(1), "systemd"),
        make_proc(100, Some(1), Some(100), "kitty"),
        make_proc(200, Some(100), Some(200), "zsh"),
        make_proc(300, Some(200), Some(300), "broomie"),
        make_proc(400, Some(1), Some(400), "claude"),
        zombie,
    ];
    let backend = MockProcessBackend::new(procs, 300);
    let sigs = AgentSignatures::default();
    let snapshot = scan_agent_tree(&backend, &sigs, &ClassifierThresholds::default())
        .expect("scan_agent_tree");
    let reaper = AgentReaper::new(Duration::from_millis(10));

    // Self-protection blocks PID 0, 1, self (300), shell (200), terminal (100)
    for protected_pid in [0_u32, 1, 100, 200, 300] {
        let rep = reaper
            .execute(
                &ReapAction::GracefulKill { pid: protected_pid },
                &snapshot,
                &backend,
                &backend,
                false,
            )
            .expect("reap protected check");
        assert!(rep.skipped_protected_pids.contains(&protected_pid));
        assert!(rep.reaped_pids.is_empty());
    }
    assert!(backend.recorded_signals().is_empty());

    // Direct GracefulKill on TrueZombie refuses to send SIGKILL to the zombie PID
    let z_direct = reaper
        .execute(
            &ReapAction::GracefulKill { pid: 402 },
            &snapshot,
            &backend,
            &backend,
            false,
        )
        .expect("direct kill on zombie");
    assert_eq!(z_direct.failed.len(), 1);
    assert!(backend.recorded_signals().is_empty());

    // ReapZombieParent sends SIGCHLD to parent without killing zombie directly
    let z_sigchld = reaper
        .execute(
            &ReapAction::ReapZombieParent {
                zombie_pid: 402,
                parent_pid: 400,
                force_parent_kill: false,
            },
            &snapshot,
            &backend,
            &backend,
            false,
        )
        .expect("reap zombie parent sigchld");
    assert_eq!(z_sigchld.reaped_pids, vec![400]);
    assert_eq!(
        backend.recorded_signals(),
        vec![RecordedSignal::Pid {
            pid: 400,
            signal: SignalKind::SigChld,
        }]
    );

    // ReapZombieParent with force_parent_kill sends SIGCHLD then terminates parent if zombie still alive
    let z_force = reaper
        .execute(
            &ReapAction::ReapZombieParent {
                zombie_pid: 402,
                parent_pid: 400,
                force_parent_kill: true,
            },
            &snapshot,
            &backend,
            &backend,
            false,
        )
        .expect("reap zombie parent force");
    assert_eq!(z_force.reaped_pids, vec![400]);
    assert!(!backend.is_process_alive(400));
    assert_eq!(
        backend.recorded_signals(),
        vec![
            RecordedSignal::Pid {
                pid: 400,
                signal: SignalKind::SigChld,
            },
            RecordedSignal::Pid {
                pid: 400,
                signal: SignalKind::SigChld,
            },
            RecordedSignal::Pid {
                pid: 400,
                signal: SignalKind::SigTerm,
            },
        ]
    );
}

#[test]
fn reaper_tree_kill_all_orphans_and_dry_run() {
    let mut orphan_mcp = make_proc(500, Some(1), Some(500), "mcp-server");
    orphan_mcp.cmd = vec!["mcp-server".into()];

    let procs = vec![
        make_proc(1, None, Some(1), "systemd"),
        make_proc(200, Some(1), Some(200), "zsh"),
        make_proc(300, Some(200), Some(300), "broomie"),
        make_proc(400, Some(200), Some(400), "claude"),
        make_proc(401, Some(400), Some(400), "rust-analyzer"),
        orphan_mcp,
        make_proc(501, Some(1), Some(501), "chrome-headless"),
    ];
    let backend = MockProcessBackend::new(procs, 300);
    let sigs = AgentSignatures::default();
    let snapshot = scan_agent_tree(&backend, &sigs, &ClassifierThresholds::default())
        .expect("scan_agent_tree");
    let reaper = AgentReaper::new(Duration::from_millis(10));

    // Dry-run ReapAllOrphans sends zero signals
    let dry = reaper
        .execute(
            &ReapAction::ReapAllOrphans { force: false },
            &snapshot,
            &backend,
            &backend,
            true,
        )
        .expect("dry run reap all orphans");
    assert!(dry.dry_run);
    assert_eq!(dry.attempted_pids.len(), 2);
    assert!(dry.reaped_pids.is_empty());
    assert!(backend.recorded_signals().is_empty());

    // Execute ReapAllOrphans: reaps 500 & 501 while keeping active claude (400) & rust-analyzer (401)
    let orphan_report = reaper
        .execute(
            &ReapAction::ReapAllOrphans { force: false },
            &snapshot,
            &backend,
            &backend,
            false,
        )
        .expect("reap all orphans");
    assert_eq!(orphan_report.reaped_pids.len(), 2);
    assert!(!backend.is_process_alive(500));
    assert!(!backend.is_process_alive(501));
    assert!(backend.is_process_alive(400));
    assert!(backend.is_process_alive(401));

    // ForceTreeKill on claude (400) kills child (401) before parent (400)
    let tree_report = reaper
        .execute(
            &ReapAction::ForceTreeKill { pid: 400 },
            &snapshot,
            &backend,
            &backend,
            false,
        )
        .expect("force tree kill");
    assert_eq!(tree_report.reaped_pids, vec![401, 400]);
    assert!(!backend.is_process_alive(400));
    assert!(!backend.is_process_alive(401));
}

#[test]
fn signatures_avoid_false_positives_on_generic_tools_and_paths() {
    let sigs = AgentSignatures::default();

    let mut git_stdio = make_proc(700, Some(1), Some(700), "git");
    git_stdio.cmd = vec!["git".into(), "upload-pack".into(), "--stdio".into()];
    assert_eq!(sigs.match_process(&git_stdio), None);

    let mut vim_claude_path = make_proc(701, Some(1), Some(701), "vim");
    vim_claude_path.cmd = vec!["vim".into(), "/home/u/claude/notes.md".into()];
    assert_eq!(sigs.match_process(&vim_claude_path), None);

    let mut rg_antigravity = make_proc(702, Some(1), Some(702), "rg");
    rg_antigravity.cmd = vec!["rg".into(), "antigravity".into(), "src/".into()];
    assert_eq!(sigs.match_process(&rg_antigravity), None);

    let mut psql_cascade = make_proc(703, Some(1), Some(703), "psql");
    psql_cascade.cmd = vec!["psql".into(), "--cascade".into()];
    assert_eq!(sigs.match_process(&psql_cascade), None);

    let mut broomie_mcp = make_proc(704, Some(1), Some(704), "broomie");
    broomie_mcp.cmd = vec!["broomie".into(), "mcp".into()];
    assert_eq!(sigs.match_process(&broomie_mcp), None);

    let mut node_claude = make_proc(705, Some(1), Some(705), "node");
    node_claude.cmd = vec![
        "node".into(),
        "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js".into(),
    ];
    assert_eq!(
        sigs.match_process(&node_claude),
        Some(("claude".to_string(), AgentRole::Harness))
    );
}

#[test]
fn classifier_detects_reused_parent_pid_and_non_systemd_subreapers() {
    let mut newer_reused_parent = make_proc(250, Some(1), Some(250), "zsh");
    newer_reused_parent.start_time_secs = 2_000_000_000;

    let mut older_orphan = make_proc(450, Some(250), Some(450), "mcp-server");
    older_orphan.start_time_secs = 1_700_000_000;

    let tini = make_proc(260, Some(1), Some(260), "tini");
    let tini_orphan = make_proc(460, Some(260), Some(460), "rust-analyzer");

    let procs = vec![
        make_proc(1, None, Some(1), "systemd"),
        make_proc(300, Some(1), Some(300), "broomie"),
        newer_reused_parent,
        older_orphan,
        tini,
        tini_orphan,
    ];
    let backend = MockProcessBackend::new(procs, 300);
    let sigs = AgentSignatures::default();
    let snap = scan_agent_tree(&backend, &sigs, &ClassifierThresholds::default()).unwrap();

    let reused_node = snap.roots.iter().find(|n| n.pid == 450).unwrap();
    assert_eq!(reused_node.state, AgentState::OrphanedHelper);

    let tini_node = snap.roots.iter().find(|n| n.pid == 460).unwrap();
    assert_eq!(tini_node.state, AgentState::OrphanedHelper);
}

#[test]
fn reaper_protects_non_ancestor_session_parents_and_handles_pid_reuse_and_zombies() {
    use broomie_platform::{PlatformError, ProcessSignaler};
    use std::sync::Mutex;

    // 1. Non-ancestor desktop compositor (`hyprland`) owning a zombie must never be killed.
    let mut zombie = make_proc(402, Some(800), Some(800), "chrome-headless");
    zombie.status = ProcessStatus::Zombie;
    let procs = vec![
        make_proc(1, None, Some(1), "systemd"),
        make_proc(300, Some(1), Some(300), "broomie"),
        make_proc(800, Some(1), Some(800), "Hyprland"),
        zombie,
    ];
    let backend = MockProcessBackend::new(procs, 300);
    let sigs = AgentSignatures::default();
    let snap = scan_agent_tree(&backend, &sigs, &ClassifierThresholds::default()).unwrap();
    let reaper = AgentReaper::new(Duration::from_millis(10));
    let rep = reaper
        .execute(
            &ReapAction::ReapZombieParent {
                zombie_pid: 402,
                parent_pid: 800,
                force_parent_kill: true,
            },
            &snap,
            &backend,
            &backend,
            false,
        )
        .unwrap();
    assert!(rep.skipped_protected_pids.contains(&800));
    assert!(backend.is_process_alive(800));
    assert!(!backend.recorded_signals().iter().any(|s| matches!(
        s,
        RecordedSignal::Pid {
            pid: 800,
            signal: SignalKind::SigTerm | SignalKind::SigKill
        }
    )));

    // 2. PID reuse between SIGTERM and SIGKILL must NOT send SIGKILL to the recycled PID.
    struct PidReuseBackend {
        phase: Mutex<u32>,
        signals: Mutex<Vec<SignalKind>>,
    }
    impl ProcessInspector for PidReuseBackend {
        fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
            let phase = *self.phase.lock().unwrap();
            let mut p = make_proc(900, Some(1), Some(900), "mcp-server");
            p.start_time_secs = if phase == 0 { 1000 } else { 2000 };
            Ok(vec![make_proc(1, None, Some(1), "systemd"), p])
        }
        fn is_process_alive(&self, pid: u32) -> bool {
            pid == 900 || pid == 1
        }
        fn current_pid(&self) -> u32 {
            300
        }
        fn protected_ancestor_pids(&self) -> Vec<u32> {
            vec![0, 1, 300]
        }
    }
    impl ProcessSignaler for PidReuseBackend {
        fn send_signal(&self, _pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
            self.signals.lock().unwrap().push(signal);
            if signal == SignalKind::SigTerm {
                *self.phase.lock().unwrap() = 1;
            }
            Ok(())
        }
        fn send_signal_pgid(&self, _pgid: u32, _signal: SignalKind) -> Result<(), PlatformError> {
            Ok(())
        }
        fn terminate_tree(&self, _root_pid: u32, _force: bool) -> Result<Vec<u32>, PlatformError> {
            Ok(Vec::new())
        }
    }

    let reuse_backend = PidReuseBackend {
        phase: Mutex::new(0),
        signals: Mutex::new(Vec::new()),
    };
    let reuse_snap =
        scan_agent_tree(&reuse_backend, &sigs, &ClassifierThresholds::default()).unwrap();
    let reuse_rep = reaper
        .execute(
            &ReapAction::GracefulKill { pid: 900 },
            &reuse_snap,
            &reuse_backend,
            &reuse_backend,
            false,
        )
        .unwrap();
    assert!(reuse_rep.reaped_pids.contains(&900));
    assert_eq!(
        *reuse_backend.signals.lock().unwrap(),
        vec![SignalKind::SigTerm]
    );
}
