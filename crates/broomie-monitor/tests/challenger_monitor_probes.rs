use std::path::PathBuf;
use std::time::Duration;

use broomie_monitor::{
    AgentReaper, AgentSignatures, ClassifierThresholds, IoTracker, JunkReport, ReapAction,
    build_junk_report, scan_agent_tree,
};
use broomie_platform::process::compute_protected_ancestors;
use broomie_platform::{
    MockProcessBackend, ProcessInfo, ProcessInspector, ProcessStatus, RecordedSignal, SignalKind,
};
use broomie_storage::{DirSnapshot, StorageDb};
use chrono::{Duration as ChronoDuration, Utc};

fn make_proc(pid: u32, ppid: Option<u32>, pgid: Option<u32>, name: &str) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid,
        pgid,
        name: name.to_string(),
        cmd: vec![name.to_string()],
        exe: None,
        cwd: None,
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
fn cyclic_ppids_in_protected_ancestors_and_agent_tree_terminate_safely() {
    // Self-loop (100 -> 100), 2-node cycle (300 -> 200 -> 300), and 3-node cycle (400 -> 401 -> 402 -> 400)
    let procs = vec![
        make_proc(100, Some(100), Some(100), "kitty"),
        make_proc(200, Some(300), Some(200), "zsh"),
        make_proc(300, Some(200), Some(300), "broomie"),
        make_proc(400, Some(402), Some(400), "claude"),
        make_proc(401, Some(400), Some(400), "mcp-server"),
        make_proc(402, Some(401), Some(400), "rust-analyzer"),
        make_proc(500, Some(500), Some(500), "codex"),
    ];

    // 1. compute_protected_ancestors must terminate without looping
    let protected = compute_protected_ancestors(300, &procs);
    assert!(protected.contains(&0));
    assert!(protected.contains(&1));
    assert!(protected.contains(&300));
    assert!(protected.contains(&200));

    let backend = MockProcessBackend::new(procs, 300);
    let backend_protected = backend.protected_ancestor_pids();
    assert!(backend_protected.contains(&300));
    assert!(backend_protected.contains(&200));

    // 2. scan_agent_tree must terminate without stack overflow or infinite loop
    let sigs = AgentSignatures::default();
    let snapshot = scan_agent_tree(&backend, &sigs, &ClassifierThresholds::default())
        .expect("scan_agent_tree must terminate on cyclic PPIDs");

    // Self-loop harness (500 -> 500) must still appear as a root
    assert!(
        snapshot.roots.iter().any(|n| n.pid == 500),
        "self-loop agent 500 should still be surfaced as root; got {:?}",
        snapshot.roots
    );

    // Document/verify whether mutually cyclic agent nodes (400->402->401->400) are preserved or dropped
    // Note: if 400, 401, 402 form a closed cycle of included nodes, all 3 have an included ancestor
    // so none get added to `root_pids` unless cycle-breaking promotes one to root.
    let mut found_pids = Vec::new();
    fn collect_pids(nodes: &[broomie_monitor::AgentNode], out: &mut Vec<u32>) {
        for n in nodes {
            out.push(n.pid);
            collect_pids(&n.children, out);
        }
    }
    collect_pids(&snapshot.roots, &mut found_pids);
    assert!(found_pids.contains(&500));
    // Verify the 3-node cycle didn't panic or loop (even if dropped or promoted)
    assert!(snapshot.total_agents >= 1);

    // 3. ForceTreeKill on a cyclic process graph must also terminate cleanly
    let reaper = AgentReaper::new(Duration::from_millis(5));
    let report = reaper
        .execute(
            &ReapAction::ForceTreeKill { pid: 400 },
            &snapshot,
            &backend,
            &backend,
            true,
        )
        .expect("ForceTreeKill dry-run on cyclic tree should terminate");
    assert!(report.dry_run);
}

#[test]
fn mutually_cyclic_harness_nodes_do_not_vanish_silently_probe() {
    // Specifically probe a 2-node mutual PPID cycle between two harnesses (600 <-> 601)
    let procs = vec![
        make_proc(1, None, Some(1), "systemd"),
        make_proc(300, Some(1), Some(300), "broomie"),
        make_proc(600, Some(601), Some(600), "claude"),
        make_proc(601, Some(600), Some(601), "codex"),
    ];
    let backend = MockProcessBackend::new(procs, 300);
    let sigs = AgentSignatures::default();
    let snapshot = scan_agent_tree(&backend, &sigs, &ClassifierThresholds::default())
        .expect("scan_agent_tree must terminate");

    // In a mutually cyclic included pair (600 <-> 601), both have find_included_ancestor == Some(_),
    // which causes total_agents == 0 if cycle roots aren't broken!
    assert_eq!(
        snapshot.total_agents, 2,
        "mutually cyclic agent processes (600 <-> 601) vanished from AgentTreeSnapshot (total_agents={})",
        snapshot.total_agents
    );
}

#[test]
fn reaper_refuses_to_kill_protected_parent_of_true_zombie_even_with_force() {
    // Zombie 450 has parent PID 1 (init)
    let mut zombie_of_init = make_proc(450, Some(1), Some(450), "chrome-headless");
    zombie_of_init.status = ProcessStatus::Zombie;

    // Zombie 451 has parent PID 200 (parent shell `zsh`, ancestor of broomie PID 300)
    let mut zombie_of_zsh = make_proc(451, Some(200), Some(451), "mcp-server");
    zombie_of_zsh.status = ProcessStatus::Zombie;

    let procs = vec![
        make_proc(1, None, Some(1), "systemd"),
        make_proc(100, Some(1), Some(100), "kitty"),
        make_proc(200, Some(100), Some(200), "zsh"),
        make_proc(300, Some(200), Some(300), "broomie"),
        zombie_of_init,
        zombie_of_zsh,
    ];

    let backend = MockProcessBackend::new(procs, 300);
    let sigs = AgentSignatures::default();
    let snapshot = scan_agent_tree(&backend, &sigs, &ClassifierThresholds::default())
        .expect("scan_agent_tree");
    assert_eq!(snapshot.zombie_count, 2);

    let reaper = AgentReaper::new(Duration::from_millis(5));

    // Case A: Zombie whose parent is PID 1, force_parent_kill = true
    let report_init = reaper
        .execute(
            &ReapAction::ReapZombieParent {
                zombie_pid: 450,
                parent_pid: 1,
                force_parent_kill: true,
            },
            &snapshot,
            &backend,
            &backend,
            false,
        )
        .expect("reap zombie parent pid 1");
    assert!(
        report_init.skipped_protected_pids.contains(&1),
        "PID 1 must be recorded in skipped_protected_pids: {report_init:?}"
    );
    assert!(report_init.reaped_pids.is_empty());
    assert!(backend.is_process_alive(1));
    assert!(
        backend.recorded_signals().is_empty(),
        "PID 1 must receive zero signals"
    );

    // Case B: Zombie whose parent is protected shell `zsh` (PID 200), force_parent_kill = true
    let report_zsh = reaper
        .execute(
            &ReapAction::ReapZombieParent {
                zombie_pid: 451,
                parent_pid: 200,
                force_parent_kill: true,
            },
            &snapshot,
            &backend,
            &backend,
            false,
        )
        .expect("reap zombie parent zsh");
    assert!(
        report_zsh.skipped_protected_pids.contains(&200),
        "protected shell PID 200 must be recorded in skipped_protected_pids: {report_zsh:?}"
    );
    assert!(report_zsh.reaped_pids.is_empty());
    assert!(backend.is_process_alive(200), "zsh must remain alive");

    // Verify neither SigTerm nor SigKill was ever sent to PID 200
    for sig in backend.recorded_signals() {
        if let RecordedSignal::Pid { pid, signal } = sig {
            assert!(
                !(pid == 200 && matches!(signal, SignalKind::SigTerm | SignalKind::SigKill)),
                "protected shell PID 200 must never receive SigTerm/SigKill, got {signal:?}"
            );
        }
    }

    // Case C: Also verify ForceTreeKill / GracefulKill targeting zsh (200) is skipped
    let report_tree = reaper
        .execute(
            &ReapAction::ForceTreeKill { pid: 200 },
            &snapshot,
            &backend,
            &backend,
            false,
        )
        .expect("force tree kill on zsh");
    assert!(report_tree.skipped_protected_pids.contains(&200));
    assert!(backend.is_process_alive(200));
}

#[test]
fn io_tracker_handles_pid_reuse_and_decreasing_written_bytes_without_underflow() {
    let mut tracker = IoTracker::new();

    let proc_with = |pid: u32, name: &str, written: u64| ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: vec![name.to_string()],
        exe: None,
        cwd: Some(PathBuf::from("/tmp")),
        status: ProcessStatus::Sleeping,
        cpu_percent: 0.0,
        memory_bytes: 1024,
        written_bytes: written,
        start_time_secs: 100,
        run_time_secs: 10,
        listening_ports: Vec::new(),
    };

    // Tick 1: baseline
    assert!(tracker.tick(&[proc_with(42, "cargo", 50_000)]).is_empty());

    // Tick 2: normal growth (+30_000)
    let s2 = tracker.tick(&[proc_with(42, "cargo", 80_000)]);
    assert_eq!(s2.len(), 1);
    assert_eq!(s2[0].bytes_written_delta, 30_000);
    assert!(s2[0].rate_bytes_per_sec.is_finite() && s2[0].rate_bytes_per_sec > 0.0);

    // Tick 3: PID 42 reused immediately (written_bytes drops from 80_000 to 5_000)
    let s3 = tracker.tick(&[proc_with(42, "node", 5_000)]);
    assert!(
        s3.is_empty(),
        "decreasing written_bytes on PID reuse must not underflow or emit bogus delta: {s3:?}"
    );

    // Tick 4: new process on PID 42 writes +4_000 -> delta must be 4_000 (from new baseline 5_000)
    let s4 = tracker.tick(&[proc_with(42, "node", 9_000)]);
    assert_eq!(s4.len(), 1);
    assert_eq!(s4[0].bytes_written_delta, 4_000);
    assert_eq!(s4[0].app_group, "nodejs");

    // Tick 5: unchanged written_bytes emits nothing
    let s5 = tracker.tick(&[proc_with(42, "node", 9_000)]);
    assert!(s5.is_empty());
}

#[test]
fn junk_report_handles_empty_db_and_negative_directory_delta() {
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let now = Utc::now();
    let since = now - ChronoDuration::hours(24);

    // 1. Empty DB
    let empty_report = build_junk_report(&db, since, 10).expect("empty report");
    assert!(empty_report.top_writers.is_empty());
    assert!(empty_report.dir_growth.is_empty());
    assert_eq!(empty_report.total_growth_bytes, 0);

    let empty_table = empty_report.to_table();
    assert!(empty_table.contains("0 B"));
    assert!(empty_table.contains("no process write samples"));
    assert!(empty_table.contains("no directory snapshots"));

    let empty_md = empty_report.to_markdown();
    assert!(empty_md.contains("# Junk Radar Report"));
    assert!(empty_md.contains("0 B"));

    let empty_json = empty_report.to_json().expect("empty json");
    let parsed_empty: JunkReport = serde_json::from_str(&empty_json).expect("parse empty json");
    assert_eq!(parsed_empty.total_growth_bytes, 0);

    // 2. Negative directory delta (directory shrank between snapshots)
    db.record_dir_snapshots(
        "s1",
        now - ChronoDuration::hours(12),
        &[
            DirSnapshot {
                dir_path: "/tmp/cache-shrank".to_string(),
                category: "Cache".to_string(),
                size_bytes: 16_384,
                file_count: 10,
            },
            DirSnapshot {
                dir_path: "/tmp/cache-grew".to_string(),
                category: "Logs".to_string(),
                size_bytes: 1_024,
                file_count: 1,
            },
        ],
    )
    .expect("record baseline");

    db.record_dir_snapshots(
        "s2",
        now,
        &[
            DirSnapshot {
                dir_path: "/tmp/cache-shrank".to_string(),
                category: "Cache".to_string(),
                size_bytes: 4_096,
                file_count: 2,
            },
            DirSnapshot {
                dir_path: "/tmp/cache-grew".to_string(),
                category: "Logs".to_string(),
                size_bytes: 2_048,
                file_count: 2,
            },
        ],
    )
    .expect("record latest");

    let shrink_report = build_junk_report(&db, since, 10).expect("shrink report");
    assert_eq!(shrink_report.dir_growth.len(), 2);
    assert_eq!(shrink_report.total_growth_bytes, -11_264);

    let shrank_entry = shrink_report
        .dir_growth
        .iter()
        .find(|d| d.dir_path == "/tmp/cache-shrank")
        .expect("shrank entry");
    assert_eq!(shrank_entry.delta_bytes, -12_288);

    let table = shrink_report.to_table();
    assert!(
        table.contains("-12.0 KiB"),
        "expected negative delta in table:\n{table}"
    );
    assert!(
        table.contains("-11.0 KiB"),
        "expected net negative growth in table:\n{table}"
    );

    let md = shrink_report.to_markdown();
    assert!(
        md.contains("-12.0 KiB"),
        "expected negative delta in markdown:\n{md}"
    );
    assert!(
        md.contains("-11.0 KiB"),
        "expected net negative growth in markdown:\n{md}"
    );

    let json = shrink_report.to_json().expect("shrink json");
    let parsed: JunkReport = serde_json::from_str(&json).expect("parse shrink json");
    assert_eq!(parsed.total_growth_bytes, -11_264);
}
