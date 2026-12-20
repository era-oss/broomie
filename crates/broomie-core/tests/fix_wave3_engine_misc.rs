#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::time::Duration;

#[cfg(feature = "test-support")]
use broomie_core::MockCoreBackend;
use broomie_core::analyzer::InstallSnapshot;
#[cfg(unix)]
use broomie_core::cleaners::fs_util::is_excluded;
#[cfg(unix)]
use broomie_core::cleaners::{GitRepoOptimizePreset, GitRepoOptimizeRequest};
use broomie_core::config::BroomieConfig;
use broomie_core::monitor::{
    FlightBlastRadiusInput, build_flight_session_record, compute_flight_blast_radius,
};
use broomie_core::platform::{ElevationCredential, StandardPaths};
use broomie_core::recovery::{
    DdrescueOptions, EmergencyEvacuationItem, EmergencyEvacuationPriority, VaultConfig,
    VaultSnapshotItem, vault_protect_file_with_total,
};
use broomie_core::storage::{DirSnapshot, StorageDb, VaultEntryRecord};
use broomie_core::update::UpdatePackage;
use broomie_core::{
    AutoStartMode, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode, RealCoreBackend,
};
use chrono::{Duration as ChronoDuration, Utc};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn make_isolated_paths(root: &Path) -> StandardPaths {
    let home = root.join("home");
    fs::create_dir_all(&home).expect("create home");
    let paths = StandardPaths::for_home(home);
    fs::create_dir_all(&paths.config_dir).expect("create config_dir");
    fs::create_dir_all(&paths.data_dir).expect("create data_dir");
    fs::create_dir_all(&paths.cache_dir).expect("create cache_dir");
    fs::create_dir_all(&paths.temp_dir).expect("create temp_dir");
    paths
}

async fn run_cmd(
    backend: &dyn CoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, BroomieError> {
    let (tx, mut rx) = mpsc::channel(64);
    backend.execute(cmd, tx, CancellationToken::new()).await?;
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    Ok(out)
}

fn seed_flight_session(
    paths: &StandardPaths,
    session_id: &str,
    pid: u32,
    cwd: Option<&Path>,
    items: Vec<VaultSnapshotItem>,
) {
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    let now = Utc::now();
    let total_bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
    let blast = compute_flight_blast_radius(&FlightBlastRadiusInput {
        session_id: session_id.to_string(),
        pid,
        harness_id: "sh".to_string(),
        autonomy_flags: vec!["--dangerously-skip-permissions".to_string()],
        cwd: cwd.map(Path::to_path_buf),
        total_tokens: 0,
        estimated_usd: 0.0,
        disk_written_bytes: total_bytes,
        outbound_sockets: 0,
        files_mutated: 0,
        existing_timeline: Vec::new(),
        now,
    });
    let checkpoint_json = serde_json::to_string(&items).expect("serialize items");
    let rec = build_flight_session_record(&blast, now, None, "checkpointed", checkpoint_json)
        .expect("build record");
    db.upsert_agent_flight_session(&rec)
        .expect("upsert flight session");
}

#[cfg(unix)]
#[tokio::test]
async fn core13_flight_rewind_kills_agent_before_atomic_restore_and_preserves_extensions() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let workspace = paths.home.join("project");
    fs::create_dir_all(&workspace).expect("mkdir workspace");
    let canonical_ws = fs::canonicalize(&workspace).expect("canon workspace");
    let target = canonical_ws.join("main.rs");
    fs::write(&target, b"fn clean_checkpoint() {}\n").expect("write checkpoint source");

    let vault_root = paths.data_dir.join("flight_vault");
    let cfg = VaultConfig {
        enabled: true,
        watched_dirs: vec![canonical_ws.clone()],
        max_total_bytes: 64 * 1024 * 1024,
        retention_days: 7,
        vault_root,
        allow_hardlink_mode: false,
    };
    let protected =
        vault_protect_file_with_total(&target, &canonical_ws, &cfg, 0, &[]).expect("protect");
    let item = protected.outcome.entry;

    struct ChildKillGuard(Option<std::process::Child>);
    impl Drop for ChildKillGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                drop(c.kill());
                drop(c.wait());
            }
        }
    }

    // Spawn a runaway non-shell child process (`python3`) that overwrites `main.rs` until killed.
    let child = Command::new("python3")
        .args([
            "-c",
            "import sys, time\np = sys.argv[1]\nwhile True:\n    with open(p, 'wb') as f:\n        f.write(b'CORRUPTED_BY_AGENT')\n    time.sleep(0.02)\n",
            target.to_str().expect("utf8 path"),
        ])
        .spawn()
        .expect("spawn runaway writer");
    let child_pid = child.id();
    let mut child_guard = ChildKillGuard(Some(child));

    // Wait deterministically until the runaway writer has dirtied `main.rs`.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(bytes) = fs::read(&target)
                && bytes
                    .windows(b"CORRUPTED_BY_AGENT".len())
                    .any(|w| w == b"CORRUPTED_BY_AGENT")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("runaway python3 writer should dirty target within 5s");

    let session_id = "flight-term-runaway".to_string();
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    let now = Utc::now();
    let blast = compute_flight_blast_radius(&FlightBlastRadiusInput {
        session_id: session_id.clone(),
        pid: child_pid,
        harness_id: "python3".to_string(),
        autonomy_flags: vec!["--yolo".to_string()],
        cwd: Some(canonical_ws.clone()),
        total_tokens: 0,
        estimated_usd: 0.0,
        disk_written_bytes: item.size_bytes,
        outbound_sockets: 0,
        files_mutated: 0,
        existing_timeline: Vec::new(),
        now,
    });
    let rec = build_flight_session_record(
        &blast,
        now,
        None,
        "checkpointed",
        serde_json::to_string(std::slice::from_ref(&item)).expect("json"),
    )
    .expect("record");
    db.upsert_agent_flight_session(&rec).expect("upsert");
    drop(db);

    let backend = RealCoreBackend::new_with_paths(paths.clone()).expect("backend");
    let events = run_cmd(
        &backend,
        CoreCommand::RewindAgentFlightSession {
            session_id: session_id.clone(),
            terminate_agent: true,
            dry_run: false,
        },
    )
    .await
    .expect("rewind");

    let report = events
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::AgentFlightRewound(r) => Some(r),
            _ => None,
        })
        .expect("AgentFlightRewound");
    assert!(
        report.terminated_agent,
        "expected agent to be terminated: {report:?}"
    );
    assert_eq!(report.restored_count, 1);

    // Wait longer than the writer loop period; if restore had run before kill, the writer would
    // overwrite `main.rs` again before dying.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        fs::read(&target).expect("read restored target"),
        b"fn clean_checkpoint() {}\n"
    );
    if let Some(mut c) = child_guard.0.take() {
        drop(c.wait());
    }

    // No displaced `.broomie-rewind-old.*` or staging temp files left behind.
    let leftover: Vec<_> = fs::read_dir(&canonical_ws)
        .expect("read_dir")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(leftover, vec!["main.rs".to_string()]);

    // Atomic restore failure must keep live file intact and leave no staging debris.
    fs::write(&target, b"LIVE_MUST_SURVIVE").expect("write live file");
    fs::write(&item.vault_path, b"TAMPERED_HASH_MISMATCH").expect("tamper blob");
    let fail_session = "flight-tampered-999999-1";
    seed_flight_session(
        &paths,
        fail_session,
        999_999,
        Some(&canonical_ws),
        vec![item],
    );
    let fail_evs = run_cmd(
        &backend,
        CoreCommand::RewindAgentFlightSession {
            session_id: fail_session.to_string(),
            terminate_agent: false,
            dry_run: false,
        },
    )
    .await
    .expect("rewind with corrupt blob returns report");
    let fail_report = fail_evs
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::AgentFlightRewound(r) => Some(r),
            _ => None,
        })
        .expect("AgentFlightRewound");
    assert_eq!(fail_report.restored_count, 0);
    assert_eq!(fail_report.skipped_count, 1);
    assert_eq!(
        fs::read(&target).expect("live target must remain intact"),
        b"LIVE_MUST_SURVIVE"
    );
    let after_fail: Vec<_> = fs::read_dir(&canonical_ws)
        .expect("read_dir")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(after_fail, vec!["main.rs".to_string()]);
}

#[tokio::test]
async fn core15_read_only_backend_reads_telemetry_db_for_all_six_misc_queries() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let workspace = paths.home.join("ws");
    fs::create_dir_all(&workspace).expect("mkdir ws");
    let canon_ws = fs::canonicalize(&workspace).expect("canon ws");
    let watched_file = canon_ws.join("notes.txt");
    fs::write(&watched_file, b"flight-ro-check").expect("write notes");

    // Seed flight session + checkpoint item.
    let vault_cfg = VaultConfig {
        enabled: true,
        watched_dirs: vec![canon_ws.clone()],
        max_total_bytes: 64 * 1024 * 1024,
        retention_days: 7,
        vault_root: paths.data_dir.join("flight_vault"),
        allow_hardlink_mode: false,
    };
    let protected =
        vault_protect_file_with_total(&watched_file, &canon_ws, &vault_cfg, 0, &[]).expect("prot");
    seed_flight_session(
        &paths,
        "flight-ro-1234-100",
        1234,
        Some(&canon_ws),
        vec![protected.outcome.entry],
    );

    // Seed directory snapshots for JunkReport & CausalForensicsGraph.
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    let now = Utc::now();
    db.record_dir_snapshots(
        "snap-1",
        now - ChronoDuration::hours(2),
        &[DirSnapshot {
            dir_path: canon_ws.to_string_lossy().into_owned(),
            category: "Cache".to_string(),
            size_bytes: 1_000,
            file_count: 1,
        }],
    )
    .expect("snap-1");
    db.record_dir_snapshots(
        "snap-2",
        now - ChronoDuration::minutes(5),
        &[DirSnapshot {
            dir_path: canon_ws.to_string_lossy().into_owned(),
            category: "Cache".to_string(),
            size_bytes: 250_000,
            file_count: 10,
        }],
    )
    .expect("snap-2");

    // Seed Claude usage file + persist offsets via writable backend so read-only hits cache.
    let claude_proj = paths.home.join(".claude/projects/proj1");
    fs::create_dir_all(&claude_proj).expect("mkdir claude proj");
    let jsonl = claude_proj.join("sess.jsonl");
    let ts = (now - ChronoDuration::minutes(10)).to_rfc3339();
    fs::write(
        &jsonl,
        format!(
            "{{\"type\":\"assistant\",\"sessionId\":\"s1\",\"timestamp\":\"{ts}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":25}}}}}}\n"
        ),
    )
    .expect("write usage jsonl");
    drop(db);

    let rw = RealCoreBackend::new_with_paths(paths.clone()).expect("rw backend");
    let warm_evs = run_cmd(
        &rw,
        CoreCommand::ScanAgentUsage {
            persist_offsets: true,
        },
    )
    .await
    .expect("warm offsets");
    assert!(matches!(
        warm_evs.as_slice(),
        [CoreEvent::AgentUsageReady(r)] if r.files_scanned >= 1
    ));
    drop(rw);

    let ro = RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("ro backend");
    assert!(ro.is_read_only());

    // 1. ListAgentFlightSessions
    let list_evs = run_cmd(&ro, CoreCommand::ListAgentFlightSessions { limit: 10 })
        .await
        .expect("ro list flight");
    match list_evs.as_slice() {
        [CoreEvent::AgentFlightSessionsReady(items)] => {
            assert!(
                items.iter().any(|s| s.session_id == "flight-ro-1234-100"),
                "expected seeded flight session in read-only list, got {items:?}"
            );
        }
        other => panic!("unexpected list flight events: {other:?}"),
    }

    // 2. RewindAgentFlightSession { dry_run: true }
    let rewind_evs = run_cmd(
        &ro,
        CoreCommand::RewindAgentFlightSession {
            session_id: "flight-ro-1234-100".to_string(),
            terminate_agent: false,
            dry_run: true,
        },
    )
    .await
    .expect("ro dry-run rewind must succeed");
    match rewind_evs.as_slice() {
        [CoreEvent::AgentFlightRewound(rep)] => {
            assert!(rep.dry_run);
            assert_eq!(rep.restored_count, 1);
        }
        other => panic!("unexpected rewind events: {other:?}"),
    }

    // 3. GenerateJunkReport
    let junk_evs = run_cmd(&ro, CoreCommand::GenerateJunkReport { since_hours: 24 })
        .await
        .expect("ro junk report");
    match junk_evs.as_slice() {
        [CoreEvent::JunkReportReady(rep)] => {
            assert!(
                rep.total_growth_bytes >= 249_000,
                "expected SQLite dir growth in read-only junk report, got {rep:?}"
            );
        }
        other => panic!("unexpected junk report events: {other:?}"),
    }

    // 4. ScanAgentUsage { persist_offsets: false } must hit SQLite offset cache.
    let usage_evs = run_cmd(
        &ro,
        CoreCommand::ScanAgentUsage {
            persist_offsets: false,
        },
    )
    .await
    .expect("ro usage scan");
    match usage_evs.as_slice() {
        [CoreEvent::AgentUsageReady(rep)] => {
            assert!(
                rep.files_cache_hit >= 1,
                "expected cached SQLite offset hit in read-only mode, got {rep:?}"
            );
        }
        other => panic!("unexpected usage events: {other:?}"),
    }

    // 5. SampleMcpFirewall succeeds without helper and sees SQLite baselines.
    let fw_evs = run_cmd(&ro, CoreCommand::SampleMcpFirewall)
        .await
        .expect("ro sample mcp firewall");
    assert!(matches!(
        fw_evs.as_slice(),
        [CoreEvent::McpFirewallReady(_)]
    ));

    // 6. BuildCausalForensicsGraph reads SQLite snapshots in read-only mode.
    let graph_evs = run_cmd(
        &ro,
        CoreCommand::BuildCausalForensicsGraph { since_hours: 24 },
    )
    .await
    .expect("ro causal forensics");
    match graph_evs.as_slice() {
        [CoreEvent::CausalForensicsReady(g)] => {
            assert!(
                !g.nodes.is_empty(),
                "expected SQLite-backed causal graph nodes in read-only mode"
            );
        }
        other => panic!("unexpected graph events: {other:?}"),
    }
}

#[tokio::test]
async fn core17_list_dataset_statuses_runs_in_spawn_blocking() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let ro = RealCoreBackend::new_read_only_with_paths(paths).expect("ro backend");
    let evs = run_cmd(&ro, CoreCommand::ListDatasetStatuses)
        .await
        .expect("list dataset statuses");
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::DatasetStatusReady(list)] if !list.is_empty()
    ));
}

#[tokio::test]
async fn core18_evacuation_validates_source_containment_preserves_git_and_rejects_image_fallback() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let src_mount = tmp.path().join("src_mount");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&src_mount).expect("mkdir src_mount");
    fs::create_dir_all(&outside_dir).expect("mkdir outside");

    // 1. PlanEmergencyEvacuation preserves `.git` directory of a dirty git repository.
    let repo_dir = src_mount.join("dirty_repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    let init = Command::new("git")
        .args(["-C", repo_dir.to_str().expect("utf8"), "init", "-b", "main"])
        .output()
        .expect("git init");
    assert!(init.status.success(), "git init failed");
    fs::write(repo_dir.join("dirty.txt"), b"uncommitted-work").expect("write dirty");

    let backend = RealCoreBackend::new_with_paths(paths).expect("backend");
    let plan_evs = run_cmd(
        &backend,
        CoreCommand::PlanEmergencyEvacuation {
            device_id: "/dev/sda".to_string(),
            source_mount: src_mount.clone(),
            dest_dir: None,
        },
    )
    .await
    .expect("plan evacuation");
    let plan = plan_evs
        .into_iter()
        .find_map(|e| match e {
            CoreEvent::EmergencyEvacuationPlanReady(p) => Some(p),
            _ => None,
        })
        .expect("EmergencyEvacuationPlanReady");
    assert!(
        plan.items
            .iter()
            .any(|i| i.rel_dest_path.to_string_lossy().contains(".git")),
        "expected `.git` metadata to be preserved in evacuation plan, got {:?}",
        plan.items
    );

    // 2. Forged item escaping `plan.source_mount` must be rejected in BOTH dry_run and live.
    let outside_secret = outside_dir.join("secret.key");
    fs::write(&outside_secret, b"OUTSIDE_SECRET").expect("write outside");
    let mut forged_plan = *plan;
    forged_plan.items = vec![EmergencyEvacuationItem {
        priority: EmergencyEvacuationPriority::CriticalKeysAndDirtyGit,
        source_path: outside_secret.clone(),
        rel_dest_path: PathBuf::from("stolen.key"),
        size_bytes: 14,
        reason: "forged".to_string(),
        selected: true,
    }];
    let dest_dir = tmp.path().join("dest");
    fs::create_dir_all(&dest_dir).expect("mkdir dest");

    // Use a distinct mount or dry_run to check forged source rejection cleanly without needing 2 FS.
    let dry_evs = run_cmd(
        &backend,
        CoreCommand::ExecuteEmergencyEvacuation {
            plan: Box::new(forged_plan.clone()),
            dest_dir: outside_dir.clone(),
            allow_unknown_destination: true,
            include_disk_image_fallback: false,
            dry_run: true,
        },
    )
    .await;
    // Note: if `src_mount` and `outside_dir` share `st_dev` on Linux, SameDriveDestination triggers
    // unless tested against a distinct filesystem; when distinct FS exists (e.g. /dev/shm), forged
    // source must fail item-level containment even in dry_run!
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let src_dev = fs::metadata(&src_mount).expect("meta").dev();
        let mut candidates = vec![PathBuf::from("/var/tmp"), PathBuf::from("/tmp")];
        if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
            candidates.insert(0, PathBuf::from(runtime_dir));
        }
        if let Some(alt_td) = candidates.into_iter().find_map(|p| {
            let dev = fs::metadata(&p).ok()?.dev();
            if dev == src_dev {
                return None;
            }
            let td = tempfile::Builder::new()
                .prefix("evac_forged_")
                .tempdir_in(&p)
                .ok()?;
            let probe = td.path().join(".fs_write_probe");
            fs::write(&probe, b"ok").ok()?;
            fs::remove_file(&probe).ok()?;
            Some(td)
        }) {
            let forged_dry = run_cmd(
                &backend,
                CoreCommand::ExecuteEmergencyEvacuation {
                    plan: Box::new(forged_plan.clone()),
                    dest_dir: alt_td.path().to_path_buf(),
                    allow_unknown_destination: true,
                    include_disk_image_fallback: false,
                    dry_run: true,
                },
            )
            .await
            .expect("forged dry_run returns summary");
            let sum = forged_dry
                .into_iter()
                .find_map(|e| match e {
                    CoreEvent::EmergencyEvacuationCompleted(s) => Some(s),
                    _ => None,
                })
                .expect("summary");
            assert_eq!(sum.files_copied, 0);
            assert_eq!(sum.files_failed, 1);

            // Multi-chunk (> 64 KiB) streamed copy works cleanly.
            let big_src = src_mount.join("big.bin");
            let big_data = vec![0x5Au8; 256 * 1024 + 137];
            fs::write(&big_src, &big_data).expect("write big_src");
            let mut stream_plan = forged_plan.clone();
            stream_plan.items = vec![EmergencyEvacuationItem {
                priority: EmergencyEvacuationPriority::PersonalDocumentsAndPhotos,
                source_path: big_src,
                rel_dest_path: PathBuf::from("big.bin"),
                size_bytes: big_data.len() as u64,
                reason: "streamed".to_string(),
                selected: true,
            }];
            let stream_evs = run_cmd(
                &backend,
                CoreCommand::ExecuteEmergencyEvacuation {
                    plan: Box::new(stream_plan),
                    dest_dir: alt_td.path().to_path_buf(),
                    allow_unknown_destination: true,
                    include_disk_image_fallback: false,
                    dry_run: false,
                },
            )
            .await
            .expect("streamed copy");
            let stream_sum = stream_evs
                .into_iter()
                .find_map(|e| match e {
                    CoreEvent::EmergencyEvacuationCompleted(s) => Some(s),
                    _ => None,
                })
                .expect("summary");
            assert_eq!(stream_sum.files_copied, 1);
            assert_eq!(
                fs::read(alt_td.path().join("big.bin")).expect("read copied"),
                big_data
            );
        }
    }
    drop(dry_evs);

    // 3. `include_disk_image_fallback: true` must be cleanly rejected.
    let fallback_err = run_cmd(
        &backend,
        CoreCommand::ExecuteEmergencyEvacuation {
            plan: Box::new(forged_plan),
            dest_dir,
            allow_unknown_destination: true,
            include_disk_image_fallback: true,
            dry_run: false,
        },
    )
    .await
    .expect_err("include_disk_image_fallback must be cleanly rejected");
    assert!(
        fallback_err.to_string().contains("CreateDdrescueImage"),
        "unexpected fallback error: {fallback_err}"
    );
}

#[tokio::test]
async fn core19_prune_vault_expired_never_deletes_traversal_or_symlink_targets() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let vault_root = paths.data_dir.join("vault");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&vault_root).expect("mkdir vault");
    fs::create_dir_all(&outside_dir).expect("mkdir outside");

    let traversal_victim = outside_dir.join("victim_traversal.txt");
    let symlink_victim = outside_dir.join("victim_symlink.txt");
    fs::write(&traversal_victim, b"KEEP_TRAVERSAL").expect("write traversal victim");
    fs::write(&symlink_victim, b"KEEP_SYMLINK").expect("write symlink victim");

    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    let past = Utc::now() - ChronoDuration::days(10);
    db.insert_vault_entry(&VaultEntryRecord {
        id: "evil-traversal".to_string(),
        original_path: traversal_victim.to_string_lossy().into_owned(),
        vault_path: vault_root
            .join("../../outside/victim_traversal.txt")
            .to_string_lossy()
            .into_owned(),
        size_bytes: 14,
        blake3_hex: "0".repeat(64),
        created_at: past - ChronoDuration::days(1),
        expires_at: past,
        watched_root: outside_dir.to_string_lossy().into_owned(),
        used_cow_clone: false,
    })
    .expect("insert traversal row");

    #[cfg(unix)]
    {
        let link_in_vault = vault_root.join("evil_link.blob");
        std::os::unix::fs::symlink(&symlink_victim, &link_in_vault).expect("symlink");
        db.insert_vault_entry(&VaultEntryRecord {
            id: "evil-symlink".to_string(),
            original_path: symlink_victim.to_string_lossy().into_owned(),
            vault_path: link_in_vault.to_string_lossy().into_owned(),
            size_bytes: 12,
            blake3_hex: "0".repeat(64),
            created_at: past - ChronoDuration::days(1),
            expires_at: past,
            watched_root: outside_dir.to_string_lossy().into_owned(),
            used_cow_clone: false,
        })
        .expect("insert symlink row");
    }
    drop(db);

    let backend = RealCoreBackend::new_with_paths(paths).expect("backend");
    run_cmd(&backend, CoreCommand::PruneVaultExpired)
        .await
        .expect("prune");

    assert!(
        traversal_victim.exists(),
        "external file referenced via '..' traversal must NEVER be deleted"
    );
    assert!(
        symlink_victim.exists(),
        "external file targeted via vault symlink must NEVER be deleted"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn core20_optimize_git_repos_rejects_symlinks_and_is_excluded_uses_globs() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let real_repo = tmp.path().join("real_repo");
    fs::create_dir_all(&real_repo).expect("mkdir real_repo");
    assert!(
        Command::new("git")
            .args([
                "-C",
                real_repo.to_str().expect("utf8"),
                "init",
                "-b",
                "main"
            ])
            .output()
            .expect("git init")
            .status
            .success()
    );

    let symlink_repo = tmp.path().join("symlink_repo");
    std::os::unix::fs::symlink(&real_repo, &symlink_repo).expect("symlink repo_root");

    let fake_repo = tmp.path().join("symlink_dotgit_repo");
    fs::create_dir_all(&fake_repo).expect("mkdir fake_repo");
    std::os::unix::fs::symlink(real_repo.join(".git"), fake_repo.join(".git"))
        .expect("symlink .git");

    let backend = RealCoreBackend::new_with_paths(paths).expect("backend");
    let evs = run_cmd(
        &backend,
        CoreCommand::OptimizeGitRepos {
            targets: vec![
                GitRepoOptimizeRequest {
                    repo_root: symlink_repo,
                    preset: GitRepoOptimizePreset::StandardSafe,
                },
                GitRepoOptimizeRequest {
                    repo_root: fake_repo,
                    preset: GitRepoOptimizePreset::StandardSafe,
                },
            ],
            dry_run: true,
        },
    )
    .await
    .expect("optimize_git_repos");

    match evs.as_slice() {
        [CoreEvent::GitReposOptimized(summary)] => {
            assert_eq!(summary.attempted, 2);
            assert_eq!(summary.failed, 2);
            assert_eq!(summary.succeeded, 0);
        }
        other => panic!("unexpected GitReposOptimized summary: {other:?}"),
    }

    // Exclusion check handles globs without substring false-positives.
    let excludes = vec![
        "*.tmp".to_string(),
        "**/vendor/**".to_string(),
        "work".to_string(),
    ];
    assert!(is_excluded(Path::new("/tmp/proj/cache.tmp"), &excludes));
    assert!(is_excluded(
        Path::new("/tmp/proj/vendor/pkg/a.rs"),
        &excludes
    ));
    assert!(!is_excluded(
        Path::new("/home/user/network_cache/target"),
        &excludes
    ));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn core34_mock_read_only_rejects_all_previously_unguarded_mutators() {
    let ro_mock = MockCoreBackend::new().with_read_only(true);
    let tmp = TempDir::new().expect("tempdir");

    let mutating_cmds: Vec<(&str, CoreCommand)> = vec![
        (
            "SaveConfig",
            CoreCommand::SaveConfig(BroomieConfig::default()),
        ),
        (
            "CleanItemsElevated",
            CoreCommand::CleanItemsElevated {
                items: Vec::new(),
                mode: DeletionMode::DryRun,
                allow_active: false,
                credential: ElevationCredential::NativePrompt,
                allow_permanent_for_elevated: false,
            },
        ),
        (
            "ApplyUpdate",
            CoreCommand::ApplyUpdate {
                repo: "owner/broomie".to_string(),
                target_package: UpdatePackage::Cli,
                force: false,
            },
        ),
        (
            "ProtectFileInVault",
            CoreCommand::ProtectFileInVault {
                path: tmp.path().join("a.txt"),
                watched_root: None,
            },
        ),
        (
            "SetAutoStart",
            CoreCommand::SetAutoStart {
                enabled: false,
                mode: AutoStartMode::Daemon,
            },
        ),
        (
            "InstallSentinelService",
            CoreCommand::InstallSentinelService,
        ),
        (
            "UninstallSentinelService",
            CoreCommand::UninstallSentinelService,
        ),
        (
            "InstallRadarTimer",
            CoreCommand::InstallRadarTimer {
                interval_minutes: 60,
            },
        ),
        ("UninstallRadarTimer", CoreCommand::UninstallRadarTimer),
        (
            "InstallHygieneTimer",
            CoreCommand::InstallHygieneTimer {
                profile_name: "daily-safe".to_string(),
                interval_hours: Some(24),
            },
        ),
        (
            "UninstallHygieneTimer",
            CoreCommand::UninstallHygieneTimer {
                profile_name: "daily-safe".to_string(),
            },
        ),
        ("TakeJunkSnapshot", CoreCommand::TakeJunkSnapshot),
        (
            "AcknowledgeSentinelEvent",
            CoreCommand::AcknowledgeSentinelEvent { id: 1 },
        ),
        (
            "SetTouchId",
            CoreCommand::SetTouchId {
                enabled: false,
                dry_run: true,
                credential: ElevationCredential::NativePrompt,
            },
        ),
        (
            "SlimUniversalApps",
            CoreCommand::SlimUniversalApps {
                paths: Vec::new(),
                dry_run: false,
                credential: ElevationCredential::NativePrompt,
            },
        ),
        (
            "UninstallApp",
            CoreCommand::UninstallApp {
                app_identifier: "test-app".to_string(),
                remnants_only: true,
                mode: DeletionMode::DryRun,
                keep_data: true,
                selected_remnant_paths: None,
                credential: Default::default(),
                allow_permanent_for_elevated: false,
            },
        ),
        (
            "ApplySmartCareSafe",
            CoreCommand::ApplySmartCareSafe {
                items: Vec::new(),
                dry_run: true,
            },
        ),
        (
            "RunHygieneProfile",
            CoreCommand::RunHygieneProfile {
                profile_name: "daily-safe".to_string(),
                dry_run: true,
                scheduled: false,
            },
        ),
        (
            "CleanCollectorBasket",
            CoreCommand::CleanCollectorBasket {
                items: Vec::new(),
                mode: DeletionMode::DryRun,
                allow_nested_project_markers: false,
            },
        ),
        (
            "CreateDiskImage",
            CoreCommand::CreateDiskImage {
                source_path: tmp.path().join("src.img"),
                dest_img_path: tmp.path().join("dst.img"),
                resume_map_path: None,
                allow_unknown_destination: false,
            },
        ),
        (
            "CreateDdrescueImage",
            CoreCommand::CreateDdrescueImage {
                source_path: tmp.path().join("src.img"),
                image_path: tmp.path().join("dst.img"),
                mapfile_path: tmp.path().join("dst.map"),
                options: DdrescueOptions::default(),
            },
        ),
        (
            "GenerateDdrescueDomainMapfile",
            CoreCommand::GenerateDdrescueDomainMapfile {
                source_path: tmp.path().join("src.img"),
                output_mapfile_path: tmp.path().join("dom.map"),
                rescue_allocated_only: true,
                unlocked_session_id: None,
            },
        ),
        (
            "DeleteRecoverySession",
            CoreCommand::DeleteRecoverySession {
                session_id: "s1".to_string(),
            },
        ),
        (
            "SaveDiskSnapshot",
            CoreCommand::SaveDiskSnapshot {
                root: tmp.path().to_path_buf(),
                label: Some("snap".to_string()),
                max_depth: Some(4),
            },
        ),
        (
            "DeleteDiskSnapshot",
            CoreCommand::DeleteDiskSnapshot {
                id: "1".to_string(),
            },
        ),
        (
            "ExportDiskSnapshotNcdu",
            CoreCommand::ExportDiskSnapshotNcdu {
                snapshot_id: Some("1".to_string()),
                root: None,
                out_path: tmp.path().join("out.ncdu"),
            },
        ),
        (
            "DiffAndSaveInstallTrace",
            CoreCommand::DiffAndSaveInstallTrace {
                app_name: "app".to_string(),
                before: Box::new(InstallSnapshot {
                    id: "snap-0".to_string(),
                    label: "before".to_string(),
                    captured_at: Utc::now(),
                    roots: Vec::new(),
                    entries: BTreeMap::new(),
                    truncated: false,
                }),
            },
        ),
        (
            "DeleteInstallTrace",
            CoreCommand::DeleteInstallTrace {
                id: "t1".to_string(),
            },
        ),
        ("PruneVaultExpired", CoreCommand::PruneVaultExpired),
        ("EvaluateTriggersNow", CoreCommand::EvaluateTriggersNow),
        (
            "ExportMachineBundle",
            CoreCommand::ExportMachineBundle {
                out_path: Some(tmp.path().join("bundle.json")),
            },
        ),
    ];

    for (label, cmd) in mutating_cmds {
        let err = run_cmd(&ro_mock, cmd)
            .await
            .expect_err(&format!("{label} must fail on read-only MockCoreBackend"));
        assert!(
            matches!(err, BroomieError::ReadOnly(_)),
            "{label} expected BroomieError::ReadOnly, got {err:?}"
        );
    }

    // Read-only commands and dry-run allowances still succeed cleanly.
    run_cmd(&ro_mock, CoreCommand::DetectPlatform)
        .await
        .expect("DetectPlatform allowed");
    run_cmd(&ro_mock, CoreCommand::PickWindowTarget)
        .await
        .expect("PickWindowTarget allowed");
    run_cmd(&ro_mock, CoreCommand::EmptyTrash { dry_run: true })
        .await
        .expect("EmptyTrash dry_run allowed");
}
