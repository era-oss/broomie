#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File};
use std::path::Path;
use std::process::Command;
use std::time::{Duration as StdDuration, SystemTime};

use broomie_monitor::{
    AgentQuotaPolicy, AgentQuotaResourceKind, AlertNotification, BackupAuditPolicy,
    BackupAuditRoots, BackupGapSeverity, BackupHealthReport, BackupProviderKind,
    CrownJewelAssetKind, DiskStats, GuardExclusionReason, HarnessQuotaRule, HealthGrade,
    ResourceSnapshot, TriggerActionKind, TriggerComparator, TriggerEvaluationContext,
    TriggerEvaluator, TriggerMetric, apply_backup_health_report, audit_backup_coverage_with,
    audit_backups, audit_backups_with, compute_health_score, compute_health_score_with_backups,
    evaluate_agent_quotas_with_processes, parse_tmutil_timestamps,
};
use broomie_platform::{ProcessInfo, ProcessStatus, StandardPaths};
use broomie_storage::TriggerRuleRecord;
use chrono::{DateTime, Duration, Utc};

fn write_bytes(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(path, bytes).expect("write bytes");
}

fn set_mtime_hours_ago(path: &Path, now: DateTime<Utc>, hours_ago: u64) {
    let target_dt = now - Duration::hours(hours_ago as i64);
    let secs = target_dt.timestamp().max(0) as u64;
    let st = SystemTime::UNIX_EPOCH + StdDuration::from_secs(secs);
    let times = fs::FileTimes::new().set_modified(st);
    let f = File::options()
        .write(true)
        .open(path)
        .expect("open for mtime");
    f.set_times(times).expect("set_times");
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Broomie Test")
        .env("GIT_AUTHOR_EMAIL", "test@broomie.invalid")
        .env("GIT_COMMITTER_NAME", "Broomie Test")
        .env("GIT_COMMITTER_EMAIL", "test@broomie.invalid")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn healthy_snapshot(now: DateTime<Utc>) -> ResourceSnapshot {
    let gib = 1024 * 1024 * 1024u64;
    ResourceSnapshot {
        captured_at: now,
        cpu_total_percent: 15.0,
        cpu_per_core: vec![15.0],
        load_avg: [0.5, 0.5, 0.5],
        mem_total_bytes: 32 * gib,
        mem_used_bytes: 10 * gib,
        mem_available_bytes: 22 * gib,
        swap_total_bytes: 8 * gib,
        swap_used_bytes: 0,
        net_rx_bytes_per_sec: 0.0,
        net_tx_bytes_per_sec: 0.0,
        net_total_rx_bytes: 0,
        net_total_tx_bytes: 0,
        disks: vec![DiskStats {
            name: "/dev/nvme0n1p1".to_string(),
            mount_point: std::path::PathBuf::from("/"),
            total_bytes: 500 * gib,
            available_bytes: 300 * gib,
            read_bytes_per_sec: 0.0,
            write_bytes_per_sec: 0.0,
        }],
        top_processes: Vec::new(),
        process_energy: Vec::new(),
        cpu_temp_celsius: Some(45.0),
        gpu_temp_celsius: None,
        gpu_usage_percent: None,
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    }
}

#[test]
fn m3_backup_auditor_covers_all_providers_readonly_and_detects_stale_locks_and_caches() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let now = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .expect("ts")
        .with_timezone(&Utc);

    // 1. Time Machine: fresh 4h ago
    let tm_out = "/Volumes/Backups/Backups.backupdb/Mac/2026-12-09-080000\n\
                  com.apple.TimeMachine.2026-12-09-060000.local\n";
    let parsed_tm = parse_tmutil_timestamps(tm_out);
    assert_eq!(parsed_tm.len(), 2);

    // 2. Restic: stale 96h snapshot + stale 12h lock + oversized cache
    let restic_repo = root.join("restic-repo");
    write_bytes(&restic_repo.join("config"), b"{}");
    let restic_snap = restic_repo.join("snapshots/snap1");
    write_bytes(&restic_snap, br#"{"time":"2026-12-05T12:00:00Z"}"#);
    let restic_lock = restic_repo.join("locks/lock1");
    write_bytes(&restic_lock, b"lock-data");
    set_mtime_hours_ago(&restic_lock, now, 12);
    let restic_cache = root.join("cache/restic");
    write_bytes(&restic_cache.join("pack.idx"), &vec![1u8; 4096]);

    // 3. Borg: stale lock.exclusive + security timestamp 10h ago
    let borg_repo = root.join("borg-repo");
    write_bytes(&borg_repo.join("config"), b"[repository]\nid = abc\n");
    let borg_lock_file = borg_repo.join("lock.exclusive/host.1234-0");
    write_bytes(&borg_lock_file, b"");
    set_mtime_hours_ago(&borg_lock_file, now, 10);
    let borg_sec = root.join("borg-sec");
    write_bytes(
        &borg_sec.join("abc/timestamp"),
        b"2026-12-09T02:00:00+00:00\n",
    );

    // 4. Kopia: repository.config pointing to filesystem repo + log timestamp
    let kopia_fs_repo = root.join("kopia-fs-repo");
    let kopia_cfg = root.join("kopia/repository.config");
    write_bytes(&kopia_fs_repo.join("kopia.repository.f"), b"kopia-repo");
    set_mtime_hours_ago(&kopia_fs_repo.join("kopia.repository.f"), now, 72);
    write_bytes(
        &kopia_cfg,
        format!(
            r#"{{"storage":{{"type":"filesystem","config":{{"path":"{}"}}}}}}"#,
            kopia_fs_repo.display().to_string().replace('\\', "\\\\")
        )
        .as_bytes(),
    );
    let kopia_logs = root.join("kopia/cli-logs");
    write_bytes(
        &kopia_logs.join("kopia-2026-12-09.log"),
        b"snapshot completed at 2026-12-09T09:00:00Z\n",
    );

    // 5. Snapper: config + info.xml 6h ago
    let snapper_cfg_dir = root.join("etc/snapper/configs");
    let snapper_subvol_snaps = root.join("btrfs_subvol/.snapshots");
    write_bytes(
        &snapper_subvol_snaps.join("42/info.xml"),
        b"<snapshot><num>42</num><date>2026-12-09 06:00:00</date></snapshot>",
    );
    write_bytes(
        &snapper_cfg_dir.join("root"),
        format!("SUBVOLUME=\"{}\"\n", root.join("btrfs_subvol").display()).as_bytes(),
    );

    // 6. Sanoid: config + state timestamp 100h ago (stale)
    let sanoid_conf = root.join("etc/sanoid/sanoid.conf");
    write_bytes(&sanoid_conf, b"[tank/data]\nuse_template = production\n");
    let sanoid_state = root.join("var/cache/sanoid");
    write_bytes(
        &sanoid_state.join("snapshots.json"),
        br#"{"last_snapshot":"2026-12-05T08:00:00Z"}"#,
    );

    // 7. Proxmox Backup Server: local log 3h ago
    let pbs_dir = root.join("var/log/proxmox-backup");
    write_bytes(
        &pbs_dir.join("client.log"),
        b"2026-12-09T09:00:00Z INFO: backup finished successfully\n",
    );

    let roots = BackupAuditRoots {
        allow_system_commands: false,
        timemachine_tmutil_output: Some(tm_out.to_string()),
        restic_repo_dirs: vec![restic_repo.clone()],
        restic_cache_dirs: vec![restic_cache.clone()],
        borg_repo_dirs: vec![borg_repo.clone()],
        borg_security_dirs: vec![borg_sec],
        kopia_config_paths: vec![kopia_cfg],
        kopia_log_dirs: vec![kopia_logs],
        snapper_config_dirs: vec![snapper_cfg_dir],
        sanoid_config_paths: vec![sanoid_conf],
        sanoid_state_dirs: vec![sanoid_state],
        pbs_dirs: vec![pbs_dir],
        ..Default::default()
    };
    let policy = BackupAuditPolicy {
        stale_backup_hours: 48.0,
        stale_lock_hours: 6.0,
        oversized_cache_bytes: 1024,
    };

    let report = audit_backups_with(&roots, &policy, now);
    assert_eq!(report.providers.len(), 7);
    assert_eq!(report.freshest_backup_age_hours, Some(3.0));
    assert!(report.stale_providers.contains(&BackupProviderKind::Restic));
    assert!(report.stale_providers.contains(&BackupProviderKind::Sanoid));
    assert_eq!(report.stale_locks.len(), 2);
    assert_eq!(report.oversized_caches.len(), 1);
    assert!(report.readiness_score < 70);
    assert!(report.pre_clean_warning.is_some());

    // Strictly read-only verification: lock files and repo configs are intact.
    assert!(restic_lock.is_file());
    assert!(borg_lock_file.is_file());

    // Isolated StandardPaths audit reports 0 configured providers without touching host /etc or /var.
    let isolated = StandardPaths::for_home(root.join("empty-home"));
    let empty_report = audit_backups(&isolated);
    assert!(empty_report.providers.is_empty());
    assert_eq!(empty_report.readiness_score, 0);
}

#[test]
fn m3_backup_readiness_integrates_with_health_score_and_backup_stale_trigger() {
    let now = Utc::now();
    let snap = healthy_snapshot(now);

    // Without backup report: existing compute_health_score behavior unchanged!
    let base = compute_health_score(&snap, 0);
    assert!(base.backup_readiness.is_none());
    assert!(base.score >= 85);
    assert!(base.warnings.is_empty());

    // With empty BackupHealthReport (no providers configured): does NOT tank host score!
    let empty_report = BackupHealthReport::default();
    let with_empty = compute_health_score_with_backups(&snap, 0, None, &[], Some(&empty_report));
    assert_eq!(with_empty.score, base.score);
    assert_eq!(
        with_empty
            .backup_readiness
            .as_ref()
            .map(|b| b.backup_detected),
        Some(false)
    );

    // With stale BackupHealthReport + stale lock: warns and caps overall health score.
    let tmp = tempfile::tempdir().expect("tempdir");
    let borg_repo = tmp.path().join("borg");
    write_bytes(&borg_repo.join("config"), b"[repository]\nid = 123\n");
    let lock = borg_repo.join("lock.exclusive");
    write_bytes(&lock, b"stale");
    set_mtime_hours_ago(&lock, now, 12);

    let stale_report = audit_backups_with(
        &BackupAuditRoots {
            borg_repo_dirs: vec![borg_repo],
            ..Default::default()
        },
        &BackupAuditPolicy::default(),
        now,
    );
    let mut health = compute_health_score(&snap, 0);
    apply_backup_health_report(&mut health, &stale_report);
    assert!(health.score <= 64);
    assert_ne!(health.grade, HealthGrade::Healthy);
    assert!(!health.warnings.is_empty());
    assert_eq!(
        health.backup_readiness.as_ref().map(|b| b.stale_lock_count),
        Some(1)
    );

    // TriggerMetric::BackupStaleHours evaluation + AlertNotification mapping
    assert_eq!(
        TriggerMetric::from_str_id("backup_stale_hours"),
        Some(TriggerMetric::BackupStaleHours)
    );
    let rule = TriggerRuleRecord {
        id: "backup-stale".to_string(),
        name: "Backup Stale > 48h".to_string(),
        enabled: true,
        metric: TriggerMetric::BackupStaleHours.as_str().to_string(),
        comparator: TriggerComparator::Gt.as_str().to_string(),
        threshold_value: 48.0,
        sustained_secs: 30,
        action_kind: TriggerActionKind::OsNotification.as_str().to_string(),
        action_target: None,
        cooldown_secs: 300,
        last_triggered_ms: None,
        created_at_ms: 0,
        updated_at_ms: 0,
    };

    let mut eval = TriggerEvaluator::new();
    let stale_backup_report = BackupHealthReport {
        freshest_backup_age_hours: Some(72.5),
        ..Default::default()
    };
    let ctx0 = TriggerEvaluationContext::from_snapshots(&snap, None, &[], now)
        .with_backup_report(&stale_backup_report);
    assert!(eval.evaluate(std::slice::from_ref(&rule), &ctx0).is_empty());

    let mut ctx1 = ctx0;
    ctx1.now = now + Duration::seconds(45);
    let fired = eval.evaluate(&[rule], &ctx1);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].metric, TriggerMetric::BackupStaleHours);
    let notif = AlertNotification::from_trigger_event(&fired[0], None);
    assert_eq!(notif.tags, vec!["backup_stale_hours".to_string()]);
}

#[test]
fn m3_agent_quota_guard_enforces_active_pid_and_dirty_unpushed_git_guards_without_deleting() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let now = Utc::now();

    // Initialize main git repo with `main` branch.
    let main_repo = home.join("repos/project");
    fs::create_dir_all(&main_repo).expect("mkdir repo");
    run_git(&main_repo, &["init", "-b", "main"]);
    write_bytes(&main_repo.join("README.md"), b"base\n");
    run_git(&main_repo, &["add", "README.md"]);
    run_git(&main_repo, &["commit", "-m", "init"]);

    let wt_root = home.join(".claude/worktrees");
    fs::create_dir_all(&wt_root).expect("mkdir wt_root");

    let wt_clean_old = wt_root.join("wt-clean-old");
    let wt_clean_new = wt_root.join("wt-clean-new");
    let wt_active_pid = wt_root.join("wt-active-pid");
    let wt_dirty = wt_root.join("wt-dirty");
    let wt_unpushed = wt_root.join("wt-unpushed");

    for (wt, branch) in [
        (&wt_clean_old, "b-old"),
        (&wt_clean_new, "b-new"),
        (&wt_active_pid, "b-active"),
        (&wt_dirty, "b-dirty"),
        (&wt_unpushed, "b-unpushed"),
    ] {
        run_git(
            &main_repo,
            &[
                "worktree",
                "add",
                "-b",
                branch,
                &wt.to_string_lossy(),
                "main",
            ],
        );
    }

    // Make wt_clean_old older than wt_clean_new
    set_mtime_hours_ago(&wt_clean_old.join("README.md"), now, 48);
    // Make wt_dirty dirty
    write_bytes(&wt_dirty.join("UNTRACKED.txt"), b"wip");
    // Make wt_unpushed ahead of main (unmerged commit)
    write_bytes(&wt_unpushed.join("WIP.txt"), b"commit-me");
    run_git(&wt_unpushed, &["add", "WIP.txt"]);
    run_git(&wt_unpushed, &["commit", "-m", "unpushed wip"]);

    // Transcripts: 1 old inactive + 1 recent active while claude is running
    let tr_old = home.join(".claude/projects/p1/old.jsonl");
    let tr_active = home.join(".claude/projects/p1/active.jsonl");
    write_bytes(&tr_old, &vec![b'x'; 2048]);
    set_mtime_hours_ago(&tr_old, now, 72);
    write_bytes(&tr_active, &vec![b'y'; 2048]);

    // Stopped sandbox (old) + active sandbox (PID alive)
    let sbx_stopped = home.join(".docker/sandboxes/vms/old-box");
    let sbx_running = home.join(".docker/sandboxes/vms/live-box");
    write_bytes(&sbx_stopped.join("disk.img"), &vec![1u8; 1024]);
    set_mtime_hours_ago(&sbx_stopped.join("disk.img"), now, 120);
    write_bytes(&sbx_running.join("disk.img"), &vec![2u8; 1024]);
    write_bytes(&sbx_running.join("sandbox.pid"), b"7777");

    // Flight vault: inactive old session > budget
    let fv_old = paths.data_dir.join("flight_vault/sess-old");
    write_bytes(&fv_old.join("snapshot.bin"), &vec![3u8; 4096]);
    set_mtime_hours_ago(&fv_old.join("snapshot.bin"), now, 96);

    let processes = vec![
        ProcessInfo {
            pid: 5555,
            ppid: Some(1),
            pgid: Some(5555),
            name: "claude".to_string(),
            cmd: vec!["claude".to_string()],
            exe: None,
            cwd: Some(wt_active_pid.clone()),
            status: ProcessStatus::Running,
            cpu_percent: 5.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 100,
            run_time_secs: 60,
            listening_ports: Vec::new(),
        },
        ProcessInfo {
            pid: 7777,
            ppid: Some(1),
            pgid: Some(7777),
            name: "docker-sandbox".to_string(),
            cmd: vec!["docker-sandbox".to_string()],
            exe: None,
            cwd: None,
            status: ProcessStatus::Running,
            cpu_percent: 2.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 100,
            run_time_secs: 60,
            listening_ports: Vec::new(),
        },
    ];

    let policy = AgentQuotaPolicy::default()
        .with_rule(HarnessQuotaRule {
            harness_id: "claude".to_string(),
            max_idle_worktrees: 1,
            max_transcript_bytes: 2500,
            max_flight_vault_bytes: 1024,
            max_stopped_sandbox_age_hours: 48,
            max_cache_bytes: 1024 * 1024,
            enforce_active_pid_guard: true,
            enforce_dirty_git_guard: true,
        })
        .with_rule(HarnessQuotaRule {
            harness_id: "flight_vault".to_string(),
            max_flight_vault_bytes: 1024,
            ..Default::default()
        })
        .with_rule(HarnessQuotaRule {
            harness_id: "docker-sandbox".to_string(),
            max_stopped_sandbox_age_hours: 48,
            ..Default::default()
        });

    let report = evaluate_agent_quotas_with_processes(&paths, &policy, &processes, now);

    // Protected items MUST include active PID, dirty, unpushed worktrees + active transcript + active sandbox!
    assert!(
        report.protected_items.iter().any(|p| {
            p.path == wt_active_pid && p.reason == GuardExclusionReason::ActiveAgentPid
        })
    );
    assert!(
        report
            .protected_items
            .iter()
            .any(|p| { p.path == wt_dirty && p.reason == GuardExclusionReason::DirtyGitWorktree })
    );
    assert!(report.protected_items.iter().any(|p| {
        p.path == wt_unpushed && p.reason == GuardExclusionReason::UnpushedGitWorktree
    }));
    assert!(
        report
            .protected_items
            .iter()
            .any(|p| { p.path == tr_active && p.reason == GuardExclusionReason::ActiveAgentPid })
    );
    assert!(
        report
            .protected_items
            .iter()
            .any(|p| { p.path == sbx_running && p.reason == GuardExclusionReason::ActiveSandbox })
    );

    // Reclaim candidates MUST include ONLY the oldest idle clean worktree, old inactive transcript,
    // old stopped sandbox, and old flight_vault session — NEVER any active/dirty/unpushed workspace!
    let cand_paths: Vec<&Path> = report
        .reclaim_candidates
        .iter()
        .map(|c| c.path.as_path())
        .collect();
    assert!(cand_paths.contains(&wt_clean_old.as_path()));
    assert!(!cand_paths.contains(&wt_clean_new.as_path()));
    assert!(!cand_paths.contains(&wt_active_pid.as_path()));
    assert!(!cand_paths.contains(&wt_dirty.as_path()));
    assert!(!cand_paths.contains(&wt_unpushed.as_path()));
    assert!(cand_paths.contains(&tr_old.as_path()));
    assert!(!cand_paths.contains(&tr_active.as_path()));
    assert!(cand_paths.contains(&sbx_stopped.as_path()));
    assert!(!cand_paths.contains(&sbx_running.as_path()));
    assert!(cand_paths.contains(&fv_old.as_path()));

    assert!(
        report
            .violations
            .iter()
            .any(|v| v.resource_kind == AgentQuotaResourceKind::IdleWorktrees)
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.resource_kind == AgentQuotaResourceKind::Transcripts)
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.resource_kind == AgentQuotaResourceKind::StoppedSandboxes)
    );
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.resource_kind == AgentQuotaResourceKind::FlightVault)
    );
    assert!(report.alert_summary.is_some());

    // Two-Tier Autonomous Boundary: NEVER deletes anything directly!
    assert!(wt_clean_old.exists());
    assert!(tr_old.exists());
    assert!(sbx_stopped.exists());
    assert!(fv_old.exists());
}

#[test]
fn m4_expanded_backup_providers_and_321_coverage_gap_audit() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let now = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .expect("ts")
        .with_timezone(&Utc);

    // 1. Timeshift
    let ts_cfg = root.join("timeshift/timeshift.json");
    write_bytes(&ts_cfg, br#"{"exclude":["/home/**/.ssh","*.sqlite"]}"#);
    let ts_snap_dir = root.join("timeshift/snapshots");
    fs::create_dir_all(ts_snap_dir.join("2026-12-09_08-00-00")).expect("mkdir ts snap");

    // 2. Carbon Copy Cloner
    let ccc_dir = root.join("ccc");
    write_bytes(
        &ccc_dir.join("task.log"),
        b"2026-12-09T10:00:00Z CCC clone completed\n",
    );

    // 3. Duplicacy (offsite s3)
    let dup_dir = root.join("duplicacy");
    write_bytes(
        &dup_dir.join("preferences"),
        br#"{"storage":"s3://bucket"}"#,
    );
    write_bytes(
        &dup_dir.join("backup.log"),
        b"2026-12-09T11:00:00Z Backup finished\n",
    );

    // 4. Duplicati
    let dupli_dir = root.join("duplicati");
    write_bytes(
        &dupli_dir.join("backup.json"),
        br#"{"last_run":"2026-12-09T09:00:00Z"}"#,
    );

    // 5. Windows File History
    let wfh_dir = root.join("filehistory");
    write_bytes(
        &wfh_dir.join("Catalog1.log"),
        b"2026-12-09T07:00:00Z FileHistory OK\n",
    );

    // 6. Backblaze (offsite)
    let bz_dir = root.join("backblaze");
    write_bytes(
        &bz_dir.join("bzstat.log"),
        b"2026-12-09T11:30:00Z uploaded\n",
    );

    // Dev crown jewels
    let ssh_dir = root.join("home/.ssh");
    write_bytes(&ssh_dir.join("id_ed25519"), b"PRIVATE KEY");
    let gpg_dir = root.join("home/.gnupg");
    write_bytes(&gpg_dir.join("secring.kbx"), b"GPG");
    let docker_dir = root.join("home/.docker");
    write_bytes(&docker_dir.join("config.json"), b"{}");
    let projects_dir = root.join("home/projects");
    let dirty_repo = projects_dir.join("app");
    fs::create_dir_all(&dirty_repo).expect("mkdir repo");
    run_git(&dirty_repo, &["init"]);
    write_bytes(&dirty_repo.join("uncommitted.rs"), b"fn main() {}");
    let db_file = projects_dir.join("local_dev.sqlite");
    write_bytes(&db_file, b"SQLite format 3\0");

    let roots = BackupAuditRoots {
        timeshift_config_paths: vec![ts_cfg],
        timeshift_snapshot_dirs: vec![ts_snap_dir],
        ccc_dirs: vec![ccc_dir],
        duplicacy_dirs: vec![dup_dir],
        duplicati_dirs: vec![dupli_dir],
        windows_file_history_dirs: vec![wfh_dir],
        backblaze_dirs: vec![bz_dir],
        crown_jewel_roots: vec![ssh_dir.clone(), gpg_dir.clone(), docker_dir, projects_dir],
        ..Default::default()
    };

    let health = audit_backups_with(&roots, &BackupAuditPolicy::default(), now);
    assert_eq!(health.providers.len(), 6);
    for expected in [
        BackupProviderKind::Timeshift,
        BackupProviderKind::CarbonCopyCloner,
        BackupProviderKind::Duplicacy,
        BackupProviderKind::Duplicati,
        BackupProviderKind::WindowsFileHistory,
        BackupProviderKind::Backblaze,
    ] {
        assert!(
            health.providers.iter().any(|p| p.provider == expected),
            "missing provider {expected:?}"
        );
    }

    let cov = health.coverage_audit.expect("coverage audit present");
    assert!(cov.three_two_one.compliant);
    assert!(cov.three_two_one.has_three_copies);
    assert!(cov.three_two_one.has_two_media_types);
    assert!(cov.three_two_one.has_one_offsite);
    assert!(cov.discovered_crown_jewels >= 5);
    assert!(cov.exclude_rules_checked >= 2);
    // `.ssh` and `.sqlite` were explicitly excluded in timeshift.json -> flagged as Critical gaps.
    assert!(cov.gaps.iter().any(|g| {
        g.kind == CrownJewelAssetKind::SshKeys && g.severity == BackupGapSeverity::Critical
    }));
    assert!(cov.gaps.iter().any(|g| {
        g.kind == CrownJewelAssetKind::LocalSqliteDb && g.severity == BackupGapSeverity::Critical
    }));

    // With zero providers configured, dirty git repo + GPG + SSH are all flagged Critical.
    let no_backup_cov = audit_backup_coverage_with(
        &BackupAuditRoots {
            crown_jewel_roots: roots.crown_jewel_roots.clone(),
            ..Default::default()
        },
        &[],
        now,
    );
    assert!(!no_backup_cov.three_two_one.compliant);
    assert!(
        no_backup_cov
            .gaps
            .iter()
            .any(|g| g.kind == CrownJewelAssetKind::DirtyGitRepo)
    );
    assert!(
        no_backup_cov
            .gaps
            .iter()
            .any(|g| g.kind == CrownJewelAssetKind::GpgKeys)
    );
    assert!(
        no_backup_cov
            .gaps
            .iter()
            .any(|g| g.kind == CrownJewelAssetKind::DockerVolume)
    );
}
