use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};

use broomie_recovery::{
    DetectedTargetFs, PreMutationCommandRunner, PreMutationSnapshotProvider,
    PreMutationSnapshotRequest, RecoveryError, SnapshotCommandOutput, SnapshotRef,
    SnapshotRetentionPolicy, create_pre_mutation_snapshot_with_runner, is_valid_windows_guid,
    parse_linux_mountinfo_fs_for_path, parse_mount_output_fs_for_path,
    parse_windows_cim_shadow_create_json, parse_windows_cim_shadow_list_json,
    prune_broomie_snapshots_with_runner, rollback_pre_mutation_snapshot,
    rollback_pre_mutation_snapshot_with_runner, validate_tmutil_date_stem,
    validate_tmutil_snapshot_name, validate_windows_drive_root, validate_zfs_dataset_name,
    validate_zfs_snapshot_spec,
};
use chrono::{DateTime, Duration, TimeZone, Utc};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

type CmdPredicate = Box<dyn Fn(&str, &[String]) -> Result<SnapshotCommandOutput, RecoveryError>>;

struct MockRunner {
    os: &'static str,
    now: RefCell<DateTime<Utc>>,
    detected: DetectedTargetFs,
    restore_point_res: RefCell<Result<i64, RecoveryError>>,
    handlers: Vec<CmdPredicate>,
    calls: RefCell<Vec<(String, Vec<String>)>>,
}

impl MockRunner {
    fn new(os: &'static str, detected: DetectedTargetFs, now: DateTime<Utc>) -> Self {
        Self {
            os,
            now: RefCell::new(now),
            detected,
            restore_point_res: RefCell::new(Err(RecoveryError::UnsupportedFilesystem(
                "mock restore point disabled".to_string(),
            ))),
            handlers: Vec::new(),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn with_handler<F>(mut self, handler: F) -> Self
    where
        F: Fn(&str, &[String]) -> Result<SnapshotCommandOutput, RecoveryError> + 'static,
    {
        self.handlers.push(Box::new(handler));
        self
    }

    fn set_now(&self, now: DateTime<Utc>) {
        *self.now.borrow_mut() = now;
    }

    fn set_restore_point_seq(&self, seq: i64) {
        *self.restore_point_res.borrow_mut() = Ok(seq);
    }

    fn recorded_calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.borrow().clone()
    }
}

impl PreMutationCommandRunner for MockRunner {
    fn detect_target_fs(&self, _target_root: &Path) -> Result<DetectedTargetFs, RecoveryError> {
        Ok(self.detected.clone())
    }

    fn run_command(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<SnapshotCommandOutput, RecoveryError> {
        self.calls
            .borrow_mut()
            .push((program.to_string(), args.to_vec()));
        if let Some(last) = self.handlers.last() {
            return last(program, args);
        }
        Err(RecoveryError::NotFound(format!(
            "mock command `{program}` not configured"
        )))
    }

    fn create_windows_restore_point(&self, _description: &str) -> Result<i64, RecoveryError> {
        match &*self.restore_point_res.borrow() {
            Ok(seq) => Ok(*seq),
            Err(RecoveryError::UnsupportedFilesystem(msg)) => {
                Err(RecoveryError::UnsupportedFilesystem(msg.clone()))
            }
            Err(err) => Err(RecoveryError::NotFound(err.to_string())),
        }
    }

    fn target_os(&self) -> &'static str {
        self.os
    }

    fn now_utc(&self) -> DateTime<Utc> {
        *self.now.borrow()
    }
}

fn ok_out(stdout: impl Into<String>) -> SnapshotCommandOutput {
    SnapshotCommandOutput {
        status_code: Some(0),
        success: true,
        stdout: stdout.into(),
        stderr: String::new(),
    }
}

#[test]
fn linux_btrfs_snapper_create_rollback_and_targeted_prune() -> TestResult {
    let tmp = TempDir::new()?;
    let target_dir = tmp.path().join("home/alice/cache");
    fs::create_dir_all(&target_dir)?;

    let now = Utc
        .with_ymd_and_hms(2026, 12, 9, 10, 0, 0)
        .single()
        .ok_or("invalid timestamp")?;
    let detected = DetectedTargetFs {
        fs_type: "btrfs".to_string(),
        mount_point: tmp.path().join("home"),
        source: "/dev/nvme0n1p2".to_string(),
    };
    // `snapper --csvout list-configs` reports real subvolume paths; on macOS `TempDir` under
    // `/var` firmlinks to `/private/var`, so report the canonical form the resolver will compare.
    let home_str = fs::canonicalize(tmp.path().join("home"))
        .unwrap_or_else(|_| tmp.path().join("home"))
        .to_string_lossy()
        .into_owned();
    let root_str = fs::canonicalize(tmp.path())
        .unwrap_or_else(|_| tmp.path().to_path_buf())
        .to_string_lossy()
        .into_owned();

    let runner = MockRunner::new("linux", detected, now).with_handler(move |prog, args| {
        if prog != "snapper" {
            return Err(RecoveryError::NotFound(prog.to_string()));
        }
        if args == ["--csvout", "list-configs"] {
            return Ok(ok_out(format!(
                "config,subvolume\nroot,{root_str}\nhome,{home_str}\n"
            )));
        }
        if args.len() >= 4 && args[0] == "-c" && args[1] == "home" && args[2] == "create" {
            return Ok(ok_out("42\n"));
        }
        if args == ["-c", "home", "rollback", "42"] {
            return Ok(ok_out("Changing default subvolume to 42."));
        }
        if args
            == [
                "-c",
                "home",
                "--csvout",
                "list",
                "--columns",
                "number,date,description",
            ]
        {
            return Ok(ok_out(
                "number,date,description\n\
                 0,,current\n\
                 10,2026-11-01 00:00:00,timeline hourly\n\
                 11,2026-12-01 00:00:00,broomie:old-clean\n\
                 41,2026-12-08 09:00:00,broomie:mid-clean\n\
                 42,2026-12-09 10:00:00,broomie:pre-clean\n",
            ));
        }
        if args == ["-c", "home", "delete", "11"] {
            return Ok(ok_out(""));
        }
        Ok(SnapshotCommandOutput {
            status_code: Some(1),
            success: false,
            stdout: String::new(),
            stderr: format!("unexpected snapper args: {args:?}"),
        })
    });

    // `TempDir` lives under a firmlinked root on macOS (`/var` -> `/private/var`), while the
    // runner's mount info reports the canonical path; probe the canonical form so the simulated
    // snapper config actually covers the target on every OS.
    let target_dir_canon = fs::canonicalize(&target_dir).unwrap_or_else(|_| target_dir.clone());
    let req = PreMutationSnapshotRequest::new(&target_dir_canon, "pre-clean");
    let snap_ref = create_pre_mutation_snapshot_with_runner(&req, &runner)?;
    assert_eq!(snap_ref.provider, PreMutationSnapshotProvider::BtrfsSnapper);
    assert_eq!(snap_ref.id, "snapper:home:42");
    assert!(snap_ref.rollback_supported);

    // JSON roundtrip for audit_logs.snapshot_ref
    let json = snap_ref.to_json()?;
    assert_eq!(SnapshotRef::from_json(&json)?, snap_ref);

    let dry_rb = rollback_pre_mutation_snapshot_with_runner(&snap_ref, true, &runner)?;
    assert!(dry_rb.dry_run && dry_rb.succeeded);
    let live_rb = rollback_pre_mutation_snapshot_with_runner(&snap_ref, false, &runner)?;
    assert!(!live_rb.dry_run && live_rb.succeeded);

    let prune_report = prune_broomie_snapshots_with_runner(
        &SnapshotRetentionPolicy {
            max_snapshots: Some(2),
            max_age_secs: Some(7 * 24 * 3600),
            providers: vec![PreMutationSnapshotProvider::BtrfsSnapper],
            snapper_configs: vec!["home".to_string()],
            ..SnapshotRetentionPolicy::default()
        },
        &runner,
    )?;
    assert_eq!(prune_report.pruned_ids, vec!["snapper:home:11"]);
    assert_eq!(
        prune_report.kept_ids,
        vec!["snapper:home:42", "snapper:home:41"]
    );
    assert!(prune_report.errors.is_empty());

    // Confirm user snapshot #10 was NEVER touched.
    assert!(
        !runner
            .recorded_calls()
            .iter()
            .any(|(_, a)| a.iter().any(|x| x == "10"))
    );
    Ok(())
}

#[test]
fn linux_btrfs_direct_fallback_create_restore_and_prune() -> TestResult {
    let tmp = TempDir::new()?;
    let btrfs_mount = tmp.path().join("btrfs_vol");
    let target_dir = btrfs_mount.join("work");
    let snap_root = btrfs_mount.join(".broomie-snapshots");
    fs::create_dir_all(&target_dir)?;

    let now = Utc
        .with_ymd_and_hms(2026, 12, 9, 11, 0, 0)
        .single()
        .ok_or("invalid timestamp")?;
    let detected = DetectedTargetFs {
        fs_type: "btrfs".to_string(),
        mount_point: btrfs_mount.clone(),
        source: "/dev/sda2".to_string(),
    };

    let runner = MockRunner::new("linux", detected, now).with_handler(|prog, args| {
        if prog == "snapper" {
            return Err(RecoveryError::NotFound("snapper not installed".into()));
        }
        if prog == "btrfs" && args.len() == 5 && args[0] == "subvolume" && args[1] == "snapshot" {
            // Simulate creating the read-only snapshot directory tree with target file inside.
            let dst_snap = Path::new(&args[4]);
            let work_in_snap = dst_snap.join("work");
            fs::create_dir_all(&work_in_snap).map_err(RecoveryError::Io)?;
            fs::write(work_in_snap.join("important.txt"), b"original-btrfs-data")
                .map_err(RecoveryError::Io)?;
            return Ok(ok_out("Create a readonly snapshot"));
        }
        if prog == "btrfs" && args.len() == 3 && args[0] == "subvolume" && args[1] == "delete" {
            let p = Path::new(&args[2]);
            if p.exists() {
                fs::remove_dir_all(p).map_err(RecoveryError::Io)?;
            }
            return Ok(ok_out("Delete subvolume"));
        }
        Err(RecoveryError::NotFound(format!(
            "unexpected: {prog} {args:?}"
        )))
    });

    let mut req = PreMutationSnapshotRequest::new(&target_dir, "btrfs-direct-clean");
    req.btrfs_snapshot_dir = Some(snap_root.clone());
    let snap_ref = create_pre_mutation_snapshot_with_runner(&req, &runner)?;
    assert_eq!(snap_ref.provider, PreMutationSnapshotProvider::BtrfsDirect);
    assert!(snap_ref.id.starts_with("btrfs:"));
    assert!(snap_ref.rollback_supported);

    // Seed an unrelated non-Broomie dir and an older Broomie dir in snap_root.
    fs::create_dir_all(snap_root.join("manual-user-snap"))?;
    let old_ts_ms = (now - Duration::days(30)).timestamp_millis();
    fs::create_dir_all(snap_root.join(format!("broomie-pre-{old_ts_ms}-999")))?;

    // Roll back from the simulated read-only Btrfs snapshot back into `target_dir`.
    let rb = rollback_pre_mutation_snapshot_with_runner(&snap_ref, false, &runner)?;
    assert!(rb.succeeded);
    // Compare canonical forms: macOS temp dirs resolve `/var/...` to `/private/var/...`.
    let expect_restored = fs::canonicalize(target_dir.join("important.txt"))
        .unwrap_or_else(|_| target_dir.join("important.txt"));
    let restored: Vec<_> = rb
        .restored_paths
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    assert_eq!(restored, vec![expect_restored]);
    assert_eq!(
        fs::read(target_dir.join("important.txt"))?,
        b"original-btrfs-data"
    );

    // Prune should delete ONLY the old Broomie snapshot, leaving `manual-user-snap` and the newest Broomie snap.
    let prune = prune_broomie_snapshots_with_runner(
        &SnapshotRetentionPolicy {
            max_snapshots: Some(1),
            max_age_secs: Some(7 * 24 * 3600),
            providers: vec![PreMutationSnapshotProvider::BtrfsDirect],
            btrfs_snapshot_dirs: vec![snap_root.clone()],
            ..SnapshotRetentionPolicy::default()
        },
        &runner,
    )?;
    assert_eq!(prune.pruned_ids.len(), 1);
    assert_eq!(prune.kept_ids.len(), 1);
    assert!(snap_root.join("manual-user-snap").exists());
    Ok(())
}

#[test]
fn zfs_linux_and_bsd_create_rollback_prune_and_shell_injection_guards() -> TestResult {
    let tmp = TempDir::new()?;
    let target_dir = tmp.path().join("tank_home");
    fs::create_dir_all(&target_dir)?;

    let now = Utc
        .with_ymd_and_hms(2026, 12, 9, 12, 0, 0)
        .single()
        .ok_or("invalid timestamp")?;
    let old_secs = (now - Duration::days(20)).timestamp();
    let new_secs = now.timestamp();

    for os in ["linux", "freebsd"] {
        let detected = DetectedTargetFs {
            fs_type: "zfs".to_string(),
            mount_point: target_dir.clone(),
            source: "tank/home".to_string(),
        };
        let runner = MockRunner::new(os, detected, now).with_handler(move |prog, args| {
            if prog != "zfs" {
                return Err(RecoveryError::NotFound(prog.to_string()));
            }
            if args.first().map(String::as_str) == Some("snapshot") {
                return Ok(ok_out(""));
            }
            if args.first().map(String::as_str) == Some("rollback") {
                return Ok(ok_out(""));
            }
            if args.first().map(String::as_str) == Some("list") {
                return Ok(ok_out(format!(
                    "tank/home@daily-user\t{old_secs}\n\
                     tank/home@broomie-pre-{old_secs}000-1\t{old_secs}\n\
                     tank/home@broomie-pre-{new_secs}000-2\t{new_secs}\n"
                )));
            }
            if args.first().map(String::as_str) == Some("destroy") {
                return Ok(ok_out(""));
            }
            Ok(SnapshotCommandOutput {
                status_code: Some(1),
                success: false,
                stdout: String::new(),
                stderr: format!("unexpected zfs args: {args:?}"),
            })
        });

        let snap_ref = create_pre_mutation_snapshot_with_runner(
            &PreMutationSnapshotRequest::new(&target_dir, "zfs-pre"),
            &runner,
        )?;
        assert_eq!(snap_ref.provider, PreMutationSnapshotProvider::Zfs);
        assert!(snap_ref.id.starts_with("zfs:tank/home@broomie-pre-"));
        assert!(snap_ref.rollback_supported);

        let rb = rollback_pre_mutation_snapshot_with_runner(&snap_ref, false, &runner)?;
        assert!(rb.succeeded);

        let prune = prune_broomie_snapshots_with_runner(
            &SnapshotRetentionPolicy {
                max_snapshots: Some(1),
                max_age_secs: Some(7 * 24 * 3600),
                providers: vec![PreMutationSnapshotProvider::Zfs],
                zfs_datasets: vec!["tank/home".to_string()],
                ..SnapshotRetentionPolicy::default()
            },
            &runner,
        )?;
        assert_eq!(
            prune.pruned_ids,
            vec![format!("zfs:tank/home@broomie-pre-{old_secs}000-1")]
        );
        assert_eq!(
            prune.kept_ids,
            vec![format!("zfs:tank/home@broomie-pre-{new_secs}000-2")]
        );
    }

    // Strict ZFS validation rejects shell metacharacters & non-Broomie snapshots.
    for bad in [
        "",
        "-tank",
        "tank/home;rm -rf /",
        "tank/../etc",
        "tank/home@evil",
        "tank/a b",
    ] {
        assert!(
            validate_zfs_dataset_name(bad).is_err(),
            "should reject {bad}"
        );
    }
    assert!(validate_zfs_snapshot_spec("tank/home@daily-user").is_err());
    assert!(validate_zfs_snapshot_spec("tank/home@broomie-pre-1;id").is_err());
    assert!(validate_zfs_snapshot_spec("tank/home@broomie-pre-123-1").is_ok());

    let mut bad_req = PreMutationSnapshotRequest::new(&target_dir, "bad");
    bad_req.preferred_provider = Some(PreMutationSnapshotProvider::Zfs);
    bad_req.zfs_dataset = Some("tank/home;whoami".to_string());
    let dummy_runner = MockRunner::new(
        "linux",
        DetectedTargetFs {
            fs_type: "zfs".to_string(),
            mount_point: target_dir.clone(),
            source: "tank/home".to_string(),
        },
        now,
    );
    assert!(create_pre_mutation_snapshot_with_runner(&bad_req, &dummy_runner).is_err());
    Ok(())
}

#[test]
fn macos_apfs_tmutil_localsnapshot_capture_and_owned_rotation() -> TestResult {
    let tmp = TempDir::new()?;
    let target_dir = tmp.path().join("Users/alice/Caches");
    let reg_dir = tmp.path().join("registry");
    fs::create_dir_all(&target_dir)?;

    let t1 = Utc
        .with_ymd_and_hms(2026, 12, 1, 10, 0, 0)
        .single()
        .ok_or("t1")?;
    let t2 = Utc
        .with_ymd_and_hms(2026, 12, 9, 10, 0, 0)
        .single()
        .ok_or("t2")?;
    let tm_outputs = RefCell::new(VecDeque::from([
        "Created local snapshot with date: 2026-12-01-100000\n".to_string(),
        "Created local snapshot with date: 2026-12-09-100000\n".to_string(),
    ]));

    let detected = DetectedTargetFs {
        fs_type: "apfs".to_string(),
        mount_point: PathBuf::from("/System/Volumes/Data"),
        source: "/dev/disk3s5".to_string(),
    };
    let runner = MockRunner::new("macos", detected, t1).with_handler(move |prog, args| {
        if prog != "tmutil" {
            return Err(RecoveryError::NotFound(prog.to_string()));
        }
        if args == ["localsnapshot"] {
            let out = tm_outputs
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| "Created local snapshot with date: 2026-12-09-100000".into());
            return Ok(ok_out(out));
        }
        if args == ["listlocalsnapshots", "/System/Volumes/Data"] {
            return Ok(ok_out(
                "Snapshots for disk /System/Volumes/Data:\n\
                 com.apple.TimeMachine.2026-11-15-080000.local\n\
                 com.apple.TimeMachine.2026-12-01-100000.local\n\
                 com.apple.TimeMachine.2026-12-09-100000.local\n",
            ));
        }
        if args == ["deletelocalsnapshots", "2026-12-01-100000"] {
            return Ok(ok_out("Deleted local snapshot '2026-12-01-100000'"));
        }
        Ok(SnapshotCommandOutput {
            status_code: Some(1),
            success: false,
            stdout: String::new(),
            stderr: format!("unexpected tmutil args: {args:?}"),
        })
    });

    let mut req1 = PreMutationSnapshotRequest::new(&target_dir, "clean-1");
    req1.registry_dir = Some(reg_dir.clone());
    let snap1 = create_pre_mutation_snapshot_with_runner(&req1, &runner)?;
    assert_eq!(snap1.provider, PreMutationSnapshotProvider::ApfsTimeMachine);
    assert_eq!(
        snap1.id,
        "apfs:/System/Volumes/Data:com.apple.TimeMachine.2026-12-01-100000.local"
    );
    assert!(!snap1.rollback_supported);

    runner.set_now(t2);
    let mut req2 = PreMutationSnapshotRequest::new(&target_dir, "clean-2");
    req2.registry_dir = Some(reg_dir.clone());
    let snap2 = create_pre_mutation_snapshot_with_runner(&req2, &runner)?;
    assert_eq!(
        snap2.id,
        "apfs:/System/Volumes/Data:com.apple.TimeMachine.2026-12-09-100000.local"
    );

    // Pruning must delete ONLY Broomie's older 2026-12-01-100000 snapshot, NOT user's 2026-11-15-080000.
    let prune = prune_broomie_snapshots_with_runner(
        &SnapshotRetentionPolicy {
            max_snapshots: Some(1),
            max_age_secs: Some(3 * 24 * 3600),
            providers: vec![PreMutationSnapshotProvider::ApfsTimeMachine],
            registry_dir: Some(reg_dir),
            ..SnapshotRetentionPolicy::default()
        },
        &runner,
    )?;
    assert_eq!(prune.pruned_ids, vec![snap1.id]);
    assert_eq!(prune.kept_ids, vec![snap2.id]);
    assert!(
        !runner
            .recorded_calls()
            .iter()
            .any(|(_, a)| a.iter().any(|x| x.contains("2026-11-15")))
    );
    assert!(validate_tmutil_date_stem("2026-12-09-100000").is_ok());
    assert!(validate_tmutil_date_stem("2026-12-09;id").is_err());
    assert!(validate_tmutil_snapshot_name("com.apple.TimeMachine.2026-12-09-100000.local").is_ok());
    assert!(validate_tmutil_snapshot_name("evil").is_err());
    Ok(())
}

#[test]
fn windows_vss_cim_json_and_native_restore_point_fallback() -> TestResult {
    let tmp = TempDir::new()?;
    let reg_dir = tmp.path().join("win_reg");
    let now = Utc
        .with_ymd_and_hms(2026, 12, 9, 13, 0, 0)
        .single()
        .ok_or("now")?;
    let detected = DetectedTargetFs {
        fs_type: "ntfs".to_string(),
        mount_point: PathBuf::from(r"C:\"),
        source: r"C:\".to_string(),
    };

    // 1. WMI/CIM JSON creation + rotation (zero vssadmin English scraping).
    let guids = RefCell::new(VecDeque::from([
        "{11111111-1111-1111-1111-111111111111}".to_string(),
        "{22222222-2222-2222-2222-222222222222}".to_string(),
    ]));
    let runner_cim = MockRunner::new("windows", detected.clone(), now - Duration::days(10))
        .with_handler(move |prog, args| {
            if prog != "powershell" {
                return Err(RecoveryError::NotFound(prog.to_string()));
            }
            let script = args.last().map(String::as_str).unwrap_or("");
            if script.contains("MethodName Create") {
                let gid = guids
                    .borrow_mut()
                    .pop_front()
                    .unwrap_or_else(|| "{33333333-3333-3333-3333-333333333333}".to_string());
                return Ok(ok_out(format!(r#"{{"ShadowID":"{gid}","ReturnValue":0}}"#)));
            }
            if script.contains("Remove-CimInstance") {
                return Ok(ok_out(""));
            }
            Ok(SnapshotCommandOutput {
                status_code: Some(1),
                success: false,
                stdout: String::new(),
                stderr: "unexpected script".into(),
            })
        });

    let mut req1 = PreMutationSnapshotRequest::new(r"C:\Users\alice\temp", "win-1");
    req1.registry_dir = Some(reg_dir.clone());
    let s1 = create_pre_mutation_snapshot_with_runner(&req1, &runner_cim)?;
    assert_eq!(s1.provider, PreMutationSnapshotProvider::WindowsVss);
    assert_eq!(s1.id, "vss-shadow:{11111111-1111-1111-1111-111111111111}");
    assert!(s1.rollback_supported);

    runner_cim.set_now(now);
    let mut req2 = PreMutationSnapshotRequest::new(r"C:\Users\alice\temp", "win-2");
    req2.registry_dir = Some(reg_dir.clone());
    let s2 = create_pre_mutation_snapshot_with_runner(&req2, &runner_cim)?;
    assert_eq!(s2.id, "vss-shadow:{22222222-2222-2222-2222-222222222222}");

    let prune = prune_broomie_snapshots_with_runner(
        &SnapshotRetentionPolicy {
            max_snapshots: Some(1),
            max_age_secs: Some(5 * 24 * 3600),
            providers: vec![PreMutationSnapshotProvider::WindowsVss],
            registry_dir: Some(reg_dir.clone()),
            ..SnapshotRetentionPolicy::default()
        },
        &runner_cim,
    )?;
    assert_eq!(prune.pruned_ids, vec![s1.id]);
    assert_eq!(prune.kept_ids, vec![s2.id]);

    // 2. When WMI/CIM fails, falls back to native `SRSetRestorePointW` (`vss-rp:<seq>`).
    let runner_rp = MockRunner::new("windows", detected, now).with_handler(|_, _| {
        Ok(SnapshotCommandOutput {
            status_code: Some(1),
            success: false,
            stdout: String::new(),
            stderr: "WMI disabled".to_string(),
        })
    });
    runner_rp.set_restore_point_seq(901);
    let mut req_rp = PreMutationSnapshotRequest::new(r"C:\Users\alice\temp", "rp-1");
    req_rp.registry_dir = Some(reg_dir);
    let rp_ref = create_pre_mutation_snapshot_with_runner(&req_rp, &runner_rp)?;
    assert_eq!(rp_ref.provider, PreMutationSnapshotProvider::WindowsVss);
    assert_eq!(rp_ref.id, "vss-rp:901");
    assert!(!rp_ref.rollback_supported);
    assert!(matches!(
        rollback_pre_mutation_snapshot_with_runner(&rp_ref, false, &runner_rp),
        Err(RecoveryError::UnsupportedFilesystem(_))
    ));

    // 3. Pure CIM JSON + GUID/drive validators.
    assert_eq!(
        parse_windows_cim_shadow_create_json(
            r#"{"ShadowID":"{AABBCCDD-1122-3344-5566-778899AABBCC}","ReturnValue":0}"#
        )?,
        "{AABBCCDD-1122-3344-5566-778899AABBCC}"
    );
    let single = parse_windows_cim_shadow_list_json(
        r#"{"ID":"{AABBCCDD-1122-3344-5566-778899AABBCC}","DeviceObject":"\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy9"}"#,
    )?;
    assert_eq!(single.len(), 1);
    assert!(is_valid_windows_guid(
        "{aabbccdd-1122-3344-5566-778899aabbcc}"
    ));
    assert!(!is_valid_windows_guid("{bad}' | Remove-Item"));
    assert_eq!(validate_windows_drive_root("c:")?, r"C:\");
    assert!(validate_windows_drive_root(r"C:\Users;whoami").is_err());
    Ok(())
}

#[test]
fn fallback_cow_vault_protects_restores_rotates_quota_and_rejects_symlinks() -> TestResult {
    let tmp = TempDir::new()?;
    let target_dir = tmp.path().join("target_work");
    let vault_root = tmp.path().join("vault_store");
    let reg_dir = tmp.path().join("reg");
    fs::create_dir_all(&target_dir)?;

    let f1 = target_dir.join("alpha.bin");
    let f2 = target_dir.join("beta.bin");
    let f3 = target_dir.join("gamma.bin");
    fs::write(&f1, vec![0xAAu8; 100])?;
    fs::write(&f2, vec![0xBBu8; 100])?;
    fs::write(&f3, vec![0xCCu8; 120])?;

    let t1 = Utc
        .with_ymd_and_hms(2026, 12, 1, 10, 0, 0)
        .single()
        .ok_or("t1")?;
    let t2 = Utc
        .with_ymd_and_hms(2026, 12, 9, 10, 0, 0)
        .single()
        .ok_or("t2")?;
    let detected = DetectedTargetFs {
        fs_type: "ext4".to_string(),
        mount_point: tmp.path().to_path_buf(),
        source: "/dev/sda1".to_string(),
    };
    let runner = MockRunner::new("linux", detected, t1);

    // Protect f1 + f2 inside quota = 250 bytes.
    let mut req1 = PreMutationSnapshotRequest::new(&target_dir, "clean-batch-1");
    req1.target_paths = vec![f1.clone(), f2.clone()];
    req1.vault_root = Some(vault_root.clone());
    req1.vault_max_bytes = 250;
    req1.registry_dir = Some(reg_dir.clone());

    let snap1 = create_pre_mutation_snapshot_with_runner(&req1, &runner)?;
    assert_eq!(snap1.provider, PreMutationSnapshotProvider::CowVault);
    assert!(snap1.rollback_supported);

    // Delete f1 + f2, then roll back via `rollback_pre_mutation_snapshot(&snap1)`.
    fs::remove_file(&f1)?;
    fs::remove_file(&f2)?;
    assert!(!f1.exists() && !f2.exists());

    let rb = rollback_pre_mutation_snapshot(&snap1)?;
    assert!(rb.succeeded);
    assert_eq!(rb.restored_paths.len(), 2);
    assert_eq!(fs::read(&f1)?, vec![0xAAu8; 100]);
    assert_eq!(fs::read(&f2)?, vec![0xBBu8; 100]);

    // Protecting f3 (120 bytes) when 200 bytes exist and quota = 250 must evict oldest (f1 = 100 bytes).
    runner.set_now(t2);
    let mut req2 = PreMutationSnapshotRequest::new(&target_dir, "clean-batch-2");
    req2.target_paths = vec![f3.clone()];
    req2.vault_root = Some(vault_root.clone());
    req2.vault_max_bytes = 250;
    req2.registry_dir = Some(reg_dir.clone());
    let _snap2 = create_pre_mutation_snapshot_with_runner(&req2, &runner)?;

    // Prune with max_snapshots = Some(1) rotates out the remaining old batch item(s).
    let prune = prune_broomie_snapshots_with_runner(
        &SnapshotRetentionPolicy {
            max_snapshots: Some(1),
            max_age_secs: None,
            vault_max_bytes: 250,
            providers: vec![PreMutationSnapshotProvider::CowVault],
            vault_root: Some(vault_root.clone()),
            registry_dir: Some(reg_dir),
            dry_run: false,
            ..SnapshotRetentionPolicy::default()
        },
        &runner,
    )?;
    assert!(!prune.pruned_ids.is_empty());
    assert!(prune.freed_bytes > 0);

    // Symlink safety: symlink in `target_paths` and symlink `vault_root` must be rejected.
    #[cfg(unix)]
    {
        let sym_file = target_dir.join("sym.bin");
        std::os::unix::fs::symlink(&f1, &sym_file)?;
        let mut sym_req = PreMutationSnapshotRequest::new(&target_dir, "sym");
        sym_req.target_paths = vec![sym_file];
        sym_req.vault_root = Some(vault_root.clone());
        assert!(matches!(
            create_pre_mutation_snapshot_with_runner(&sym_req, &runner),
            Err(RecoveryError::UnsafeTargetPath { .. })
        ));

        let sym_vault = tmp.path().join("sym_vault");
        std::os::unix::fs::symlink(&vault_root, &sym_vault)?;
        let mut sym_v_req = PreMutationSnapshotRequest::new(&target_dir, "sym-vault");
        sym_v_req.target_paths = vec![f3];
        sym_v_req.vault_root = Some(sym_vault);
        assert!(matches!(
            create_pre_mutation_snapshot_with_runner(&sym_v_req, &runner),
            Err(RecoveryError::UnsafeTargetPath { .. })
        ));
    }

    Ok(())
}

/// Regression: a clean target that vanished between scan and apply (benign race) must not abort
/// the whole pre-mutation CoW-vault snapshot; surviving targets must still be protected.
#[test]
fn cow_vault_snapshot_skips_targets_that_vanished_after_scan() -> TestResult {
    let tmp = TempDir::new()?;
    let target_dir = tmp.path().join("target_work");
    let vault_root = tmp.path().join("vault_store");
    let reg_dir = tmp.path().join("reg");
    fs::create_dir_all(&target_dir)?;

    // `live.bin` exists now; `gone.bin` was collected at scan time but removed before apply.
    let live = target_dir.join("live.bin");
    let gone = target_dir.join("gone.bin");
    fs::write(&live, vec![0x5Au8; 64])?;
    fs::write(&gone, vec![0x77u8; 32])?;
    fs::remove_file(&gone)?;

    let detected = DetectedTargetFs {
        fs_type: "ext4".to_string(),
        mount_point: tmp.path().to_path_buf(),
        source: "/dev/sda1".to_string(),
    };
    let now = Utc
        .with_ymd_and_hms(2026, 12, 10, 9, 0, 0)
        .single()
        .ok_or("now")?;
    let runner = MockRunner::new("linux", detected, now);

    let mut req = PreMutationSnapshotRequest::new(&target_dir, "clean-23items");
    req.target_paths = vec![live.clone(), gone];
    req.vault_root = Some(vault_root.clone());
    req.registry_dir = Some(reg_dir);

    let snap = create_pre_mutation_snapshot_with_runner(&req, &runner)?;
    assert_eq!(snap.provider, PreMutationSnapshotProvider::CowVault);
    assert!(snap.rollback_supported);

    // The surviving target is verified recoverable from the snapshot.
    fs::remove_file(&live)?;
    let rb = rollback_pre_mutation_snapshot(&snap)?;
    assert!(rb.succeeded);
    assert_eq!(rb.restored_paths, vec![live.clone()]);
    assert_eq!(fs::read(&live)?, vec![0x5Au8; 64]);
    Ok(())
}

#[test]
fn mountinfo_and_unix_mount_parsers_handle_spaces_longest_prefix_and_overmounts() -> TestResult {
    let mountinfo = "\
22 1 0:21 / / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw,subvol=/@
48 22 0:34 / /home/My\\040Drive rw,relatime shared:2 - zfs tank/my\\040drive rw,xattr
";
    let det_root = parse_linux_mountinfo_fs_for_path(mountinfo, Path::new("/var/log"))
        .ok_or("missing root")?;
    assert_eq!(det_root.fs_type, "btrfs");
    assert_eq!(det_root.mount_point, PathBuf::from("/"));

    let det_sub =
        parse_linux_mountinfo_fs_for_path(mountinfo, Path::new("/home/My Drive/projects"))
            .ok_or("missing zfs")?;
    assert_eq!(det_sub.fs_type, "zfs");
    assert_eq!(det_sub.source, "tank/my drive");
    assert_eq!(det_sub.mount_point, PathBuf::from("/home/My Drive"));

    let bsd_mount = "\
tank/ROOT/default on / (zfs, local, noatime, nfsv4acls)
tank/home on /usr/home (zfs, local, nfsv4acls)
";
    let det_bsd =
        parse_mount_output_fs_for_path(bsd_mount, Path::new("/usr/home/alice")).ok_or("bsd")?;
    assert_eq!(det_bsd.fs_type, "zfs");
    assert_eq!(det_bsd.source, "tank/home");
    Ok(())
}
