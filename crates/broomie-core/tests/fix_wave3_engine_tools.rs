#![allow(clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use broomie_core::optimizer::{
    OptimizationAction, OptimizationCategory, OptimizationOutcome, OptimizationRecommendation,
    OptimizationRisk, OptimizationSeverity, OptimizationSummary,
};
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, ElevationPlan, ElevationTool, LinuxDistro,
    MockElevationRunner, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
};
use broomie_core::storage::StorageDb;
use broomie_core::{
    AutoStartMode, BroomieConfig, CoreBackend, CoreCommand, CoreEvent, CustomDiskActionHook,
    DeletionMode, PROPOSAL_DEFAULT_TTL_SECS, PreMutationSnapshotProvider, ProposalVerifyStatus,
    RealCoreBackend, SIGNATURE_KIND_UNSIGNED_NO_KEY, SafetyGuard, ScanProfile,
    SignedCleanupProposal, build_cleanup_plan, build_signed_cleanup_proposal,
    clean_item_from_hygiene_path, ensure_proposal_device_key, proposal_to_storage_record,
    verify_signed_cleanup_proposal,
};
#[cfg(unix)]
use broomie_core::{PROPOSAL_KEY_FILENAME, load_proposal_device_key};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn linux_user_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "wave3-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
    }
}

fn macos_user_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::MacOs {
            version: "15.2".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "wave3-mac".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("Aqua".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Osascript, ElevationTool::Sudo],
    }
}

fn windows_user_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Windows {
            build: "26100".to_string(),
        },
        arch: "x86_64".to_string(),
        hostname: "wave3-win".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("WindowsExplorer".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::WindowsUac],
    }
}

fn make_isolated_paths(root: &Path) -> StandardPaths {
    let home = root.join("home");
    fs::create_dir_all(&home).expect("create home");
    let paths = StandardPaths::for_home(home);
    fs::create_dir_all(&paths.cache_dir).expect("create cache");
    fs::create_dir_all(&paths.config_dir).expect("create config");
    fs::create_dir_all(&paths.data_dir).expect("create data");
    fs::create_dir_all(&paths.state_dir).expect("create state");
    paths
}

fn make_opt_rec(
    id: &str,
    program: &str,
    args: Vec<&str>,
    elev: Option<ElevationPlan>,
) -> OptimizationRecommendation {
    OptimizationRecommendation {
        id: id.to_string(),
        title: format!("Opt {id}"),
        category: OptimizationCategory::System,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "test".to_string(),
            evidence: vec!["test".to_string()],
            why_it_matters: "test".to_string(),
            expected_outcome: "test".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: program.to_string(),
            args: args.into_iter().map(String::from).collect(),
            requires_elevation: elev,
        },
        reversible: true,
    }
}

async fn dispatch(backend: &dyn CoreBackend, cmd: CoreCommand) -> Vec<CoreEvent> {
    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(cmd, tx, CancellationToken::new())
        .await
        .expect("dispatch succeeds");
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    out
}

#[tokio::test]
async fn core05_apply_optimization_registry_rejects_unknown_and_tampered_commands() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let profile = linux_user_profile();
    let db = StorageDb::open_in_memory().expect("db");
    let runner = Arc::new(MockElevationRunner::new().with_expected_password("pw"));
    let backend = RealCoreBackend::with_context(
        profile.clone(),
        paths.clone(),
        BroomieConfig::default(),
        Some(db),
    )
    .expect("backend")
    .with_elevation_runner(runner.clone());

    let malicious_cases = [
        // Unknown ID with arbitrary shell
        make_opt_rec("opt.evil.rce", "sh", vec!["-c", "id"], None),
        // Advisory ID disguised as Command
        make_opt_rec("opt.storage.vm_discard_advisory", "echo", vec!["pwn"], None),
        // Known ID with substituted program/args
        make_opt_rec(
            "opt.storage.fstrim_now",
            "sh",
            vec!["-c", "id"],
            ElevationPlan::for_command(&profile, "sh", &["-c", "id"], "evil"),
        ),
        // Known ID stripping elevation while running as User
        make_opt_rec("opt.storage.fstrim_now", "fstrim", vec!["-av"], None),
        // Known unprivileged ID attaching unexpected elevation
        make_opt_rec(
            "opt.linux.dns_flush",
            "resolvectl",
            vec!["flush-caches"],
            ElevationPlan::for_command(&profile, "resolvectl", &["flush-caches"], "elev"),
        ),
        // Btrfs discard with non-allowlisted mount option
        make_opt_rec(
            "opt.storage.btrfs_discard",
            "mount",
            vec!["-o", "remount,exec", "/"],
            ElevationPlan::for_command(&profile, "mount", &["-o", "remount,exec", "/"], "mount"),
        ),
        // Colima VM name traversal
        make_opt_rec(
            "opt.storage.colima_fstrim.../etc",
            "colima",
            vec!["ssh", "--profile", "../etc", "--", "sudo", "fstrim", "-av"],
            None,
        ),
        // SQLite vacuum targeting outside home/Library
        make_opt_rec(
            "opt.macos.sqlite_vacuum",
            "sqlite3",
            vec!["/etc/passwd", "VACUUM;"],
            None,
        ),
        // SQLite vacuum with non-VACUUM statement
        make_opt_rec(
            "opt.macos.sqlite_vacuum",
            "sqlite3",
            vec![
                paths
                    .home
                    .join("Library/Safari/History.db")
                    .to_str()
                    .expect("utf8"),
                ".shell id",
            ],
            None,
        ),
    ];

    for rec in malicious_cases {
        for dry_run in [true, false] {
            let evs = dispatch(
                &backend,
                CoreCommand::ApplyOptimization {
                    recommendation: Box::new(rec.clone()),
                    dry_run,
                    credential: ElevationCredential::Password(ElevationPassword::new(
                        "pw".to_string(),
                    )),
                },
            )
            .await;
            assert!(
                matches!(
                    evs.as_slice(),
                    [CoreEvent::OptimizationApplied(res)] if res.outcome == OptimizationOutcome::Failed
                ),
                "expected Failed for tampered/unknown rule {} (dry_run={dry_run}): {evs:?}",
                rec.id
            );
        }
    }

    // Mismatched ElevationPlan target vs command program/args must fail before elevation.
    let mismatched_plan =
        ElevationPlan::for_command(&profile, "bash", &["-c", "id"], "mismatched target");
    let mismatch_rec = make_opt_rec(
        "opt.storage.fstrim_now",
        "fstrim",
        vec!["-av"],
        mismatched_plan,
    );
    let evs = dispatch(
        &backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(mismatch_rec),
            dry_run: false,
            credential: ElevationCredential::Password(ElevationPassword::new("pw".to_string())),
        },
    )
    .await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::OptimizationApplied(res)] if res.outcome == OptimizationOutcome::Failed
    ));

    // Also reject Sudo/Pkexec outer `args` tampering even if `target_program` matches.
    let mut outer_tampered =
        ElevationPlan::for_command(&profile, "fstrim", &["-av"], "fstrim").expect("plan");
    outer_tampered.args = vec!["bash".to_string(), "-c".to_string(), "id".to_string()];
    let outer_rec = make_opt_rec(
        "opt.storage.fstrim_now",
        "fstrim",
        vec!["-av"],
        Some(outer_tampered),
    );
    let evs_outer = dispatch(
        &backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(outer_rec),
            dry_run: false,
            credential: ElevationCredential::Password(ElevationPassword::new("pw".to_string())),
        },
    )
    .await;
    assert!(matches!(
        evs_outer.as_slice(),
        [CoreEvent::OptimizationApplied(res)] if res.outcome == OptimizationOutcome::Failed
    ));

    assert_eq!(runner.validate_calls(), 0);
    assert!(runner.executed_commands().is_empty());
}

#[tokio::test]
async fn core05_all_known_optimizer_command_ids_pass_registry_validation() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let linux_prof = linux_user_profile();
    let mac_prof = macos_user_profile();
    let win_prof = windows_user_profile();

    let backend = RealCoreBackend::with_context(
        linux_prof.clone(),
        paths.clone(),
        BroomieConfig::default(),
        Some(StorageDb::open_in_memory().expect("db")),
    )
    .expect("backend");

    let safari_db = paths.home.join("Library/Safari/History.db");
    let messages_db = paths.home.join("Library/Messages/chat.db");
    let mail_db = paths.home.join("Library/Mail/V10/MailData/Envelope Index");

    let all_valid_recs = vec![
        make_opt_rec(
            "opt.storage.fstrim_timer",
            "systemctl",
            vec!["enable", "--now", "fstrim.timer"],
            ElevationPlan::for_command(
                &linux_prof,
                "systemctl",
                &["enable", "--now", "fstrim.timer"],
                "timer",
            ),
        ),
        make_opt_rec(
            "opt.storage.fstrim_now",
            "fstrim",
            vec!["-av"],
            ElevationPlan::for_command(&linux_prof, "fstrim", &["-av"], "fstrim"),
        ),
        make_opt_rec(
            "opt.storage.btrfs_discard",
            "mount",
            vec!["-o", "remount,discard=async", "/"],
            ElevationPlan::for_command(
                &linux_prof,
                "mount",
                &["-o", "remount,discard=async", "/"],
                "discard",
            ),
        ),
        make_opt_rec(
            "opt.storage.btrfs_discard:/home",
            "mount",
            vec!["-o", "remount,discard=async", "/home"],
            ElevationPlan::for_command(
                &linux_prof,
                "mount",
                &["-o", "remount,discard=async", "/home"],
                "discard home",
            ),
        ),
        make_opt_rec(
            "opt.storage.btrfs_metadata_balance",
            "btrfs",
            vec!["balance", "start", "-musage=50", "/"],
            ElevationPlan::for_command(
                &linux_prof,
                "btrfs",
                &["balance", "start", "-musage=50", "/"],
                "meta",
            ),
        ),
        make_opt_rec(
            "opt.storage.btrfs_health:/home",
            "btrfs",
            vec!["balance", "start", "-dusage=50", "-musage=50", "/home"],
            ElevationPlan::for_command(
                &linux_prof,
                "btrfs",
                &["balance", "start", "-dusage=50", "-musage=50", "/home"],
                "health",
            ),
        ),
        make_opt_rec(
            "opt.storage.btrfs_resize_max:/home",
            "btrfs",
            vec!["filesystem", "resize", "max", "/home"],
            ElevationPlan::for_command(
                &linux_prof,
                "btrfs",
                &["filesystem", "resize", "max", "/home"],
                "resize",
            ),
        ),
        make_opt_rec(
            "opt.system.journald_cap",
            "journalctl",
            vec!["--vacuum-size=500M"],
            ElevationPlan::for_command(&linux_prof, "journalctl", &["--vacuum-size=500M"], "j"),
        ),
        make_opt_rec(
            "opt.system.paccache_keep1",
            "paccache",
            vec!["-rk1"],
            ElevationPlan::for_command(&linux_prof, "paccache", &["-rk1"], "p1"),
        ),
        make_opt_rec(
            "opt.system.paccache_uninstalled",
            "paccache",
            vec!["-ruk0"],
            ElevationPlan::for_command(&linux_prof, "paccache", &["-ruk0"], "p0"),
        ),
        make_opt_rec(
            "opt.linux.dns_flush",
            "resolvectl",
            vec!["flush-caches"],
            None,
        ),
        make_opt_rec(
            "opt.macos.dsstore_network",
            "defaults",
            vec![
                "write",
                "com.apple.desktopservices",
                "DSDontWriteNetworkStores",
                "-bool",
                "true",
            ],
            None,
        ),
        make_opt_rec(
            "opt.macos.quicklook_cache",
            "qlmanage",
            vec!["-r", "cache"],
            None,
        ),
        make_opt_rec(
            "macos.launchservices_rebuild",
            "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister",
            vec!["-gc", "-r", "-all", "local,system,user"],
            None,
        ),
        make_opt_rec(
            "macos.quicklook_reset",
            "sh",
            vec!["-c", "qlmanage -r && qlmanage -r cache"],
            None,
        ),
        make_opt_rec(
            "macos.font_cache_reset",
            "atsutil",
            vec!["databases", "-removeUser"],
            None,
        ),
        make_opt_rec(
            "opt.macos.sqlite_vacuum",
            "sqlite3",
            vec![safari_db.to_str().expect("utf8"), "VACUUM;"],
            None,
        ),
        make_opt_rec(
            "opt.macos.sqlite_vacuum:messages_database",
            "sqlite3",
            vec![messages_db.to_str().expect("utf8"), "VACUUM;"],
            None,
        ),
        make_opt_rec(
            "opt.macos.sqlite_vacuum:apple_mail_envelope_index_v10",
            "sqlite3",
            vec![mail_db.to_str().expect("utf8"), "VACUUM;"],
            None,
        ),
        make_opt_rec(
            "opt.storage.colima_fstrim.default",
            "colima",
            vec!["ssh", "--profile", "default", "--", "sudo", "fstrim", "-av"],
            None,
        ),
        make_opt_rec(
            "opt.storage.lima_fstrim.alpine",
            "limactl",
            vec!["shell", "alpine", "--", "sudo", "fstrim", "-av"],
            None,
        ),
        make_opt_rec("opt.windows.dns_flush", "ipconfig", vec!["/flushdns"], None),
    ];

    for rec in all_valid_recs {
        let evs = dispatch(
            &backend,
            CoreCommand::ApplyOptimization {
                recommendation: Box::new(rec.clone()),
                dry_run: true,
                credential: ElevationCredential::NativePrompt,
            },
        )
        .await;
        assert!(
            matches!(
                evs.as_slice(),
                [CoreEvent::OptimizationApplied(res)] if res.outcome == OptimizationOutcome::DryRun
            ),
            "expected DryRun pass for known rule {}: {evs:?}",
            rec.id
        );
    }

    // Also verify macOS elevated dns_flush and Windows elevated rules against matching OS profiles.
    let mac_backend = RealCoreBackend::with_context(
        mac_prof.clone(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("mac backend");
    let mac_dns = make_opt_rec(
        "opt.macos.dns_flush",
        "sh",
        vec![
            "-c",
            "dscacheutil -flushcache && killall -HUP mDNSResponder",
        ],
        ElevationPlan::for_command(
            &mac_prof,
            "sh",
            &[
                "-c",
                "dscacheutil -flushcache && killall -HUP mDNSResponder",
            ],
            "flush mac dns",
        ),
    );
    let mac_evs = dispatch(
        &mac_backend,
        CoreCommand::ApplyOptimization {
            recommendation: Box::new(mac_dns),
            dry_run: true,
            credential: ElevationCredential::NativePrompt,
        },
    )
    .await;
    assert!(matches!(
        mac_evs.as_slice(),
        [CoreEvent::OptimizationApplied(res)] if res.outcome == OptimizationOutcome::DryRun
    ));

    let win_backend =
        RealCoreBackend::with_context(win_prof.clone(), paths, BroomieConfig::default(), None)
            .expect("win backend");
    for rec in [
        make_opt_rec(
            "opt.windows.trim_disabled",
            "fsutil",
            vec!["behavior", "set", "DisableDeleteNotify", "0"],
            ElevationPlan::for_command(
                &win_prof,
                "fsutil",
                &["behavior", "set", "DisableDeleteNotify", "0"],
                "trim",
            ),
        ),
        make_opt_rec(
            "win.winsxs_cleanup",
            "dism.exe",
            vec!["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
            ElevationPlan::for_command(
                &win_prof,
                "dism.exe",
                &["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                "dism",
            ),
        ),
    ] {
        let win_evs = dispatch(
            &win_backend,
            CoreCommand::ApplyOptimization {
                recommendation: Box::new(rec.clone()),
                dry_run: true,
                credential: ElevationCredential::NativePrompt,
            },
        )
        .await;
        assert!(
            matches!(
                win_evs.as_slice(),
                [CoreEvent::OptimizationApplied(res)] if res.outcome == OptimizationOutcome::DryRun
            ),
            "expected DryRun pass for Windows rule {}: {win_evs:?}",
            rec.id
        );
    }
}

#[tokio::test]
async fn core05_run_custom_disk_hook_enforces_persisted_config_hook_and_template() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let scan_dir = paths.home.join("scan_dir");
    fs::create_dir_all(&scan_dir).expect("mkdir scan_dir");

    let mut cfg = BroomieConfig::default();
    cfg.custom_disk_hooks.push(CustomDiskActionHook {
        id: "inspect-dir".to_string(),
        label: "Inspect directory".to_string(),
        command_template: "ls -ld %p".to_string(),
        dry_run_supported: true,
    });

    let backend =
        RealCoreBackend::with_context(linux_user_profile(), paths, cfg, None).expect("backend");

    // 1. Unknown hook_id must be rejected.
    let (tx1, _rx1) = mpsc::channel(8);
    let err_unknown = backend
        .execute(
            CoreCommand::RunCustomDiskHook {
                hook_id: "unregistered".to_string(),
                command_template: "ls -ld %p".to_string(),
                target_path: scan_dir.clone(),
            },
            tx1,
            CancellationToken::new(),
        )
        .await
        .expect_err("unregistered hook_id must fail");
    assert!(err_unknown.to_string().contains("unregistered"));

    // 2. Registered hook_id with mismatched command_template must be rejected.
    let (tx2, _rx2) = mpsc::channel(8);
    let err_mismatch = backend
        .execute(
            CoreCommand::RunCustomDiskHook {
                hook_id: "inspect-dir".to_string(),
                command_template: "rm -rf %p".to_string(),
                target_path: scan_dir.clone(),
            },
            tx2,
            CancellationToken::new(),
        )
        .await
        .expect_err("mismatched command_template must fail");
    assert!(err_mismatch.to_string().contains("command_template"));

    // 3. Matching persisted hook_id + command_template executes successfully.
    if broomie_core::platform::find_executable_in_enriched_path("ls").is_some() {
        let evs = dispatch(
            &backend,
            CoreCommand::RunCustomDiskHook {
                hook_id: "inspect-dir".to_string(),
                command_template: "ls -ld %p".to_string(),
                target_path: scan_dir,
            },
        )
        .await;
        assert!(matches!(
            evs.as_slice(),
            [CoreEvent::CustomDiskHookCompleted { hook_id, exit_code: 0, .. }] if hook_id == "inspect-dir"
        ));
    }
}

#[tokio::test]
async fn core09_core15_mcp01_proposal_replay_downgrade_symlink_readonly_and_json_apply() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let mut cow_cfg = BroomieConfig::default();
    cow_cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    cow_cfg.save(&paths).expect("save cow_vault test config");
    ensure_proposal_device_key(&paths).expect("create proposal.key");
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let cancel = CancellationToken::new();

    let target = paths.cache_dir.join("proposal-target.bin");
    fs::write(&target, b"target-bytes").expect("write target");

    let mut item = clean_item_from_hygiene_path(&target, false);
    item.selected_by_default = true;
    item.size_bytes = 12;
    let plan = build_cleanup_plan(ScanProfile::Quick, DeletionMode::Permanent, vec![item])
        .expect("build plan");
    let signed = build_signed_cleanup_proposal(
        &paths,
        plan,
        DeletionMode::Permanent,
        "broomie_core",
        "CORE-09/15/MCP-01 test",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("build signed proposal");

    // 1. Signature-stripping downgrade MUST return SignatureMismatch when proposal.key exists on disk.
    let mut downgraded = signed.clone();
    downgraded.signature_kind = SIGNATURE_KIND_UNSIGNED_NO_KEY.to_string();
    downgraded.signature_mac_hex.clear();
    let down_insp =
        verify_signed_cleanup_proposal(&paths, &guard, &downgraded, Some(&downgraded.uri), &cancel)
            .expect("verify downgraded");
    assert_eq!(down_insp.status, ProposalVerifyStatus::SignatureMismatch);
    assert!(!down_insp.mac_verified);
    assert!(!down_insp.can_apply);

    // 2. Symlink to a hard-blocked system directory is hard-blocked, and applying a symlink
    //    targeting a real directory unlinks only the symlink leaf without traversing into it.
    #[cfg(unix)]
    {
        let blocked_link = paths.cache_dir.join("link_to_etc");
        std::os::unix::fs::symlink(Path::new("/etc"), &blocked_link).expect("symlink /etc");
        let mut blocked_item = clean_item_from_hygiene_path(&blocked_link, false);
        blocked_item.selected_by_default = true;
        let blocked_plan =
            build_cleanup_plan(ScanProfile::Quick, DeletionMode::DryRun, vec![blocked_item])
                .expect("blocked sym plan");
        let blocked_prop = build_signed_cleanup_proposal(
            &paths,
            blocked_plan,
            DeletionMode::DryRun,
            "broomie_core",
            "Symlink to /etc probe",
            PROPOSAL_DEFAULT_TTL_SECS,
        )
        .expect("blocked sym proposal");
        let sym_insp = verify_signed_cleanup_proposal(&paths, &guard, &blocked_prop, None, &cancel)
            .expect("verify sym");
        assert!(sym_insp.hard_blocked_count > 0);
        assert!(!sym_insp.can_apply);

        let real_dir = paths.cache_dir.join("real_subdir");
        let secret_file = real_dir.join("keep_me.txt");
        fs::create_dir_all(&real_dir).expect("mkdir real_subdir");
        fs::write(&secret_file, b"keep").expect("write secret");
        let link_dir = paths.cache_dir.join("link_subdir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink dir");
        let mut sym_item = clean_item_from_hygiene_path(&link_dir, false);
        sym_item.selected_by_default = true;
        let sym_plan =
            build_cleanup_plan(ScanProfile::Quick, DeletionMode::Permanent, vec![sym_item])
                .expect("sym plan");
        let sym_prop = build_signed_cleanup_proposal(
            &paths,
            sym_plan,
            DeletionMode::Permanent,
            "broomie_core",
            "Symlink dir leaf probe",
            PROPOSAL_DEFAULT_TTL_SECS,
        )
        .expect("sym proposal");
        let rw_sym_backend = RealCoreBackend::new_with_paths(paths.clone()).expect("rw sym");
        let sym_apply = dispatch(
            &rw_sym_backend,
            CoreCommand::ApplySignedCleanupProposal {
                proposal_hash: serde_json::to_string(&sym_prop).expect("ser sym_prop"),
                dry_run: false,
            },
        )
        .await;
        assert!(sym_apply.iter().any(|ev| matches!(
            ev,
            CoreEvent::SignedCleanupProposalApplied(sum) if sum.succeeded_count == 1
        )));
        assert!(
            fs::symlink_metadata(&link_dir).is_err(),
            "symlink leaf should be removed"
        );
        assert!(
            secret_file.exists(),
            "target inside symlinked directory must remain intact"
        );
    }

    // 3. Persist pending proposal in telemetry.db, test read-only dry_run (CORE-09 + CORE-15).
    {
        let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
        let rec = proposal_to_storage_record(&signed, "pending").expect("to rec");
        db.upsert_signed_cleanup_proposal(&rec).expect("upsert");
    }
    let ro_backend = RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("ro backend");
    let ro_dry_evs = dispatch(
        &ro_backend,
        CoreCommand::ApplySignedCleanupProposal {
            proposal_hash: signed.proposal_hash.clone(),
            dry_run: true,
        },
    )
    .await;
    assert!(ro_dry_evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::SignedCleanupProposalApplied(sum)
            if sum.mode == DeletionMode::DryRun && sum.succeeded_count == 1
    )));
    assert!(target.exists(), "dry_run must leave target untouched");

    // 4. MCP-01: Read-only backend dry_run with inline JSON proposal (not persisted) works too.
    let target2 = paths.cache_dir.join("mcp-json-target.bin");
    fs::write(&target2, b"mcp-json-bytes").expect("write target2");
    let mut item2 = clean_item_from_hygiene_path(&target2, false);
    item2.selected_by_default = true;
    item2.size_bytes = 14;
    let plan2 = build_cleanup_plan(ScanProfile::Quick, DeletionMode::Permanent, vec![item2])
        .expect("plan2");
    let mcp_signed: SignedCleanupProposal = build_signed_cleanup_proposal(
        &paths,
        plan2,
        DeletionMode::Permanent,
        "broomie_mcp",
        "MCP JSON proposal",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("mcp signed");
    let mcp_json = serde_json::to_string(&mcp_signed).expect("serialize mcp proposal");

    let verify_inline = dispatch(
        &ro_backend,
        CoreCommand::VerifySignedCleanupProposal {
            uri_or_hash: mcp_json.clone(),
            raw_json: None,
        },
    )
    .await;
    assert!(matches!(
        verify_inline.as_slice(),
        [CoreEvent::SignedCleanupProposalVerified(insp)]
            if insp.status == ProposalVerifyStatus::Verified && insp.can_apply
    ));

    let mcp_dry_evs = dispatch(
        &ro_backend,
        CoreCommand::ApplySignedCleanupProposal {
            proposal_hash: mcp_json.clone(),
            dry_run: true,
        },
    )
    .await;
    assert!(mcp_dry_evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::SignedCleanupProposalApplied(sum)
            if sum.mode == DeletionMode::DryRun && sum.succeeded_count == 1
    )));
    assert!(target2.exists());

    // 5. Writable backend: apply persisted proposal once -> succeeds; replay MUST fail even if target recreated!
    let rw_backend = RealCoreBackend::new_with_paths(paths.clone()).expect("rw backend");
    let apply_evs = dispatch(
        &rw_backend,
        CoreCommand::ApplySignedCleanupProposal {
            proposal_hash: signed.proposal_hash.clone(),
            dry_run: false,
        },
    )
    .await;
    assert!(apply_evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::SignedCleanupProposalApplied(sum) if sum.succeeded_count == 1
    )));
    assert!(!target.exists());

    // Recreate target and try replaying already-applied DB proposal.
    fs::write(&target, b"recreated-user-file").expect("recreate target");
    let (tx_rep, _rx_rep) = mpsc::channel(8);
    let replay_err = rw_backend
        .execute(
            CoreCommand::ApplySignedCleanupProposal {
                proposal_hash: signed.proposal_hash.clone(),
                dry_run: false,
            },
            tx_rep,
            CancellationToken::new(),
        )
        .await
        .expect_err("replaying applied proposal must fail");
    assert!(
        replay_err.to_string().contains("replay") || replay_err.to_string().contains("applied")
    );
    assert!(
        target.exists(),
        "recreated file must not be deleted on replay"
    );

    // 6. MCP-01: Live apply via raw JSON succeeds once, then refuses replay of the same JSON!
    let mcp_apply_evs = dispatch(
        &rw_backend,
        CoreCommand::ApplySignedCleanupProposal {
            proposal_hash: mcp_json.clone(),
            dry_run: false,
        },
    )
    .await;
    assert!(mcp_apply_evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::SignedCleanupProposalApplied(sum) if sum.succeeded_count == 1
    )));
    assert!(!target2.exists());

    fs::write(&target2, b"recreated-mcp-target").expect("recreate target2");
    let (tx_mcp_rep, _rx_mcp_rep) = mpsc::channel(8);
    let mcp_replay_err = rw_backend
        .execute(
            CoreCommand::ApplySignedCleanupProposal {
                proposal_hash: mcp_json,
                dry_run: false,
            },
            tx_mcp_rep,
            CancellationToken::new(),
        )
        .await
        .expect_err("replaying raw JSON proposal must fail");
    assert!(mcp_replay_err.to_string().contains("applied"));
    assert!(target2.exists());

    // 7. Rejected proposal status must refuse apply.
    {
        let target3 = paths.cache_dir.join("rejected-target.bin");
        fs::write(&target3, b"rej").expect("write target3");
        let mut item3 = clean_item_from_hygiene_path(&target3, false);
        item3.selected_by_default = true;
        item3.size_bytes = 3;
        let plan3 = build_cleanup_plan(ScanProfile::Quick, DeletionMode::Permanent, vec![item3])
            .expect("plan3");
        let rej_prop = build_signed_cleanup_proposal(
            &paths,
            plan3,
            DeletionMode::Permanent,
            "broomie_core",
            "Rejected proposal",
            PROPOSAL_DEFAULT_TTL_SECS,
        )
        .expect("rej prop");
        let db = rw_backend.storage().expect("storage");
        let rec = proposal_to_storage_record(&rej_prop, "rejected").expect("to rec");
        db.upsert_signed_cleanup_proposal(&rec)
            .expect("upsert rejected");

        let (tx_rej, _rx_rej) = mpsc::channel(8);
        assert!(
            rw_backend
                .execute(
                    CoreCommand::ApplySignedCleanupProposal {
                        proposal_hash: rej_prop.proposal_hash,
                        dry_run: false,
                    },
                    tx_rej,
                    CancellationToken::new(),
                )
                .await
                .is_err()
        );
        assert!(target3.exists());
    }

    // 8. Symlinked proposal.key must be rejected cleanly on Unix.
    #[cfg(unix)]
    {
        let key_path = paths.data_dir.join(PROPOSAL_KEY_FILENAME);
        let alt_key = tmp.path().join("external.key");
        fs::copy(&key_path, &alt_key).expect("copy key");
        fs::remove_file(&key_path).expect("rm key");
        std::os::unix::fs::symlink(&alt_key, &key_path).expect("symlink key");

        assert!(
            load_proposal_device_key(&paths).is_err(),
            "load_proposal_device_key must reject symlinked proposal.key"
        );
        assert!(
            ensure_proposal_device_key(&paths).is_err(),
            "ensure_proposal_device_key must reject symlinked proposal.key"
        );
        assert!(
            verify_signed_cleanup_proposal(&paths, &guard, &signed, None, &cancel).is_err(),
            "verify_signed_cleanup_proposal must reject symlinked proposal.key"
        );
    }
}

#[tokio::test]
async fn core07_compact_wsl_vhdx_with_zero_targets_skips_elevation() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let runner = Arc::new(MockElevationRunner::new());
    let backend = RealCoreBackend::with_context(
        windows_user_profile(),
        paths,
        BroomieConfig::default(),
        None,
    )
    .expect("win backend")
    .with_elevation_runner(runner.clone());

    let evs = dispatch(
        &backend,
        CoreCommand::CompactWslVhdx {
            prune_docker: true,
            distros: Vec::new(),
        },
    )
    .await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::WslVhdxCompacted(rep)] if !rep.wsl_shutdown && !rep.pruned_docker
    ));
    assert!(runner.executed_commands().is_empty());
}

#[tokio::test]
async fn core34_set_autostart_resolves_cli_exe_without_raw_current_exe_gui_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let backend = RealCoreBackend::with_context(
        linux_user_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("backend");

    let evs = dispatch(
        &backend,
        CoreCommand::SetAutoStart {
            enabled: true,
            mode: AutoStartMode::Daemon,
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::AutoStartStatusReady(status)] => {
            assert!(status.enabled);
            assert_eq!(status.mode, AutoStartMode::Daemon);
            let cmd = status.command.as_deref().expect("autostart command");
            assert!(cmd.contains("daemon run --no-idle-exit"));
            assert!(!cmd.contains("(deleted)"));
        }
        other => panic!("unexpected autostart events: {other:?}"),
    }

    let disable_evs = dispatch(
        &backend,
        CoreCommand::SetAutoStart {
            enabled: false,
            mode: AutoStartMode::Daemon,
        },
    )
    .await;
    assert!(matches!(
        disable_evs.as_slice(),
        [CoreEvent::AutoStartStatusReady(s)] if !s.enabled
    ));
}

#[tokio::test]
async fn windows_uninstall_helper_service_uses_encoded_powershell_not_cmd_exe() {
    fn decode_base64(input: &str) -> Vec<u8> {
        let val = |b: u8| -> u8 {
            match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => panic!("unexpected base64 byte {b}"),
            }
        };
        let bytes = input.as_bytes();
        let (chunks, rem) = bytes.as_chunks::<4>();
        assert!(rem.is_empty(), "invalid base64 length");
        let mut out = Vec::new();
        for chunk in chunks {
            let a = val(chunk[0]);
            let b = val(chunk[1]);
            let c = if chunk[2] == b'=' { 0 } else { val(chunk[2]) };
            let d = if chunk[3] == b'=' { 0 } else { val(chunk[3]) };
            let triple = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
            out.push((triple >> 16) as u8);
            if chunk[2] != b'=' {
                out.push(((triple >> 8) & 0xFF) as u8);
            }
            if chunk[3] != b'=' {
                out.push((triple & 0xFF) as u8);
            }
        }
        out
    }

    fn decode_ps_utf16le(b64: &str) -> String {
        let raw = decode_base64(b64);
        let (chunks, rem) = raw.as_chunks::<2>();
        assert!(rem.is_empty(), "invalid utf16le byte len");
        let units: Vec<u16> = chunks.iter().map(|c| u16::from_le_bytes(*c)).collect();
        String::from_utf16(&units).expect("valid utf16")
    }

    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let runner = Arc::new(MockElevationRunner::new());
    let cfg = BroomieConfig {
        helper_opt_in_enabled: true,
        ..Default::default()
    };
    let backend = RealCoreBackend::with_context(windows_user_profile(), paths, cfg, None)
        .expect("win backend")
        .with_elevation_runner(runner.clone());

    let evs = dispatch(
        &backend,
        CoreCommand::UninstallHelperService { dry_run: false },
    )
    .await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::HelperStatusReady(status)] if !status.opt_in_enabled
    ));

    let cmds = runner.executed_commands();
    assert_eq!(cmds.len(), 1);
    let (outer_prog, outer_args) = &cmds[0];
    assert_eq!(outer_prog, "powershell");
    assert_eq!(outer_args.first().map(String::as_str), Some("-NoProfile"));
    assert_eq!(
        outer_args.get(1).map(String::as_str),
        Some("-EncodedCommand")
    );
    assert!(
        !outer_args.iter().any(|a| a.contains("cmd.exe")),
        "Windows UninstallHelperService must not wrap commands in cmd.exe /C: {outer_args:?}"
    );

    let outer_script = decode_ps_utf16le(&outer_args[2]);
    let mut b64_fields = Vec::new();
    let mut rest = outer_script.as_str();
    while let Some(pos) = rest.find("FromBase64String('") {
        let after = &rest[pos + "FromBase64String('".len()..];
        let end = after.find('\'').expect("closing quote");
        b64_fields.push(&after[..end]);
        rest = &after[end + 1..];
    }
    assert_eq!(b64_fields.len(), 2, "expected target program and args");
    let inner_prog = String::from_utf8(decode_base64(b64_fields[0])).expect("utf8 prog");
    let inner_args = String::from_utf8(decode_base64(b64_fields[1])).expect("utf8 args");
    assert_eq!(inner_prog, "powershell.exe");
    let inner_tokens: Vec<&str> = inner_args.split_whitespace().collect();
    assert_eq!(
        inner_tokens.get(0..3),
        Some(["-NoProfile", "-NonInteractive", "-EncodedCommand"].as_slice())
    );
    let inner_script = decode_ps_utf16le(inner_tokens[3]);
    assert!(inner_script.contains("& sc.exe stop BroomieHelper"));
    assert!(inner_script.contains("& sc.exe delete BroomieHelper"));
    assert!(inner_script.ends_with(";exit 0"));
}
