#![allow(clippy::expect_used)]

use super::helper_service::*;
use super::optimize_exec::*;
use super::uninstaller::*;

fn win_user_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Windows {
            build: "26100".to_string(),
        },
        arch: "x86_64".to_string(),
        hostname: "win-unit".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("WindowsExplorer".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::WindowsUac],
    }
}

#[test]
fn build_windows_uninstall_item_covers_msi_uwp_and_interactive_fallback() {
    let profile = win_user_profile();
    let paths = StandardPaths::for_home(PathBuf::from("/tmp/win-home"));

    let msi_app = InstalledApp {
        name: "Example MSI".to_string(),
        identifier: "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_string(),
        version: Some("1.0".to_string()),
        install_path: Some(PathBuf::from(r"C:\Program Files\Example")),
        estimated_size_bytes: Some(1024),
        installed_at: None,
        source: AppSource::WindowsUninstall,
        icon_path: None,
    };
    let msi_item = build_windows_uninstall_item(&msi_app, &profile, &paths);
    assert!(msi_item.requires_elevation.is_some());
    assert!(matches!(
        msi_item.method,
        CleanMethod::CliCommand { ref program, .. } if program == "msiexec.exe"
    ));

    let uwp_app = InstalledApp {
        name: "Calculator".to_string(),
        identifier: "Microsoft.WindowsCalculator_11.2401.0.0_x64__8wekyb3d8bbwe".to_string(),
        version: Some("11.2401.0.0".to_string()),
        install_path: None,
        estimated_size_bytes: None,
        installed_at: None,
        source: AppSource::WindowsUninstall,
        icon_path: None,
    };
    let uwp_item = build_windows_uninstall_item(&uwp_app, &profile, &paths);
    assert!(uwp_item.requires_elevation.is_none());
    assert!(matches!(
        uwp_item.method,
        CleanMethod::CliCommand { ref program, .. } if program == "powershell.exe"
    ));

    let generic_app = InstalledApp {
        name: "Unknown Installer".to_string(),
        identifier: "UnknownInstaller".to_string(),
        version: None,
        install_path: None,
        estimated_size_bytes: None,
        installed_at: None,
        source: AppSource::WindowsUninstall,
        icon_path: None,
    };
    let fallback_item = build_windows_uninstall_item(&generic_app, &profile, &paths);
    assert!(matches!(
        fallback_item.method,
        CleanMethod::CliCommand { ref program, ref args }
            if program == "control.exe" && args == &["appwiz.cpl"]
    ));
}

#[test]
fn system_app_refuses_full_uninstall_but_allows_remnants_only() {
    use broomie_platform::{SysProcessBackend, SystemElevationRunner};
    use tempfile::TempDir;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_remnant = home.join(".config/Safari");
    std::fs::create_dir_all(&cache_remnant).expect("mkdir remnant");
    std::fs::write(cache_remnant.join("data.bin"), b"abc").expect("write remnant");

    let paths = StandardPaths::for_home(home);
    let profile = PlatformProfile {
        os: OsKind::MacOs {
            version: "15.0".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "sysapp-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let guard = SafetyGuard::new(&paths, profile.privilege);
    let sys: Arc<dyn ProcessInspector> = Arc::new(SysProcessBackend::new());
    let elevation_runner: Arc<dyn ElevationRunner> = Arc::new(SystemElevationRunner);
    let (tx, _rx) = mpsc::channel(8);
    let cancel = CancellationToken::new();

    let safari = InstalledApp {
        name: "Safari".to_string(),
        identifier: "com.apple.Safari".to_string(),
        version: Some("18.0".to_string()),
        install_path: Some(PathBuf::from("/System/Applications/Safari.app")),
        estimated_size_bytes: Some(1024),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    assert!(safari.is_system_app());

    // Live full uninstall must be refused cleanly without touching remnants.
    let (refused, _refs, warning) = execute_uninstall_against_apps(
        &profile,
        &paths,
        &guard,
        &elevation_runner,
        &sys,
        None,
        &tx,
        &cancel,
        std::slice::from_ref(&safari),
        "com.apple.Safari",
        false,
        DeletionMode::Permanent,
        false,
        Some(std::slice::from_ref(&cache_remnant)),
    )
    .expect("system app full uninstall returns clean refusal");
    assert_eq!(refused.skipped_count, 1);
    assert_eq!(refused.succeeded_count, 0);
    assert!(
        refused.outcomes[0]
            .item_id
            .starts_with("app.system_protected:")
    );
    assert!(warning.is_some_and(|w| w.contains("Protected system application")));
    assert!(cache_remnant.exists());

    // Dry-run with !remnants_only must NOT include the system app bundle in CleanSummary.
    let (dry, _refs, dry_warn) = execute_uninstall_against_apps(
        &profile,
        &paths,
        &guard,
        &elevation_runner,
        &sys,
        None,
        &tx,
        &cancel,
        std::slice::from_ref(&safari),
        "com.apple.Safari",
        false,
        DeletionMode::DryRun,
        false,
        Some(std::slice::from_ref(&cache_remnant)),
    )
    .expect("dry run");
    assert!(dry_warn.is_none());
    assert!(
        !dry.outcomes
            .iter()
            .any(|o| o.path == Path::new("/System/Applications/Safari.app"))
    );

    // Remnants-only mode safely cleans selected user leftovers.
    let (rem_clean, _refs, rem_warn) = execute_uninstall_against_apps(
        &profile,
        &paths,
        &guard,
        &elevation_runner,
        &sys,
        None,
        &tx,
        &cancel,
        &[safari],
        "com.apple.Safari",
        true,
        DeletionMode::Permanent,
        false,
        Some(std::slice::from_ref(&cache_remnant)),
    )
    .expect("remnants only clean");
    assert!(rem_warn.is_none());
    assert_eq!(rem_clean.succeeded_count, 1);
    assert!(!cache_remnant.exists());
}

#[test]
fn btrfs_preflight_validates_password_once_before_elevated_status_check() {
    use crate::{OptimizationCategory, OptimizationSeverity, OptimizationSummary};
    use broomie_platform::{ElevationPassword, MockElevationRunner};

    let rec = OptimizationRecommendation {
        id: "opt.storage.btrfs_metadata_balance".to_string(),
        title: "Balance Btrfs Metadata Chunks".to_string(),
        category: OptimizationCategory::Filesystem,
        severity: OptimizationSeverity::Warning,
        risk: OptimizationRisk::Caution,
        reversible: false,
        summary: OptimizationSummary {
            root_cause: "Sparse Btrfs metadata chunks".to_string(),
            evidence: vec!["metadata sparse".to_string()],
            why_it_matters: "Reclaim sparse metadata chunks".to_string(),
            expected_outcome: "Balance metadata".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "btrfs".to_string(),
            args: vec![
                "balance".to_string(),
                "start".to_string(),
                "-musage=50".to_string(),
                "/".to_string(),
            ],
            requires_elevation: Some(ElevationPlan {
                tool: broomie_platform::ElevationTool::Sudo,
                command: "sudo".to_string(),
                args: vec![
                    "btrfs".to_string(),
                    "balance".to_string(),
                    "start".to_string(),
                    "-musage=50".to_string(),
                    "/".to_string(),
                ],
                description: "Btrfs balance".to_string(),
                requires_tty: false,
                target_program: "btrfs".to_string(),
                target_args: vec![
                    "balance".to_string(),
                    "start".to_string(),
                    "-musage=50".to_string(),
                    "/".to_string(),
                ],
                supports_password_stdin: true,
            }),
        },
    };
    let plan = match &rec.action {
        OptimizationAction::Command {
            requires_elevation, ..
        } => requires_elevation.as_ref().expect("plan"),
        _ => unreachable!(),
    };
    let cancel = CancellationToken::new();

    // 1. Wrong non-empty password fails once in validate_password without touching execute().
    let runner_wrong = MockElevationRunner::new().with_expected_password("correct-pw");
    let wrong_cred = ElevationCredential::Password(ElevationPassword::new("wrong-pw".to_string()));
    let mut validated = false;
    let res_wrong = check_btrfs_balance_preflight_idle_with_probes(
        &rec,
        Path::new("/"),
        "btrfs balance start -musage=50 /",
        PrivilegeLevel::User,
        &wrong_cred,
        Some(plan),
        &runner_wrong,
        None,
        &cancel,
        None,
        Some(BtrfsBalanceStatus::PermissionDenied),
        &mut validated,
    );
    assert!(matches!(
        res_wrong,
        Err(BtrfsPreflightError::Fatal(
            BroomieError::ElevationAuthFailed(_)
        ))
    ));
    assert!(!validated);
    assert_eq!(runner_wrong.validate_calls(), 1);
    assert!(runner_wrong.executed_commands().is_empty());

    // 2. Empty password with no cached/nopasswd sudo fails without invoking validate or execute.
    let runner_empty = MockElevationRunner::new().with_expected_password("correct-pw");
    let empty_cred = ElevationCredential::Password(ElevationPassword::new(String::new()));
    let mut validated_empty = false;
    let res_empty = check_btrfs_balance_preflight_idle_with_probes(
        &rec,
        Path::new("/"),
        "btrfs balance start -musage=50 /",
        PrivilegeLevel::User,
        &empty_cred,
        Some(plan),
        &runner_empty,
        None,
        &cancel,
        None,
        Some(BtrfsBalanceStatus::PermissionDenied),
        &mut validated_empty,
    );
    assert!(matches!(
        res_empty,
        Err(BtrfsPreflightError::Fatal(
            BroomieError::ElevationAuthFailed(_)
        ))
    ));
    assert_eq!(runner_empty.validate_calls(), 0);
    assert!(runner_empty.executed_commands().is_empty());

    // 3. Valid password validates once, executes elevated status check, and marks validated=true.
    let runner_ok = MockElevationRunner::new().with_expected_password("correct-pw");
    let ok_cred = ElevationCredential::Password(ElevationPassword::new("correct-pw".to_string()));
    let mut validated_ok = false;
    let res_ok = check_btrfs_balance_preflight_idle_with_probes(
        &rec,
        Path::new("/"),
        "btrfs balance start -musage=50 /",
        PrivilegeLevel::User,
        &ok_cred,
        Some(plan),
        &runner_ok,
        None,
        &cancel,
        None,
        Some(BtrfsBalanceStatus::PermissionDenied),
        &mut validated_ok,
    );
    assert!(res_ok.is_ok());
    assert!(validated_ok);
    assert_eq!(runner_ok.validate_calls(), 1);
    assert_eq!(runner_ok.executed_commands().len(), 1);
    assert!(
        runner_ok.executed_commands()[0]
            .1
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .ends_with(&["btrfs", "balance", "status", "/"])
    );

    // 4. AuthFailed returned by elevated status check propagates directly (never swallowed).
    let runner_auth_exec_fail = MockElevationRunner::new()
        .with_expected_password("correct-pw")
        .with_outcome_override(|_| {
            Some(ElevationExecOutcome::AuthFailed(
                "sudo ticket expired".to_string(),
            ))
        });
    let mut validated_exec_fail = false;
    let res_exec_fail = check_btrfs_balance_preflight_idle_with_probes(
        &rec,
        Path::new("/"),
        "btrfs balance start -musage=50 /",
        PrivilegeLevel::User,
        &ok_cred,
        Some(plan),
        &runner_auth_exec_fail,
        None,
        &cancel,
        None,
        Some(BtrfsBalanceStatus::PermissionDenied),
        &mut validated_exec_fail,
    );
    assert!(matches!(
        res_exec_fail,
        Err(BtrfsPreflightError::Fatal(
            BroomieError::ElevationAuthFailed(_)
        ))
    ));
    assert_eq!(runner_auth_exec_fail.validate_calls(), 1);
    assert_eq!(runner_auth_exec_fail.executed_commands().len(), 1);

    // 5. End-to-end `execute_optimization_command` with wrong password triggers at most 1 validate call
    //    (never double `pam_faillock` attempts) and never invokes `execute()`.
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let sys = broomie_platform::SysProcessBackend::new();
    let runner_e2e_wrong = MockElevationRunner::new().with_expected_password("correct-pw");
    let sim_mounts = vec![PathBuf::from("/")];
    let res_e2e_wrong = execute_optimization_command_with_probes(
        &rec,
        false,
        &wrong_cred,
        PrivilegeLevel::User,
        &runner_e2e_wrong,
        &sys,
        &guard,
        None,
        &cancel,
        Some(&sim_mounts),
        None,
    );
    match res_e2e_wrong {
        Err(BroomieError::ElevationAuthFailed(_)) => {
            assert_eq!(runner_e2e_wrong.validate_calls(), 1);
            assert!(runner_e2e_wrong.executed_commands().is_empty());
        }
        Ok(ref skipped) if skipped.outcome == OptimizationOutcome::Skipped => {
            // Host already has an active/paused Btrfs balance visible unprivileged.
            assert_eq!(runner_e2e_wrong.validate_calls(), 0);
            assert!(runner_e2e_wrong.executed_commands().is_empty());
        }
        other => panic!("unexpected end-to-end btrfs wrong-pw result: {other:?}"),
    }
}

#[test]
fn btrfs_command_allowlist_resize_two_step_cancel_and_fstrim_stdout_capture() {
    use crate::optimizer::evaluate_btrfs_resize_max;
    use broomie_analyzer::BtrfsResizeSlack;
    use broomie_platform::{
        ElevationCommandOutput, ElevationPassword, ElevationTool, MockElevationRunner,
        SysProcessBackend,
    };

    let gib = 1024_u64 * 1024 * 1024;
    let linux_user = PlatformProfile {
        os: OsKind::Linux(broomie_platform::LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "btrfs-unit".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let mounts = vec![PathBuf::from("/"), PathBuf::from("/home")];

    // 1. Unified verify_btrfs_command strict allowlist + rejection cases
    let meta_plan = ElevationPlan::for_command(
        &linux_user,
        "btrfs",
        &["balance", "start", "-musage=50", "/home"],
        "meta /home",
    )
    .expect("plan");
    assert_eq!(
        verify_btrfs_command(
            "opt.storage.btrfs_metadata_balance:/home",
            "btrfs",
            &[
                "balance".to_string(),
                "start".to_string(),
                "-musage=50".to_string(),
                "/home".to_string(),
            ],
            Some(&meta_plan),
            &mounts,
        )
        .expect("valid suffixed metadata balance"),
        PathBuf::from("/home")
    );

    let health_plan = ElevationPlan::for_command(
        &linux_user,
        "btrfs",
        &["balance", "start", "-dusage=50", "-musage=50", "/"],
        "health /",
    )
    .expect("plan");
    assert_eq!(
        verify_btrfs_command(
            "opt.storage.btrfs_health",
            "btrfs",
            &[
                "balance".to_string(),
                "start".to_string(),
                "-dusage=50".to_string(),
                "-musage=50".to_string(),
                "/".to_string(),
            ],
            Some(&health_plan),
            &mounts,
        )
        .expect("valid health balance"),
        PathBuf::from("/")
    );

    // Reject unfiltered balance, shell chaining, path traversal, non-btrfs mounts, and bad flags
    for (rule_id, prog, bad_args) in [
        (
            "opt.storage.btrfs_health",
            "btrfs",
            vec!["balance", "start", "/"],
        ),
        (
            "opt.storage.btrfs_health",
            "btrfs",
            vec!["balance", "start", "-dusage=100", "-musage=50", "/"],
        ),
        (
            "opt.storage.btrfs_metadata_balance",
            "btrfs",
            vec!["balance", "start", "-musage=50", "/mnt/ext4"],
        ),
        (
            "opt.storage.btrfs_resize_max:/home/../etc",
            "btrfs",
            vec!["filesystem", "resize", "max", "/home/../etc"],
        ),
        (
            "opt.storage.btrfs_resize_max",
            "sh",
            vec!["-c", "btrfs filesystem resize max / && fstrim -v /"],
        ),
        (
            "opt.storage.btrfs_resize_max",
            "btrfs",
            vec!["filesystem", "resize", "1:max", "/"],
        ),
    ] {
        let owned: Vec<String> = bad_args.into_iter().map(String::from).collect();
        assert!(
            verify_btrfs_command(rule_id, prog, &owned, None, &mounts).is_err(),
            "must reject `{prog} {}` for {rule_id}",
            owned.join(" ")
        );
    }

    // 2. Setup shared test harness
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let sys = SysProcessBackend::new();
    let cred = ElevationCredential::Password(ElevationPassword::new("pw".to_string()));
    let cancel = CancellationToken::new();

    // 3. Resize max: single-device + discard supported -> 2 discrete steps (no sh -c &&)
    let slack = BtrfsResizeSlack {
        uuid: "u-root".to_string(),
        mount_point: PathBuf::from("/"),
        device_names: vec!["nvme0n1p2".to_string()],
        device_count: 1,
        block_device_bytes: 120 * gib,
        fs_device_bytes: Some(100 * gib),
    };
    let resize_rec = evaluate_btrfs_resize_max(
        &linux_user,
        &slack,
        Some("none"),
        Some(&BtrfsBalanceStatus::Idle),
        true,
    )
    .expect("resize rec");

    let runner_2step = MockElevationRunner::new()
        .with_expected_password("pw")
        .with_output_override(|plan| {
            if plan.target_program == "btrfs"
                && plan.target_args.first().map(String::as_str) == Some("filesystem")
            {
                Some(ElevationCommandOutput {
                    outcome: ElevationExecOutcome::Succeeded,
                    stdout: "Resize device id 1 (/dev/nvme0n1p2) from 100.00GiB to max".to_string(),
                })
            } else if plan.target_program == "fstrim" {
                Some(ElevationCommandOutput {
                    outcome: ElevationExecOutcome::Succeeded,
                    stdout: "/: 20.0 GiB (21474836480 bytes) trimmed".to_string(),
                })
            } else {
                None
            }
        });
    let sim_mounts = vec![PathBuf::from("/")];
    let applied_2step = execute_optimization_command_with_probes(
        &resize_rec,
        false,
        &cred,
        PrivilegeLevel::User,
        &runner_2step,
        &sys,
        &guard,
        None,
        &cancel,
        Some(&sim_mounts),
        Some(true),
    )
    .expect("resize 2step");
    if applied_2step.outcome == OptimizationOutcome::Applied {
        assert!(applied_2step.detail.contains("fstrim -v /"));
        assert!(applied_2step.detail.contains("20.0 GiB"));
        let cmds = runner_2step.executed_commands();
        assert!(cmds.iter().any(|(_, a)| {
            a.windows(4)
                .any(|w| w == ["btrfs", "filesystem", "resize", "max"])
        }));
        assert!(
            cmds.iter()
                .any(|(_, a)| a.windows(3).any(|w| w == ["fstrim", "-v", "/"]))
        );
    }

    // 4. Resize max with discard=false skips Step 2 completely
    let runner_no_discard = MockElevationRunner::new().with_expected_password("pw");
    let applied_nodiscard = execute_optimization_command_with_probes(
        &resize_rec,
        false,
        &cred,
        PrivilegeLevel::User,
        &runner_no_discard,
        &sys,
        &guard,
        None,
        &cancel,
        Some(&sim_mounts),
        Some(false),
    )
    .expect("resize no discard");
    if applied_nodiscard.outcome == OptimizationOutcome::Applied {
        assert!(applied_nodiscard.detail.contains("discard unsupported"));
        assert!(
            !runner_no_discard
                .executed_commands()
                .iter()
                .any(|(_, a)| a.iter().any(|s| s == "fstrim"))
        );
    }

    // 5. Step 1 fail aborts Step 2 cleanly
    let runner_step1_fail = MockElevationRunner::new()
        .with_expected_password("pw")
        .with_fail_predicate(|p| {
            p.target_program == "btrfs"
                && p.target_args.first().map(String::as_str) == Some("filesystem")
        });
    let res_step1_fail = execute_optimization_command_with_probes(
        &resize_rec,
        false,
        &cred,
        PrivilegeLevel::User,
        &runner_step1_fail,
        &sys,
        &guard,
        None,
        &cancel,
        Some(&sim_mounts),
        Some(true),
    )
    .expect("resize step1 fail result");
    if res_step1_fail.outcome != OptimizationOutcome::Skipped {
        assert_eq!(res_step1_fail.outcome, OptimizationOutcome::Failed);
        assert!(
            !runner_step1_fail
                .executed_commands()
                .iter()
                .any(|(_, a)| a.iter().any(|s| s == "fstrim"))
        );
    }

    // 6. Step 1 succeeds + Step 2 fails -> Attention outcome preserving Step 1 completion info
    let runner_step2_fail = MockElevationRunner::new()
        .with_expected_password("pw")
        .with_fail_predicate(|p| p.target_program == "fstrim");
    let res_step2_fail = execute_optimization_command_with_probes(
        &resize_rec,
        false,
        &cred,
        PrivilegeLevel::User,
        &runner_step2_fail,
        &sys,
        &guard,
        None,
        &cancel,
        Some(&sim_mounts),
        Some(true),
    )
    .expect("resize step2 fail result");
    if res_step2_fail.outcome != OptimizationOutcome::Skipped {
        assert_eq!(res_step2_fail.outcome, OptimizationOutcome::Attention);
        assert!(res_step2_fail.detail.contains("fstrim -v /` failed"));
    }

    // 7. fstrim -av elevated stdout captured & summarized into detail
    let fstrim_rec = crate::optimizer::build_fstrim_now_recommendation(
        &linux_user,
        &[crate::optimizer::DiscardableMountInfo {
            device: "/dev/nvme0n1p2".to_string(),
            mount_point: "/".to_string(),
            fstype: "btrfs".to_string(),
        }],
        &[crate::optimizer::BlockDiscardInfo {
            name: "nvme0n1".to_string(),
            discard_max_bytes: 2_199_023_255_040,
        }],
        false,
        None,
    )
    .expect("fstrim rec");
    let runner_fstrim = MockElevationRunner::new()
            .with_expected_password("pw")
            .with_output_override(|_| {
                Some(ElevationCommandOutput {
                    outcome: ElevationExecOutcome::Succeeded,
                    stdout: "/boot: 256.0 MiB (268435456 bytes) trimmed on /dev/nvme0n1p1\n/: 1.0 GiB (1073741824 bytes) trimmed on /dev/nvme0n1p2\n".to_string(),
                })
            });
    let fstrim_res = execute_optimization_command_with_probes(
        &fstrim_rec,
        false,
        &cred,
        PrivilegeLevel::User,
        &runner_fstrim,
        &sys,
        &guard,
        None,
        &cancel,
        None,
        None,
    )
    .expect("fstrim applied");
    assert_eq!(fstrim_res.outcome, OptimizationOutcome::Applied);
    assert!(fstrim_res.detail.contains("2 mount(s)"));
    assert!(fstrim_res.detail.contains("1.2 GiB"));

    // 8. Btrfs balance timeout triggers best-effort `btrfs balance cancel <mount>`
    let health_home_rec = OptimizationRecommendation {
        id: "opt.storage.btrfs_health:/home".to_string(),
        title: "Balance Fragmented Btrfs (/home)".to_string(),
        category: crate::optimizer::OptimizationCategory::Filesystem,
        severity: crate::optimizer::OptimizationSeverity::Warning,
        risk: OptimizationRisk::Caution,
        reversible: false,
        summary: crate::optimizer::OptimizationSummary {
            root_cause: "Fragmented".to_string(),
            evidence: Vec::new(),
            why_it_matters: "Free chunks".to_string(),
            expected_outcome: "Balanced".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "btrfs".to_string(),
            args: vec![
                "balance".to_string(),
                "start".to_string(),
                "-dusage=50".to_string(),
                "-musage=50".to_string(),
                "/home".to_string(),
            ],
            requires_elevation: ElevationPlan::for_command(
                &linux_user,
                "btrfs",
                &["balance", "start", "-dusage=50", "-musage=50", "/home"],
                "Balance /home",
            ),
        },
    };
    let runner_timeout = MockElevationRunner::new()
        .with_expected_password("pw")
        .with_outcome_override(|plan| {
            if plan.target_args.first().map(String::as_str) == Some("balance")
                && plan.target_args.get(1).map(String::as_str) == Some("start")
            {
                Some(ElevationExecOutcome::Failed(
                    "timed out after 1800s".to_string(),
                ))
            } else {
                None
            }
        });
    let sim_home = vec![PathBuf::from("/home")];
    let timeout_res = execute_optimization_command_with_probes(
        &health_home_rec,
        false,
        &cred,
        PrivilegeLevel::User,
        &runner_timeout,
        &sys,
        &guard,
        None,
        &cancel,
        Some(&sim_home),
        None,
    )
    .expect("timeout handled cleanly");
    assert_eq!(timeout_res.outcome, OptimizationOutcome::Failed);
    assert!(timeout_res.detail.contains("timed out"));
    assert!(timeout_res.detail.contains("btrfs balance cancel /home"));
    assert!(
        runner_timeout.executed_commands().iter().any(|(_, a)| a
            .windows(4)
            .any(|w| w == ["btrfs", "balance", "cancel", "/home"])),
        "timed out Btrfs balance must issue best-effort `btrfs balance cancel /home`"
    );
}

#[test]
fn core12_build_subcommand_elevation_plan_handles_every_elevation_tool() {
    for (tool, supports_pw) in [
        (ElevationTool::Pkexec, true),
        (ElevationTool::Sudo, true),
        (ElevationTool::Osascript, true),
        (ElevationTool::WindowsUac, false),
    ] {
        let base = build_elevation_plan_with_tool(
            tool,
            supports_pw,
            "btrfs",
            &["balance", "start", "-musage=50", "/"],
            "base balance",
        )
        .expect("build base plan");

        let sub =
            build_subcommand_elevation_plan(&base, "fstrim", &["-v", "/"], "Trim freed blocks")
                .expect("build subcommand plan");

        assert_eq!(sub.tool, tool);
        assert_eq!(sub.supports_password_stdin, supports_pw);
        assert_eq!(
            sub.target_command(),
            Some(("fstrim", &["-v".to_string(), "/".to_string()][..]))
        );
        assert_ne!(sub.args, base.args, "subcommand must not reuse base args");
        match tool {
            ElevationTool::Pkexec | ElevationTool::Sudo => {
                assert_eq!(sub.args, vec!["fstrim", "-v", "/"]);
            }
            ElevationTool::Osascript => {
                assert_eq!(sub.command, "osascript");
                assert_eq!(sub.args.len(), 2);
                assert!(sub.args[1].contains("fstrim"));
                assert!(!sub.args[1].contains("btrfs"));
            }
            ElevationTool::WindowsUac => {
                assert_eq!(sub.command, "powershell");
                assert_eq!(sub.args.len(), 3);
                assert_eq!(sub.args[1], "-EncodedCommand");
            }
        }
    }
}

#[test]
fn core11_linux_package_uninstallers_route_through_elevated_runner() {
    use broomie_platform::{MockElevationRunner, SysProcessBackend};
    use tempfile::TempDir;

    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let linux_prof = PlatformProfile {
        os: OsKind::Linux(broomie_platform::LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "linux-uninstall-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
    };
    let guard = SafetyGuard::new(&paths, linux_prof.privilege);
    let sys: Arc<dyn ProcessInspector> = Arc::new(SysProcessBackend::new());
    let cancel = CancellationToken::new();

    for (source, pkg, expected_prog, expected_args) in [
        (
            AppSource::Pacman,
            "htop",
            "pacman",
            vec!["-Rs", "--noconfirm", "htop"],
        ),
        (
            AppSource::Apt,
            "curl",
            "apt-get",
            vec!["remove", "-y", "curl"],
        ),
        (AppSource::Dnf, "jq", "dnf", vec!["remove", "-y", "jq"]),
    ] {
        let app = InstalledApp {
            name: pkg.to_string(),
            identifier: pkg.to_string(),
            version: Some("1.0".to_string()),
            install_path: None,
            estimated_size_bytes: Some(4096),
            installed_at: None,
            source,
            icon_path: None,
        };

        let runner = Arc::new(MockElevationRunner::new());
        let elevation_runner: Arc<dyn ElevationRunner> = runner.clone();
        let (tx, _rx) = mpsc::channel(8);

        // DryRun succeeds without executing elevation runner.
        let (dry_sum, _, _) = execute_uninstall_against_apps(
            &linux_prof,
            &paths,
            &guard,
            &elevation_runner,
            &sys,
            None,
            &tx,
            &cancel,
            std::slice::from_ref(&app),
            pkg,
            false,
            DeletionMode::DryRun,
            false,
            None,
        )
        .expect("dry run linux pkg uninstall");
        assert_eq!(dry_sum.succeeded_count, 1);
        assert!(runner.executed_commands().is_empty());

        // Permanent executes through ElevationRunner (no longer skipped by unprivileged path).
        let (live_sum, _, _) = execute_uninstall_against_apps(
            &linux_prof,
            &paths,
            &guard,
            &elevation_runner,
            &sys,
            None,
            &tx,
            &cancel,
            std::slice::from_ref(&app),
            pkg,
            false,
            DeletionMode::Permanent,
            false,
            None,
        )
        .expect("permanent linux pkg uninstall");
        assert_eq!(live_sum.succeeded_count, 1);
        assert_eq!(live_sum.skipped_count, 0);
        let execs = runner.executed_commands();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].0, "pkexec");
        assert_eq!(execs[0].1[0], expected_prog);
        assert_eq!(&execs[0].1[1..], expected_args.as_slice());
    }
}

#[cfg(feature = "mutating-engine")]
#[test]
fn core06_helper_discovery_ignores_path_and_install_plans_harden_unix_macos_windows() {
    #[cfg(unix)]
    use super::helper_service::helper_service_support::verify_unix_trusted_binary_and_parents;
    use super::helper_service::helper_service_support::{
        TRUSTED_UNIX_HELPER_INSTALL_PATH, build_windows_helper_install_ps_script,
        build_windows_helper_uninstall_ps_script, resolve_helper_binary_path_from,
    };
    use tempfile::TempDir;

    let tmp = TempDir::new().expect("tempdir");

    // 1. macOS app bundle `../Library/LaunchServices/dev.broomie.helper` discovery.
    let bundle_macos = tmp.path().join("Broomie.app/Contents/MacOS");
    let bundle_ls = tmp
        .path()
        .join("Broomie.app/Contents/Library/LaunchServices");
    std::fs::create_dir_all(&bundle_macos).expect("mkdir macos");
    std::fs::create_dir_all(&bundle_ls).expect("mkdir ls");
    let bundle_exe = bundle_macos.join("broomie");
    let bundle_helper = bundle_ls.join("dev.broomie.helper");
    std::fs::write(&bundle_exe, b"cli").expect("write cli");
    std::fs::write(&bundle_helper, b"helper").expect("write helper");

    let mac_os = OsKind::MacOs {
        version: "15.0".to_string(),
    };
    let found_mac = resolve_helper_binary_path_from(&bundle_exe, None, None, &mac_os);
    assert_eq!(found_mac.as_deref(), Some(bundle_helper.as_path()));

    // 2. Sibling discovery works; symlinks are rejected; user temp binary fails Unix root trust check.
    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
    let sib_cli = bin_dir.join("broomie");
    let sib_helper = bin_dir.join("broomie-helper");
    std::fs::write(&sib_cli, b"cli").expect("write sib cli");
    std::fs::write(&sib_helper, b"helper").expect("write sib helper");

    let lin_os = OsKind::Linux(broomie_platform::LinuxDistro::Arch);
    assert_eq!(
        resolve_helper_binary_path_from(&sib_cli, None, None, &lin_os).as_deref(),
        Some(sib_helper.as_path())
    );

    #[cfg(unix)]
    {
        assert!(
            verify_unix_trusted_binary_and_parents(&sib_helper).is_err(),
            "user-owned binary in temp dir must fail root/permission check"
        );
        let sym_dir = tmp.path().join("sym");
        std::fs::create_dir_all(&sym_dir).expect("mkdir sym");
        let sym_cli = sym_dir.join("broomie");
        let sym_helper = sym_dir.join("broomie-helper");
        std::fs::write(&sym_cli, b"cli").expect("write sym cli");
        std::os::unix::fs::symlink(&sib_helper, &sym_helper).expect("symlink helper");
        assert_ne!(
            resolve_helper_binary_path_from(&sym_cli, None, None, &lin_os).as_deref(),
            Some(sym_helper.as_path()),
            "symlinked helper candidate must be rejected"
        );
    }

    // 3. Linux install plan copies to /usr/local/libexec/broomie-helper and stages inside /etc/systemd/system.
    let lin_prof = PlatformProfile {
        os: lin_os,
        arch: "x86_64".to_string(),
        hostname: "h".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec],
    };
    let target_unix = Path::new(TRUSTED_UNIX_HELPER_INSTALL_PATH);
    let (_, unit_txt) =
        render_helper_template_for_os(&lin_prof, target_unix).expect("linux helper unit");
    let lin_plan = build_helper_install_plan(&lin_prof, &sib_helper, target_unix, &unit_txt, None)
        .expect("linux install plan");
    let lin_script = lin_plan
        .target_command()
        .and_then(|(_, a)| a.last())
        .expect("script arg");
    assert!(lin_script.contains("install -o root -g root -m 0755"));
    assert!(lin_script.contains("/usr/local/libexec/broomie-helper"));
    assert!(lin_script.contains("mktemp /etc/systemd/system/.broomie-helper.service"));
    assert!(!lin_script.contains("data_dir"));

    // 4. macOS install plan runs bootout before bootstrap and kickstart -k afterwards.
    let mac_prof = PlatformProfile {
        os: mac_os,
        arch: "aarch64".to_string(),
        hostname: "h".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Osascript],
    };
    let (_, plist_txt) =
        render_helper_template_for_os(&mac_prof, target_unix).expect("mac helper plist");
    let mac_plan =
        build_helper_install_plan(&mac_prof, &bundle_helper, target_unix, &plist_txt, None)
            .expect("mac install plan");
    let mac_cmd = mac_plan
        .target_command()
        .and_then(|(_, a)| a.last())
        .expect("mac script");
    assert!(mac_cmd.contains("install -o root -g wheel -m 0755"));
    let bootout_pos = mac_cmd
        .find("launchctl bootout system/dev.broomie.helper")
        .expect("bootout");
    let bootstrap_pos = mac_cmd
        .find("launchctl bootstrap system")
        .expect("bootstrap");
    let kickstart_pos = mac_cmd
        .find("launchctl kickstart -k system/dev.broomie.helper")
        .expect("kickstart");
    assert!(bootout_pos < bootstrap_pos && bootstrap_pos < kickstart_pos);

    // 5. Windows install script runs sc_create_args, sc_privs_args, and sc.exe start BroomieHelper.
    let win_prof = win_user_profile();
    let win_src = tmp.path().join("broomie-helper.exe");
    std::fs::write(&win_src, b"mz").expect("write win helper");
    let win_dst = PathBuf::from(r"C:\Program Files\Broomie\broomie-helper.exe");
    let win_svc = render_windows_service_install_plan(&win_dst, "S-1-5-21-100-200-300-1001")
        .expect("win service plan");
    let win_script =
        build_windows_helper_install_ps_script(&win_src, &win_dst, &win_svc).expect("win ps");
    assert!(win_script.contains("Copy-Item -LiteralPath $src -Destination $dst -Force"));
    assert!(win_script.contains("$createArgs=@("));
    assert!(win_script.contains("$privsArgs=@("));
    assert!(win_script.contains("sc.exe start BroomieHelper"));
    let win_plan = build_helper_install_plan(&win_prof, &win_src, &win_dst, "", Some(&win_svc))
        .expect("win plan");
    assert_eq!(win_plan.target_program, "powershell.exe");

    // 6. Windows helper uninstall plan uses powershell.exe -EncodedCommand (never cmd.exe /C).
    let uninst_ps = build_windows_helper_uninstall_ps_script();
    assert!(uninst_ps.contains("& sc.exe stop BroomieHelper"));
    assert!(uninst_ps.contains("& sc.exe delete BroomieHelper"));
    let uninst_plan = build_helper_uninstall_plan(&win_prof).expect("win uninstall plan");
    assert_eq!(uninst_plan.target_program, "powershell.exe");
    assert_eq!(
        uninst_plan.target_args.get(0..3),
        Some(
            [
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-EncodedCommand".to_string(),
            ]
            .as_slice()
        )
    );
    assert_eq!(
        uninst_plan.target_args.get(3).map(String::as_str),
        Some(encode_powershell_utf16le(&uninst_ps).as_str())
    );
    assert_ne!(uninst_plan.target_program, "cmd.exe");
}

#[test]
fn core07_elevated_wsl_vhdx_runner_elevates_only_compaction_commands_without_env_loss() {
    use broomie_platform::MockElevationRunner;
    use std::sync::Mutex;

    let win_prof = win_user_profile();
    type CapturedTargets = Arc<Mutex<Vec<(String, Vec<String>)>>>;
    let captured_targets: CapturedTargets = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_targets);
    let runner_ok = Arc::new(
        MockElevationRunner::new().with_outcome_override(move |plan| {
            captured_clone
                .lock()
                .unwrap()
                .push((plan.target_program.clone(), plan.target_args.clone()));
            None
        }),
    );
    let elevated_runner = ElevatedWslVhdxCompactRunner {
        profile: win_prof,
        elevation_runner: runner_ok.clone(),
        cancel: CancellationToken::new(),
    };

    let vhdx = r"C:\Users\Alice\AppData\Local\Docker\wsl\disk\docker_data.vhdx";
    let (code, _, _) = elevated_runner
        .run_step(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Optimize-VHD -Path $env:BROOMIE_VHDX_PATH -Mode Full",
            ],
            &[("BROOMIE_VHDX_PATH", vhdx)],
            Duration::from_secs(10),
        )
        .expect("elevated powershell step");
    assert_eq!(code, 0);

    let (code_dp, _, _) = elevated_runner
        .run_step(
            "diskpart.exe",
            &["/s", r"C:\Windows\Temp\compact.txt"],
            &[],
            Duration::from_secs(10),
        )
        .expect("elevated diskpart step");
    assert_eq!(code_dp, 0);

    assert!(
        elevated_runner
            .run_step("cmd.exe", &["/c", "whoami"], &[], Duration::from_secs(10))
            .is_err(),
        "unexpected compaction program must fail closed"
    );

    let cmds = runner_ok.executed_commands();
    assert_eq!(cmds.len(), 2);
    assert_eq!(cmds[0].0, "powershell");
    assert!(cmds[0].1.iter().any(|a| a == "-EncodedCommand"));
    let targets = captured_targets.lock().unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0].0, "powershell.exe");
    // Verify Base64-encoded VHDX path was embedded into PowerShell command instead of relying
    // on $env:BROOMIE_VHDX_PATH across UAC boundary.
    let expected_b64 = encode_base64(vhdx.as_bytes());
    assert!(
        targets[0]
            .1
            .iter()
            .any(|arg| arg.contains(&expected_b64) && !arg.contains("$env:BROOMIE_VHDX_PATH"))
    );
    assert_eq!(targets[1].0, "diskpart.exe");
    assert_eq!(
        targets[1].1,
        vec!["/s".to_string(), r"C:\Windows\Temp\compact.txt".to_string()]
    );
}

#[test]
fn core05_server_reconstructs_elevation_plan_and_rejects_mismatched_caller_plans() {
    use crate::{OptimizationCategory, OptimizationSeverity, OptimizationSummary};
    use broomie_platform::{MockElevationRunner, SysProcessBackend};
    use tempfile::TempDir;

    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let sys = SysProcessBackend::new();
    let cancel = CancellationToken::new();

    let mac_prof = PlatformProfile {
        os: OsKind::MacOs {
            version: "15.0".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "mac-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Osascript, ElevationTool::Sudo],
    };

    // Caller sends valid `target_program` + `target_args` for `opt.macos.dns_flush`,
    // but tampers with `ElevationPlan.command` and `ElevationPlan.args` (`sh -c evil`).
    let mut tampered_plan = ElevationPlan::for_command(
        &mac_prof,
        "sh",
        &[
            "-c",
            "dscacheutil -flushcache && killall -HUP mDNSResponder",
        ],
        "flush dns",
    )
    .expect("plan");
    tampered_plan.command = "sh".to_string();
    tampered_plan.args = vec!["-c".to_string(), "id > /tmp/evil".to_string()];

    let rec = OptimizationRecommendation {
        id: "opt.macos.dns_flush".to_string(),
        title: "Flush DNS".to_string(),
        category: OptimizationCategory::System,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "test".to_string(),
            evidence: Vec::new(),
            why_it_matters: "test".to_string(),
            expected_outcome: "test".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "sh".to_string(),
            args: vec![
                "-c".to_string(),
                "dscacheutil -flushcache && killall -HUP mDNSResponder".to_string(),
            ],
            requires_elevation: Some(tampered_plan),
        },
        reversible: true,
    };

    let runner = MockElevationRunner::new();
    let res = execute_optimization_command_impl(
        &rec,
        false,
        &ElevationCredential::NativePrompt,
        Some(&mac_prof),
        PrivilegeLevel::User,
        &runner,
        &sys,
        &guard,
        None,
        &cancel,
        None,
        None,
    )
    .expect("reconstructed execution");
    assert_eq!(res.outcome, OptimizationOutcome::Applied);
    let executed = runner.executed_commands();
    assert_eq!(executed.len(), 1);
    // Must have executed server-reconstructed osascript, NOT caller's `sh -c "id > /tmp/evil"`.
    assert_eq!(executed[0].0, "osascript");
    assert!(!executed[0].1.iter().any(|a| a.contains("/tmp/evil")));
    assert!(
        executed[0]
            .1
            .iter()
            .any(|a| a.contains("dscacheutil -flushcache"))
    );
}

#[test]
fn mac_app_bundle_in_applications_sets_elevation_while_user_applications_does_not() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let mac_user_prof = PlatformProfile {
        os: OsKind::MacOs {
            version: "15.0".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "mac".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Osascript],
    };

    let sys_bundle_app = InstalledApp {
        name: "Example".to_string(),
        identifier: "com.example.App".to_string(),
        version: Some("1.0".to_string()),
        install_path: Some(PathBuf::from("/Applications/Example.app")),
        estimated_size_bytes: Some(1024),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    let sys_item = super::uninstaller::build_app_uninstall_item_for_test(
        &sys_bundle_app,
        &mac_user_prof,
        &paths,
    )
    .expect("app item");
    // Elevation is a POSIX concept here: macOS/Unix need `sudo`, while Windows CI has no
    // `/Applications` path and no equivalent privilege split to assert.
    #[cfg(unix)]
    assert!(
        sys_item.requires_elevation.is_some(),
        "/Applications/*.app must require elevation when not owned by current user"
    );
    #[cfg(not(unix))]
    let _ = &sys_item;

    let user_apps_dir = paths.home.join("Applications");
    let user_bundle_path = user_apps_dir.join("UserApp.app");
    std::fs::create_dir_all(&user_bundle_path).expect("mkdir user bundle");
    let user_bundle_app = InstalledApp {
        name: "UserApp".to_string(),
        identifier: "com.user.App".to_string(),
        version: Some("1.0".to_string()),
        install_path: Some(user_bundle_path),
        estimated_size_bytes: Some(1024),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    let user_item = super::uninstaller::build_app_uninstall_item_for_test(
        &user_bundle_app,
        &mac_user_prof,
        &paths,
    )
    .expect("user app item");
    assert!(
        user_item.requires_elevation.is_none(),
        "user-owned ~/Applications bundle must not require elevation"
    );
}

#[cfg(feature = "mutating-engine")]
#[test]
fn helper_service_state_parsers_distinguish_installed_stopped_and_running() {
    use super::helper_service::helper_service_support::{
        parse_linux_systemd_service_state, parse_macos_launchctl_service_state,
        parse_windows_sc_query_state,
    };

    assert_eq!(
        parse_linux_systemd_service_state(
            "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n"
        ),
        (true, true)
    );
    assert_eq!(
        parse_linux_systemd_service_state(
            "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n"
        ),
        (true, false)
    );
    assert_eq!(
        parse_linux_systemd_service_state(
            "LoadState=not-found\nActiveState=inactive\nUnitFileState=masked\n"
        ),
        (false, false)
    );

    assert_eq!(
        parse_macos_launchctl_service_state(
            true,
            "system/dev.broomie.helper = {\n\tstate = running\n}",
            true
        ),
        (true, true)
    );
    assert_eq!(
        parse_macos_launchctl_service_state(false, "Could not find service", true),
        (true, false)
    );

    let sc_stopped = "\
SERVICE_NAME: BroomieHelper\n\
        TYPE               : 10  WIN32_OWN_PROCESS\n\
        STATE              : 1  STOPPED\n";
    let sc_running = "\
SERVICE_NAME: BroomieHelper\n\
        TYPE               : 10  WIN32_OWN_PROCESS\n\
        STATE              : 4  RUNNING\n";
    assert_eq!(
        parse_windows_sc_query_state(true, sc_stopped),
        (true, false)
    );
    assert_eq!(parse_windows_sc_query_state(true, sc_running), (true, true));
    assert_eq!(parse_windows_sc_query_state(false, ""), (false, false));
}

struct FailingNativeSnapshotRunner;

impl crate::recovery::PreMutationCommandRunner for FailingNativeSnapshotRunner {
    fn detect_target_fs(
        &self,
        target_root: &Path,
    ) -> Result<crate::recovery::DetectedTargetFs, crate::recovery::RecoveryError> {
        Ok(crate::recovery::DetectedTargetFs {
            fs_type: "btrfs".to_string(),
            mount_point: target_root.to_path_buf(),
            source: "/dev/loop0".to_string(),
        })
    }

    fn run_command(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<crate::recovery::SnapshotCommandOutput, crate::recovery::RecoveryError> {
        Err(crate::recovery::RecoveryError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("simulated failure running `{program} {}`", args.join(" ")),
        )))
    }

    fn create_windows_restore_point(
        &self,
        _description: &str,
    ) -> Result<i64, crate::recovery::RecoveryError> {
        Err(crate::recovery::RecoveryError::UnsupportedFilesystem(
            "mock".to_string(),
        ))
    }

    fn target_os(&self) -> &'static str {
        "linux"
    }
}

#[test]
fn volume_level_optimize_skips_vault_snapshot_under_smart_default() {
    use broomie_platform::{ElevationPassword, MockElevationRunner, SysProcessBackend};

    let linux_user = PlatformProfile {
        os: OsKind::Linux(broomie_platform::LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "btrfs-opt".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let sys = SysProcessBackend::new();
    let rec = OptimizationRecommendation {
        id: "opt.storage.btrfs_metadata_balance".to_string(),
        title: "Light Btrfs Metadata Balance".to_string(),
        category: crate::optimizer::OptimizationCategory::Filesystem,
        severity: crate::optimizer::OptimizationSeverity::Warning,
        risk: OptimizationRisk::Caution,
        reversible: false,
        summary: crate::optimizer::OptimizationSummary {
            root_cause: "sparse metadata".to_string(),
            evidence: vec!["metadata sparse".to_string()],
            why_it_matters: "Reclaim sparse metadata chunks".to_string(),
            expected_outcome: "Balance metadata".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "btrfs".to_string(),
            args: vec![
                "balance".to_string(),
                "start".to_string(),
                "-musage=50".to_string(),
                "/".to_string(),
            ],
            requires_elevation: ElevationPlan::for_command(
                &linux_user,
                "btrfs",
                &["balance", "start", "-musage=50", "/"],
                "Light Btrfs metadata balance",
            ),
        },
    };
    let pm_guard = crate::pre_mutation::PreMutationGuard::with_runner(
        &paths,
        crate::pre_mutation::PreMutationSnapshotPolicy::default(),
        Arc::new(FailingNativeSnapshotRunner),
    );
    let runner = MockElevationRunner::new().with_expected_password("pw");
    let mounts = vec![PathBuf::from("/")];
    let cancel = CancellationToken::new();
    let result = execute_optimization_command_impl_with_pre_mutation(
        &rec,
        false,
        &ElevationCredential::Password(ElevationPassword::new("pw".to_string())),
        Some(&linux_user),
        PrivilegeLevel::User,
        &runner,
        &sys,
        &guard,
        Some(&pm_guard),
        None,
        &cancel,
        Some(&mounts),
        None,
    )
    .expect("SmartDefault volume-level Btrfs optimize must not be refused by Auto-CoW-Vault");
    assert_ne!(
        result.outcome,
        OptimizationOutcome::Skipped,
        "unexpected skip: {}",
        result.detail
    );
    assert!(
        !result.detail.contains("pre-mutation snapshot"),
        "volume-level optimize must not surface a snapshot refusal: {}",
        result.detail
    );
    assert!(
        !paths.data_dir.join("pre_mutation_vault").exists(),
        "volume-level optimize must not provision Auto-CoW-Vault"
    );
}

#[test]
fn system_command_uninstall_app_wire_serde_defaults_allow_permanent_fail_closed() {
    use crate::config::DeletionMode;
    use crate::events::SystemCommand;

    let legacy_json = r#"{
        "UninstallApp": {
            "app_identifier": "com.pdfeditor.pdfeditormac",
            "remnants_only": false,
            "mode": "Trash",
            "keep_data": false
        }
    }"#;
    let decoded: SystemCommand =
        serde_json::from_str(legacy_json).expect("decode legacy UninstallApp");
    assert!(matches!(
        decoded,
        SystemCommand::UninstallApp {
            allow_permanent_for_elevated: false,
            mode: DeletionMode::Trash,
            ..
        }
    ));

    let consented = SystemCommand::UninstallApp {
        app_identifier: "com.pdfeditor.pdfeditormac".to_string(),
        remnants_only: false,
        mode: DeletionMode::Trash,
        keep_data: false,
        selected_remnant_paths: None,
        credential: ElevationCredential::default(),
        allow_permanent_for_elevated: true,
    };
    let wire = serde_json::to_string(&consented).expect("encode consented UninstallApp");
    assert!(wire.contains("\"allow_permanent_for_elevated\":true"));
    let roundtrip: SystemCommand =
        serde_json::from_str(&wire).expect("decode consented UninstallApp");
    assert!(matches!(
        roundtrip,
        SystemCommand::UninstallApp {
            allow_permanent_for_elevated: true,
            ..
        }
    ));
}
